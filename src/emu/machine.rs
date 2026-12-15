//! The AArch64 machine: register state, sparse memory, and a bounded fetch-decode-execute loop.
//!
//! Only the instructions the milestones need are implemented; anything else stops the machine with an explicit
//! error instead of guessing. That fail-closed behaviour is deliberate: a wrong answer is worse than a clear one.

use crate::emu::cpu::aarch64::Registers;
use crate::emu::elf::Elf;
use crate::emu::memory::{Memory, EXEC, READ, WRITE};
use crate::error::{bail, Error, Result};

pub const STACK_BASE: u64 = 0x0000_0000_7000_0000;
pub const STACK_SIZE: u64 = 1024 * 1024;
/// Linker scripts for shared objects start at virtual address zero; this bias keeps them away from the heap/stack.
pub const DYNAMIC_BASE: u64 = 0x0000_0000_4000_0000;

const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_EXECFN: u64 = 31;

/// Why a run stopped: either the guest raised an SVC, or the step budget ran out (a likely guest bug).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Syscall,
    StepLimit,
}

#[derive(Clone)]
pub struct Machine {
    pub regs: Registers,
    pub mem: Memory,
}

impl Machine {
    pub fn new(mem: Memory, pc: u64, sp: u64) -> Self {
        let mut regs = Registers::new();
        regs.pc = pc;
        regs.sp = sp;
        Self { regs, mem }
    }

    /// Loads an ELF with the conventional single-argument process stack. Use `from_elf_with_args` to forward argv.
    pub fn from_elf(bytes: &[u8]) -> Result<(Self, u64)> {
        Self::from_elf_with_args(bytes, &["aemu".to_string()])
    }

    /// Loads ET_EXEC at its linked addresses and ET_DYN at `DYNAMIC_BASE`. PT_LOAD segments get their flags, a 1 MiB
    /// stack carries the real argv and Linux auxv, and the program break starts after the highest loaded page.
    pub fn from_elf_with_args(bytes: &[u8], arguments: &[String]) -> Result<(Self, u64)> {
        if arguments.is_empty() || arguments.iter().any(|argument| argument.as_bytes().contains(&0)) {
            return bail("guest argv must be non-empty and contain no NUL bytes");
        }
        let elf = Elf::parse(bytes)?;
        let load_bias = if elf.header.elf_type == 3 { DYNAMIC_BASE } else { 0 };
        let mut mem = Memory::new();
        let mut highest = 0u64;
        for program in &elf.programs {
            if program.kind != 1 || program.memory_size == 0 {
                continue;
            }
            let mut permissions = 0;
            if program.flags & 4 != 0 {
                permissions |= READ;
            }
            if program.flags & 2 != 0 {
                permissions |= WRITE;
            }
            if program.flags & 1 != 0 {
                permissions |= EXEC;
            }
            let virtual_address = load_bias
                .checked_add(program.virtual_address)
                .ok_or_else(|| Error::new("ELF load bias wraps the segment address"))?;
            mem.map(virtual_address, program.memory_size, permissions)?;
            let start = usize::try_from(program.offset).map_err(|_| Error::new("ELF segment offset is too large"))?;
            let end = start
                .checked_add(program.file_size as usize)
                .ok_or_else(|| Error::new("ELF segment range wraps around"))?;
            let data = bytes
                .get(start..end)
                .ok_or_else(|| Error::new("ELF segment data extends beyond the file"))?;
            mem.initialize(virtual_address, data)?;
            let segment_end = virtual_address
                .checked_add(program.memory_size)
                .ok_or_else(|| Error::new("ELF segment address wraps around"))?;
            highest = highest.max(segment_end);
        }
        let entry = load_bias
            .checked_add(elf.header.entry)
            .ok_or_else(|| Error::new("ELF entry address wraps around"))?;
        let phdr = program_header_address(&elf, load_bias)?;
        let auxv = [
            (AT_PHDR, phdr),
            (AT_PHENT, elf.header.program_entry_size as u64),
            (AT_PHNUM, elf.header.program_count as u64),
            (AT_BASE, 0),
            (AT_ENTRY, entry),
        ];
        mem.map(STACK_BASE, STACK_SIZE, READ | WRITE)?;
        let initial_sp = initialize_linux_stack(&mut mem, arguments, &auxv)?;
        let initial_brk = (highest + 4095) & !4095;
        Ok((Self::new(mem, entry, initial_sp), initial_brk))
    }

    /// Executes at most `max_steps` instructions. An SVC stops the loop *after* the PC has moved past it, so the
    /// caller can service the syscall and simply resume.
    pub fn run(&mut self, max_steps: u64) -> Result<(u64, Stop)> {
        let mut steps = 0;
        while steps < max_steps {
            steps += 1;
            if self.step()? {
                return Ok((steps, Stop::Syscall));
            }
        }
        Ok((steps, Stop::StepLimit))
    }

    /// One instruction. Returns `true` when the instruction was an SVC.
    pub fn step(&mut self) -> Result<bool> {
        let pc = self.regs.pc;
        let mut word = [0u8; 4];
        self.mem.fetch(pc, &mut word)?;
        let insn = u32::from_le_bytes(word);
        self.regs.pc = pc.wrapping_add(4);
        if std::env::var_os("AEMU_TRACE_RELOCS").is_some() {
            self.trace_dynamic_relocation(pc);
        }
        self.execute(insn, pc).map_err(|error| {
            Error::new(format!(
                "{error} (instruction {insn:#010x} at {pc:#x}; x0={:#x} x1={:#x} x2={:#x} x3={:#x} x4={:#x} x5={:#x} x30={:#x})",
                self.regs.x(0),
                self.regs.x(1),
                self.regs.x(2),
                self.regs.x(3),
                self.regs.x(4),
                self.regs.x(5),
                self.regs.x(30)
            ))
        })
    }

    /// Temporary E5 diagnostic: follows only the `__environ` relocation through musl's lookup routines.
    fn trace_dynamic_relocation(&self, pc: u64) {
        let Some(offset) = pc.checked_sub(DYNAMIC_BASE) else {
            return;
        };
        let relocation = self.mem.read_u64(self.regs.x(26)).unwrap_or(0);
        match offset {
            0x80FC0 if relocation == 0xCFFA8 => eprintln!(
                "trace reloc: dso={:#x} syms={:#x} strings={:#x} r_info={:#x}",
                self.regs.x(24),
                self.regs.x(19),
                self.mem.read_u64(self.regs.x(24) + 0x60).unwrap_or(0),
                self.mem.read_u64(self.regs.x(26) + 8).unwrap_or(0)
            ),
            0x80DA0 if relocation == 0xCFFA8 => eprintln!(
                "trace find_sym: dso={:#x} name={} need_def={}",
                self.regs.x(0),
                self.mem
                    .read_c_string(self.regs.x(1), 64)
                    .unwrap_or_else(|_| "<invalid>".to_string()),
                self.regs.x(2)
            ),
            0x80FD0 | 0x811D8 | 0x80E80 if relocation == 0xCFFA8 => {
                eprintln!("trace w27 checkpoint: pc={:#x} w27={:#x}", pc, self.regs.x(27))
            }
            0x805B4 | 0x805C4 if relocation == 0xCFFA8 => {
                eprintln!("trace gnu_lookup: result={:#x} w27={:#x}", self.regs.x(0), self.regs.x(27))
            }
            0x811DC if relocation == 0xCFFA8 => {
                eprintln!(
                    "trace find_sym result: sym={:#x} dso={:#x} w27={:#x}",
                    self.regs.x(0),
                    self.regs.x(1),
                    self.regs.x(27)
                )
            }
            0x81028 | 0x81034 | 0x8103C | 0x81048 | 0x81050 | 0x81060 | 0x81220 | 0x81268 | 0x812A4 | 0x812D8 | 0x81080
                if relocation == 0xCFFA8 =>
            {
                eprintln!(
                    "trace switch: pc={:#x} w27={:#x} nzcv={:?} x0={:#x} x1={:#x}",
                    pc,
                    self.regs.x(27),
                    self.regs.nzcv,
                    self.regs.x(0),
                    self.regs.x(1)
                )
            }
            0x81368 => {
                let address = self.regs.x(28).wrapping_add(self.regs.x(4));
                if (DYNAMIC_BASE + 0xCFF00..DYNAMIC_BASE + 0xD0000).contains(&address) {
                    eprintln!(
                        "trace symbolic write: address={:#x} value={:#x} x26={:#x} relocation={:#x}",
                        address,
                        self.regs.x(1).wrapping_add(self.regs.x(12)),
                        self.regs.x(26),
                        relocation
                    );
                }
            }
            0x83694 => eprintln!(
                "trace after reloc_all: got={:#x} head={:#x}",
                self.mem.read_u64(DYNAMIC_BASE + 0xCFFA8).unwrap_or(0),
                self.mem.read_u64(DYNAMIC_BASE + 0xD2B98).unwrap_or(0)
            ),
            0x83814 | 0x83818 | 0x8381C => {
                eprintln!("trace environ load: pc={:#x} x1={:#x}", pc, self.regs.x(1))
            }
            _ => {}
        }
    }

    pub(crate) fn compare(&mut self, a: u64, b: u64, is64: bool) -> Result<()> {
        self.arithmetic(a, b, 31, is64, true, true).map(|_| ())
    }

    fn execute(&mut self, insn: u32, pc: u64) -> Result<bool> {
        if matches!(
            insn,
            0xD503201F | 0xD503233F | 0xD503237F | 0xD50323BF | 0xD50323FF | 0xD503241F | 0xD503245F | 0xD503249F | 0xD50324DF
        ) {
            return Ok(false); // NOP; pointer-authentication and branch-target landing pads are inert here
        }
        if insn & 0xFFE0001F == 0xD4000001 {
            return Ok(true); // SVC
        }
        if insn & 0xFFFFFC1F == 0xD65F0000 {
            let target = self.regs.x(((insn >> 5) & 31) as u8);
            self.regs.pc = target;
            return Ok(false); // RET
        }
        if insn & 0xFFFFFC1F == 0xD61F0000 {
            let target = self.regs.x(((insn >> 5) & 31) as u8);
            self.regs.pc = target;
            return Ok(false); // BR
        }
        if insn & 0xFFFFFC1F == 0xD63F0000 {
            let target = self.regs.x(((insn >> 5) & 31) as u8);
            self.regs.set_x(30, pc.wrapping_add(4));
            self.regs.pc = target;
            return Ok(false); // BLR
        }
        if insn & 0xFC000000 == 0x14000000 {
            self.regs.pc = branch_target(pc, insn & 0x03FF_FFFF, 26);
            return Ok(false); // B
        }
        if insn & 0xFC000000 == 0x94000000 {
            self.regs.set_x(30, pc.wrapping_add(4));
            self.regs.pc = branch_target(pc, insn & 0x03FF_FFFF, 26);
            return Ok(false); // BL
        }
        if insn & 0xFF000010 == 0x54000000 {
            if condition_met(&self.regs, (insn & 15) as u8) {
                self.regs.pc = branch_target(pc, (insn >> 5) & 0x7FFFF, 19);
            }
            return Ok(false); // B.cond
        }
        if insn & 0x3B000000 == 0x18000000 {
            return self.load_literal(insn, pc);
        }
        if insn & 0x1F800000 == 0x12800000 {
            return self.move_wide(insn);
        }
        if insn & 0x1F000000 == 0x0A000000 {
            return self.logic_register(insn);
        }
        if insn & 0x1F000000 == 0x0B000000 {
            return self.add_sub_register(insn);
        }
        if insn & 0x1F000000 == 0x11000000 {
            return self.add_sub_immediate(insn);
        }
        if insn & 0x3B000000 == 0x39000000 {
            return self.load_store(insn);
        }
        if let Some(result) = crate::emu::cpu::aarch64::extra::execute(self, insn, pc) {
            return result;
        }
        bail(format!("unimplemented instruction {insn:#010x} at {pc:#x}"))
    }

    fn load_literal(&mut self, insn: u32, pc: u64) -> Result<bool> {
        let is64 = insn & 0x40000000 != 0;
        let address = branch_target(pc, (insn >> 5) & 0x7FFFF, 19);
        let rd = (insn & 31) as u8;
        if is64 {
            let value = self.mem.read_u64(address)?;
            self.regs.set_x(rd, value);
        } else {
            let value = self.mem.read_u32(address)?;
            self.regs.set_x(rd, value as u64);
        }
        Ok(false)
    }

    fn move_wide(&mut self, insn: u32) -> Result<bool> {
        let is64 = insn & 0x8000_0000 != 0;
        let opc = (insn >> 29) & 3;
        let shift = ((insn >> 21) & 3) * 16;
        if !is64 && shift > 16 {
            return bail("a 32-bit move-wide instruction cannot shift by 32 or 48");
        }
        let imm = (((insn >> 5) & 0xFFFF) as u64) << shift;
        let rd = (insn & 31) as u8;
        let mask = width_mask(is64);
        let value = match opc {
            0 => (!imm) & mask,                                          // MOVN
            2 => imm & mask,                                             // MOVZ
            3 => (self.regs.x(rd) & !(0xFFFFu64 << shift) | imm) & mask, // MOVK
            _ => return bail("move-wide opcode 1 does not exist"),
        };
        self.regs.set_x(rd, value);
        Ok(false)
    }

    fn logic_register(&mut self, insn: u32) -> Result<bool> {
        let is64 = insn & 0x8000_0000 != 0;
        let opc = (insn >> 29) & 3;
        let mask = width_mask(is64);
        let shift = (insn >> 22) & 3;
        let amount = (insn >> 10) & 0x3F;
        let mut rm = shift_register(self.regs.x(((insn >> 16) & 31) as u8), shift, amount, is64)?;
        if insn & 0x0020_0000 != 0 {
            rm = !rm & mask; // BIC/ORN/EON/BICS invert the second operand
        }
        let rn = self.regs.x(((insn >> 5) & 31) as u8);
        let rd = (insn & 31) as u8;
        let result = match opc {
            0 | 3 => rn & rm, // AND / ANDS
            1 => rn | rm,     // ORR (also the MOV register alias)
            2 => rn ^ rm,     // EOR
            _ => unreachable!("the opcode field is two bits wide"),
        } & mask;
        self.regs.set_x(rd, result);
        if opc == 3 {
            self.regs.nzcv.negative = result & sign_bit(is64) != 0;
            self.regs.nzcv.zero = result == 0;
            self.regs.nzcv.carry = false;
            self.regs.nzcv.overflow = false;
        }
        Ok(false)
    }

    fn add_sub_register(&mut self, insn: u32) -> Result<bool> {
        let is64 = insn & 0x8000_0000 != 0;
        let subtract = insn & 0x4000_0000 != 0;
        let set_flags = insn & 0x2000_0000 != 0;
        let raw_rm = self.regs.x(((insn >> 16) & 31) as u8);
        let rm = if insn & 0x0020_0000 != 0 {
            let option = (insn >> 13) & 7;
            let amount = (insn >> 10) & 7;
            if amount > 4 {
                return bail("add/sub-extended shift amount exceeds four");
            }
            extend_register(raw_rm, option)? << amount
        } else {
            let shift = (insn >> 22) & 3;
            let amount = (insn >> 10) & 0x3F;
            shift_register(raw_rm, shift, amount, is64)?
        };
        let rn = self.regs.x(((insn >> 5) & 31) as u8);
        let rd = (insn & 31) as u8;
        self.arithmetic(rn, rm, rd, is64, subtract, set_flags).map(|_| false)
    }

    fn add_sub_immediate(&mut self, insn: u32) -> Result<bool> {
        let is64 = insn & 0x8000_0000 != 0;
        let subtract = insn & 0x4000_0000 != 0;
        let set_flags = insn & 0x2000_0000 != 0;
        let mut imm = ((insn >> 10) & 0xFFF) as u64;
        if insn & 0x0040_0000 != 0 {
            imm <<= 12;
        }
        // The immediate forms address SP, not XZR, in both the Rn and (flagless) Rd positions.
        let rn_index = ((insn >> 5) & 31) as u8;
        let rn = if rn_index == 31 { self.regs.sp } else { self.regs.x(rn_index) };
        let rd = (insn & 31) as u8;
        let rd_is_sp = rd == 31 && !set_flags;
        // A destination of SP must not also clobber a general register; register 31 discards writes in this context.
        let result = self.arithmetic(rn, imm, if rd_is_sp { 31 } else { rd }, is64, subtract, set_flags)?;
        if rd_is_sp {
            self.regs.sp = result;
        }
        Ok(false)
    }

    fn arithmetic(&mut self, a: u64, b: u64, rd: u8, is64: bool, subtract: bool, set_flags: bool) -> Result<u64> {
        let mask = width_mask(is64);
        let a = a & mask;
        let b = b & mask;
        let (result, carry, overflow) = if subtract {
            let result = a.wrapping_sub(b) & mask;
            (result, a >= b, ((a ^ b) & (a ^ result) & sign_bit(is64)) != 0)
        } else {
            let result = a.wrapping_add(b) & mask;
            (result, result < a, (!(a ^ b) & (a ^ result) & sign_bit(is64)) != 0)
        };
        self.regs.set_x(rd, result);
        if set_flags {
            self.regs.nzcv.negative = result & sign_bit(is64) != 0;
            self.regs.nzcv.zero = result == 0;
            self.regs.nzcv.carry = carry;
            self.regs.nzcv.overflow = overflow;
        }
        Ok(result)
    }

    fn load_store(&mut self, insn: u32) -> Result<bool> {
        if insn & 0x0400_0000 != 0 {
            return crate::emu::cpu::aarch64::extra::vector_unsigned(self, insn);
        }
        let size = (insn >> 30) & 3;
        let opc = (insn >> 22) & 3;
        let offset = (((insn >> 10) & 0xFFF) as u64) << size;
        let rn_index = ((insn >> 5) & 31) as u8;
        let base = if rn_index == 31 { self.regs.sp } else { self.regs.x(rn_index) };
        let address = base.wrapping_add(offset);
        let rt = (insn & 31) as u8;
        if opc == 0 {
            let value = self.regs.x(rt);
            match size {
                0 => self.mem.write_u8(address, value as u8)?,
                1 => self.mem.write_u16(address, value as u16)?,
                2 => self.mem.write_u32(address, value as u32)?,
                _ => self.mem.write_u64(address, value)?,
            }
            return Ok(false);
        }
        if size == 3 && opc == 2 {
            return Ok(false); // PRFM: a prefetch hint with no architectural effect here
        }
        if opc == 3 && size >= 2 {
            return bail("unallocated signed load encoding");
        }
        let raw = match size {
            0 => self.mem.read_u8(address)? as u64,
            1 => self.mem.read_u16(address)? as u64,
            2 => self.mem.read_u32(address)? as u64,
            _ => self.mem.read_u64(address)?,
        };
        let width = 8 << size;
        let signed = ((raw << (64 - width)) as i64 >> (64 - width)) as u64;
        let value = match opc {
            1 => raw,
            2 => signed,
            3 => signed & u32::MAX as u64,
            _ => return bail("unallocated load opcode"),
        };
        self.regs.set_x(rt, value);
        Ok(false)
    }
}

/// Returns the guest address of the program-header table when the file bytes are covered by a PT_LOAD segment.
fn program_header_address(elf: &Elf, load_bias: u64) -> Result<u64> {
    let table_size = (elf.header.program_entry_size as u64)
        .checked_mul(elf.header.program_count as u64)
        .ok_or_else(|| Error::new("ELF program-header table size wraps around"))?;
    let table_end = elf
        .header
        .program_offset
        .checked_add(table_size)
        .ok_or_else(|| Error::new("ELF program-header table wraps around"))?;
    for program in &elf.programs {
        if program.kind != 1 {
            continue;
        }
        let file_end = program
            .offset
            .checked_add(program.file_size)
            .ok_or_else(|| Error::new("ELF load segment file range wraps around"))?;
        if elf.header.program_offset >= program.offset && table_end <= file_end {
            return load_bias
                .checked_add(program.virtual_address)
                .and_then(|base| base.checked_add(elf.header.program_offset - program.offset))
                .ok_or_else(|| Error::new("ELF program-header guest address wraps around"));
        }
    }
    bail("ELF program headers are not covered by a PT_LOAD segment")
}

/// Builds the System V process-entry stack: real argv, an empty environment, the loader's auxv, identity/page-size
/// entries, a deterministic random source and AT_EXECFN. Strings live above the aligned pointer/vector area.
fn initialize_linux_stack(mem: &mut Memory, arguments: &[String], auxv: &[(u64, u64)]) -> Result<u64> {
    if arguments.is_empty() {
        return bail("guest argv must contain at least argv[0]");
    }
    let top = STACK_BASE + STACK_SIZE;
    let random = top - 32;
    mem.initialize(random, b"aemu-deterministic")?;
    let mut cursor = random;
    let mut addresses = Vec::with_capacity(arguments.len());
    for argument in arguments.iter().rev() {
        cursor = cursor
            .checked_sub(argument.len() as u64 + 1)
            .ok_or_else(|| Error::new("guest argument strings wrap the stack address"))?;
        mem.initialize(cursor, argument.as_bytes())?;
        mem.write_u8(cursor + argument.len() as u64, 0)?;
        addresses.push(cursor);
    }
    addresses.reverse();

    let mut words = vec![arguments.len() as u64];
    words.extend(addresses.iter().copied());
    words.push(0); // argv terminator
    words.push(0); // empty envp terminator
    for (key, value) in auxv {
        words.push(*key);
        words.push(*value);
    }
    for (key, value) in [
        (AT_PAGESZ, 4096),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_SECURE, 0),
        (AT_RANDOM, random),
        (AT_EXECFN, addresses[0]),
        (0, 0),
    ] {
        words.push(key);
        words.push(value);
    }
    let vector_size = (words.len() * 8) as u64;
    let sp = cursor
        .checked_sub(vector_size)
        .ok_or_else(|| Error::new("guest initial stack vector wraps around"))?
        & !0xF;
    if sp < STACK_BASE {
        return bail("guest arguments and auxv exceed the initial stack");
    }
    for (index, value) in words.into_iter().enumerate() {
        mem.write_u64(sp + index as u64 * 8, value)?;
    }
    Ok(sp)
}

fn extend_register(value: u64, option: u32) -> Result<u64> {
    Ok(match option {
        0 => value & 0xFF,
        1 => value & 0xFFFF,
        2 => value & u32::MAX as u64,
        3 => value,
        4 => (value as u8 as i8) as i64 as u64,
        5 => (value as u16 as i16) as i64 as u64,
        6 => (value as u32 as i32) as i64 as u64,
        7 => value,
        _ => return bail("unknown add/sub-register extension"),
    })
}

fn shift_register(value: u64, shift: u32, amount: u32, is64: bool) -> Result<u64> {
    let mask = width_mask(is64);
    let width = if is64 { 64 } else { 32 };
    if amount >= width {
        return bail("register shift amount exceeds its operand width");
    }
    let value = value & mask;
    Ok(match shift {
        0 => (value << amount) & mask, // LSL
        1 => value >> amount,          // LSR
        2 => {
            if is64 {
                ((value as i64) >> amount) as u64
            } else {
                ((value as u32 as i32) >> amount) as u32 as u64
            }
        }
        _ => {
            if is64 {
                value.rotate_right(amount)
            } else {
                (value as u32).rotate_right(amount) as u64
            }
        }
    })
}

fn width_mask(is64: bool) -> u64 {
    if is64 {
        u64::MAX
    } else {
        u32::MAX as u64
    }
}

fn sign_bit(is64: bool) -> u64 {
    if is64 {
        1 << 63
    } else {
        1 << 31
    }
}

/// PC-relative targets are a signed immediate scaled by four, relative to the branch's own address.
pub(crate) fn branch_target(pc: u64, immediate: u32, bits: u32) -> u64 {
    let scaled = (immediate as i64) << 2;
    let signed = (scaled << (64 - bits - 2)) >> (64 - bits - 2);
    pc.wrapping_add(signed as u64)
}

pub(crate) fn condition_met(regs: &Registers, cond: u8) -> bool {
    let f = &regs.nzcv;
    match cond {
        0 => f.zero,                               // EQ
        1 => !f.zero,                              // NE
        2 => f.carry,                              // CS/HS
        3 => !f.carry,                             // CC/LO
        4 => f.negative,                           // MI
        5 => !f.negative,                          // PL
        6 => f.overflow,                           // VS
        7 => !f.overflow,                          // VC
        8 => f.carry && !f.zero,                   // HI
        9 => !f.carry || f.zero,                   // LS
        10 => f.negative == f.overflow,            // GE
        11 => f.negative != f.overflow,            // LT
        12 => !f.zero && f.negative == f.overflow, // GT
        13 => f.zero || f.negative != f.overflow,  // LE
        _ => true,                                 // AL / NV
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine_with_code(code: &[u32]) -> Machine {
        let mut mem = Memory::new();
        mem.map(0x1000, 4096, READ | EXEC).unwrap();
        mem.map(0x2000, 4096, READ | WRITE).unwrap();
        mem.map(0x7000, 4096, READ | WRITE).unwrap();
        let bytes: Vec<u8> = code.iter().flat_map(|word| word.to_le_bytes()).collect();
        mem.initialize(0x1000, &bytes).unwrap();
        Machine::new(mem, 0x1000, 0x8000)
    }

    fn run_until_svc(machine: &mut Machine) {
        let (steps, stop) = machine.run(10_000).unwrap();
        assert_eq!(Stop::Syscall, stop, "the program did not reach its SVC (after {steps} steps)");
    }

    #[test]
    fn subtraction_flags_cover_borrow_zero_and_signed_overflow() {
        // 0 - 1 = -1: N set, Z clear, C clear (borrow), V clear.
        let mut machine = machine_with_code(&[0xD2800000, 0xD2800021, 0xEB01001F, 0xD4000001]); // subs xzr, x0, x1
        run_until_svc(&mut machine);
        assert!(machine.regs.nzcv.negative);
        assert!(!machine.regs.nzcv.zero);
        assert!(!machine.regs.nzcv.carry);
        assert!(!machine.regs.nzcv.overflow);

        // 0 - 0 = 0: Z and C set.
        let mut machine = machine_with_code(&[0xD2800000, 0xEB00001F, 0xD4000001]); // subs xzr, x0, x0
        run_until_svc(&mut machine);
        assert!(machine.regs.nzcv.zero);
        assert!(machine.regs.nzcv.carry);
        assert!(!machine.regs.nzcv.negative);

        // movz x0, #0x8000, lsl #48; movz x1, #1; subs xzr, x0, x1: 0x8000.. - 1 = 0x7FFF.. => V set, C set.
        let mut machine = machine_with_code(&[0xD2F00000, 0xD2800021, 0xEB01001F, 0xD4000001]);
        run_until_svc(&mut machine);
        assert!(machine.regs.nzcv.overflow);
        assert!(machine.regs.nzcv.carry);
        assert!(!machine.regs.nzcv.negative);
    }

    #[test]
    fn addition_flags_cover_carry_and_zero() {
        // movn x0, #0 (u64::MAX); movz x1, #1; adds x0, x0, x1 => 0 with carry out.
        let mut machine = machine_with_code(&[0x92800000, 0xD2800021, 0xAB010000, 0xD4000001]);
        run_until_svc(&mut machine);
        assert_eq!(0, machine.regs.x(0));
        assert!(machine.regs.nzcv.zero);
        assert!(machine.regs.nzcv.carry);
        assert!(!machine.regs.nzcv.overflow);
    }

    #[test]
    fn conditional_branches_follow_the_flags() {
        // cmp x0, #0 with x0 = 0: b.eq skips the movz x1, #1, so x1 stays 0.
        let mut machine = machine_with_code(&[
            0xD2800000, // movz x0, #0
            0xF100001F, // cmp x0, #0
            0x54000040, // b.eq +2 instructions (index 2 -> index 4, imm19 = 2, cond EQ = 0)
            0xD2800021, // movz x1, #1 (skipped)
            0xD4000001, // svc
        ]);
        run_until_svc(&mut machine);
        assert_eq!(0, machine.regs.x(1));

        // With x0 = 1 the same branch is not taken and x1 becomes 1.
        let mut machine = machine_with_code(&[0xD2800020, 0xF100001F, 0x54000040, 0xD2800021, 0xD4000001]);
        run_until_svc(&mut machine);
        assert_eq!(1, machine.regs.x(1));
    }

    #[test]
    fn shifted_register_forms_apply_their_shift_before_the_operation() {
        let mut machine = machine_with_code(&[
            0xD2800020, // movz x0, #1
            0x8B000FE1, // add x1, xzr, x0, lsl #3 => 8 (amount = 3 at bits 15..10)
            0xD2801000, // movz x0, #0x80
            0xAA400FE2, // mov x2, x0, lsr #3 => 0x10 (ORR with a shifted source)
            0xD4000001, // svc
        ]);
        run_until_svc(&mut machine);
        assert_eq!(8, machine.regs.x(1));
        assert_eq!(0x10, machine.regs.x(2));
    }

    #[test]
    fn sp_immediate_updates_do_not_clobber_general_registers() {
        let mut machine = machine_with_code(&[
            0xD2800DE0, // movz x0, #111
            0xD100C3FF, // sub sp, sp, #0x30
            0x9100C3FF, // add sp, sp, #0x30
            0xD4000001, // svc
        ]);
        run_until_svc(&mut machine);
        assert_eq!(111, machine.regs.x(0));
        assert_eq!(0x8000, machine.regs.sp);
    }

    #[test]
    fn unsigned_immediate_loads_select_signedness_from_the_opc_field() {
        let mut machine = machine_with_code(&[
            0xD2840000, // movz x0, #0x2000
            0xB9800002, // ldrsw x2, [x0]
            0x39801003, // ldrsb x3, [x0, #4]
            0x39C01005, // ldrsb w5, [x0, #4]
            0x39401404, // ldrb  w4, [x0, #5]
            0x79801006, // ldrsh x6, [x0, #8]
            0x79C01007, // ldrsh w7, [x0, #8]
            0xD4000001, // svc
        ]);
        machine.mem.write_u32(0x2000, 0xFFFF_8000).unwrap();
        machine.mem.write_u8(0x2004, 0x80).unwrap();
        machine.mem.write_u8(0x2005, 0xFF).unwrap();
        machine.mem.write_u16(0x2008, 0x8001).unwrap();
        run_until_svc(&mut machine);
        assert_eq!(0xFFFF_FFFF_FFFF_8000, machine.regs.x(2));
        assert_eq!(0xFFFF_FFFF_FFFF_FF80, machine.regs.x(3));
        assert_eq!(0x0000_0000_FFFF_FF80, machine.regs.x(5));
        assert_eq!(0xFF, machine.regs.x(4));
        assert_eq!(0xFFFF_FFFF_FFFF_8001, machine.regs.x(6));
        assert_eq!(0x0000_0000_FFFF_8001, machine.regs.x(7));
        assert_eq!(0xFFFF_8000, machine.mem.read_u32(0x2000).unwrap());
    }

    #[test]
    fn extended_register_add_applies_uxtw_and_the_small_shift() {
        let mut machine = machine_with_code(&[
            0xD2800040, // movz x0, #2
            0xD2800061, // movz x1, #3
            0x8B214402, // add x2, x0, w1, uxtw #1 => 2 + (3 << 1) = 8
            0xD4000001, // svc
        ]);
        run_until_svc(&mut machine);
        assert_eq!(8, machine.regs.x(2));
    }

    fn auxv_value(memory: &Memory, sp: u64, argc: u64, key: u64) -> Option<u64> {
        let mut at = sp + (argc + 3) * 8;
        loop {
            let current = memory.read_u64(at).unwrap();
            let value = memory.read_u64(at + 8).unwrap();
            if current == 0 {
                return None;
            }
            if current == key {
                return Some(value);
            }
            at += 16;
        }
    }

    #[test]
    fn linux_initial_stack_contains_real_argv_and_auxv() {
        let mut memory = Memory::new();
        memory.map(STACK_BASE, STACK_SIZE, READ | WRITE).unwrap();
        let arguments = vec!["ld.so".to_string(), "--library-path".to_string(), "./prog".to_string()];
        let sp = initialize_linux_stack(&mut memory, &arguments, &[(AT_PHDR, 0x4000_0040), (AT_BASE, 0)]).unwrap();
        assert_eq!(3, memory.read_u64(sp).unwrap());
        assert_eq!("ld.so", memory.read_c_string(memory.read_u64(sp + 8).unwrap(), 16).unwrap());
        assert_eq!(
            "--library-path",
            memory.read_c_string(memory.read_u64(sp + 16).unwrap(), 32).unwrap()
        );
        assert_eq!("./prog", memory.read_c_string(memory.read_u64(sp + 24).unwrap(), 16).unwrap());
        assert_eq!(0, memory.read_u64(sp + 32).unwrap());
        assert_eq!(0, memory.read_u64(sp + 40).unwrap());
        assert_eq!(0x4000_0040, auxv_value(&memory, sp, 3, AT_PHDR).unwrap());
        assert_eq!(0, auxv_value(&memory, sp, 3, AT_BASE).unwrap());
        assert_eq!(4096, auxv_value(&memory, sp, 3, AT_PAGESZ).unwrap());
        let execfn = auxv_value(&memory, sp, 3, AT_EXECFN).unwrap();
        assert_eq!(execfn, memory.read_u64(sp + 8).unwrap());
        assert_eq!(0, auxv_value(&memory, sp, 3, AT_SECURE).unwrap());
    }

    #[test]
    fn et_dyn_loads_at_a_bias_with_program_headers_and_entry_in_auxv() {
        let mut bytes = vec![0u8; 512];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        bytes[18..20].copy_from_slice(&183u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x100u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        bytes[68..72].copy_from_slice(&5u32.to_le_bytes());
        bytes[96..104].copy_from_slice(&512u64.to_le_bytes());
        bytes[104..112].copy_from_slice(&512u64.to_le_bytes());
        bytes[112..120].copy_from_slice(&4096u64.to_le_bytes());
        bytes[120..124].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        bytes[124..128].copy_from_slice(&6u32.to_le_bytes());
        bytes[128..136].copy_from_slice(&0x1C0u64.to_le_bytes());
        bytes[136..144].copy_from_slice(&0x2000u64.to_le_bytes());
        bytes[152..160].copy_from_slice(&16u64.to_le_bytes());
        bytes[160..168].copy_from_slice(&16u64.to_le_bytes());
        bytes[168..176].copy_from_slice(&8u64.to_le_bytes());
        bytes[256..260].copy_from_slice(&0xD503201Fu32.to_le_bytes());
        let arguments = vec!["/ld.so".to_string(), "./prog".to_string()];
        let (machine, initial_brk) = Machine::from_elf_with_args(&bytes, &arguments).unwrap();
        assert_eq!(DYNAMIC_BASE + 0x100, machine.regs.pc);
        assert_eq!(DYNAMIC_BASE + 0x1000, initial_brk);
        assert_eq!(2, machine.mem.read_u64(machine.regs.sp).unwrap());
        assert_eq!(DYNAMIC_BASE + 64, auxv_value(&machine.mem, machine.regs.sp, 2, AT_PHDR).unwrap());
        assert_eq!(56, auxv_value(&machine.mem, machine.regs.sp, 2, AT_PHENT).unwrap());
        assert_eq!(2, auxv_value(&machine.mem, machine.regs.sp, 2, AT_PHNUM).unwrap());
        assert_eq!(0, auxv_value(&machine.mem, machine.regs.sp, 2, AT_BASE).unwrap());
        assert_eq!(
            DYNAMIC_BASE + 0x100,
            auxv_value(&machine.mem, machine.regs.sp, 2, AT_ENTRY).unwrap()
        );
        let mut instruction = [0; 4];
        machine.mem.fetch(machine.regs.pc, &mut instruction).unwrap();
        assert_eq!(0xD503201F, u32::from_le_bytes(instruction));
    }

    #[test]
    fn unknown_instructions_fail_closed() {
        let mut machine = machine_with_code(&[0x00000000]);
        let error = machine.step().unwrap_err().to_string();
        assert!(error.contains("unimplemented instruction"), "unexpected error: {error}");
    }
}
