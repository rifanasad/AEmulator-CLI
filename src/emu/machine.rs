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

    /// Loads a static ELF into fresh memory: PT_LOAD segments get their flags, a 1 MiB stack is mapped, and the
    /// program break starts after the highest segment page. Returns the machine and the initial program break.
    pub fn from_elf(bytes: &[u8]) -> Result<(Self, u64)> {
        let elf = Elf::parse(bytes)?;
        let mut mem = Memory::new();
        let mut highest = 0u64;
        for program in &elf.programs {
            if program.kind != 1 {
                continue;
            }
            if program.memory_size == 0 {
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
            mem.map(program.virtual_address, program.memory_size, permissions)?;
            let start = usize::try_from(program.offset).map_err(|_| Error::new("ELF segment offset is too large"))?;
            let end = start
                .checked_add(program.file_size as usize)
                .ok_or_else(|| Error::new("ELF segment range wraps around"))?;
            let data = bytes
                .get(start..end)
                .ok_or_else(|| Error::new("ELF segment data extends beyond the file"))?;
            mem.initialize(program.virtual_address, data)?;
            let segment_end = program
                .virtual_address
                .checked_add(program.memory_size)
                .ok_or_else(|| Error::new("ELF segment address wraps around"))?;
            highest = highest.max(segment_end);
        }
        mem.map(STACK_BASE, STACK_SIZE, READ | WRITE)?;
        let initial_sp = initialize_linux_stack(&mut mem)?;
        let initial_brk = (highest + 4095) & !4095;
        Ok((Self::new(mem, elf.header.entry, initial_sp), initial_brk))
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
        if size == 3 {
            if opc == 2 {
                return Ok(false); // PRFM: a prefetch hint with no architectural effect here
            }
            return bail("unallocated load encoding for a 64-bit operand");
        }
        if size == 2 && opc == 3 {
            return bail("unallocated 32-bit signed load encoding");
        }
        let raw = match size {
            0 => self.mem.read_u8(address)? as u64,
            1 => self.mem.read_u16(address)? as u64,
            _ => self.mem.read_u32(address)? as u64,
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

/// Builds the System V process-entry stack: one argument, an empty environment, and the small auxv set a libc
/// needs for page size, identity, a deterministic random source and the executable name.
fn initialize_linux_stack(mem: &mut Memory) -> Result<u64> {
    let top = STACK_BASE + STACK_SIZE;
    let sp = top - 256;
    let name = top - 64;
    let random = top - 32;
    mem.initialize(name, b"aemu\0")?;
    mem.initialize(random, b"aemu-deterministic")?;
    let entries = [
        (0, 1),       // argc
        (8, name),    // argv[0]
        (16, 0),      // argv terminator
        (24, 0),      // envp terminator
        (32, 6),      // AT_PAGESZ
        (40, 4096),
        (48, 11),     // AT_UID
        (56, 0),
        (64, 12),     // AT_EUID
        (72, 0),
        (80, 13),     // AT_GID
        (88, 0),
        (96, 14),     // AT_EGID
        (104, 0),
        (112, 25),    // AT_RANDOM
        (120, random),
        (128, 31),    // AT_EXECFN
        (136, name),
        (144, 0),     // AT_NULL
        (152, 0),
    ];
    for (offset, value) in entries {
        mem.write_u64(sp + offset, value)?;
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

    #[test]
    fn linux_initial_stack_contains_argv_and_auxv() {
        let mut memory = Memory::new();
        memory.map(STACK_BASE, STACK_SIZE, READ | WRITE).unwrap();
        let sp = initialize_linux_stack(&mut memory).unwrap();
        assert_eq!(1, memory.read_u64(sp).unwrap());
        let name = memory.read_u64(sp + 8).unwrap();
        assert_eq!("aemu", memory.read_c_string(name, 16).unwrap());
        assert_eq!(6, memory.read_u64(sp + 32).unwrap());
        assert_eq!(4096, memory.read_u64(sp + 40).unwrap());
        assert_eq!(0, memory.read_u64(sp + 144).unwrap());
        assert_eq!(0, memory.read_u64(sp + 152).unwrap());
    }

    #[test]
    fn unknown_instructions_fail_closed() {
        let mut machine = machine_with_code(&[0x00000000]);
        let error = machine.step().unwrap_err().to_string();
        assert!(error.contains("unimplemented instruction"), "unexpected error: {error}");
    }
}
