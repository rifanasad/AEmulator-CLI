//! Additional AArch64 forms needed by compiler-generated programs (milestone E3).
//!
//! The E1 interpreter in `machine.rs` tries its small core first, then offers the word here. Returning `None`
//! means "not one of these encodings"; the caller still fails closed on genuinely unknown instructions.

use crate::emu::machine::{branch_target, condition_met, Machine};
use crate::error::{bail, Result};

pub(crate) fn execute(machine: &mut Machine, insn: u32, pc: u64) -> Option<Result<bool>> {
    if insn & 0x1F00_0000 == 0x1000_0000 {
        return Some(address_relative(machine, insn, pc));
    }
    if insn & 0xFF00_0000 == 0xD500_0000 && insn & 0xFFFF_F01F == 0xD503_301F {
        let opc2 = (insn >> 5) & 7;
        if matches!(opc2, 4..=6) {
            return Some(Ok(false)); // DSB, DMB, ISB: single-core cooperative scheduling needs no barrier
        }
    }
    if insn & 0xFFFF_F01F == 0xD503_201F {
        return Some(Ok(false)); // YIELD, WFE, WFI, SEV, SEVL and the other architectural hints
    }
    if insn == 0xD503_3F5F {
        machine.regs.exclusive = None;
        return Some(Ok(false)); // CLREX
    }
    if insn & 0x3F00_0000 == 0x0800_0000 && (insn >> 21) & 1 == 0 {
        return Some(exclusive_or_ordered(machine, insn));
    }
    if insn & 0xBF00_FC00 == 0x0E00_0C00 {
        return Some(duplicate_lane(machine, insn));
    }
    if insn & 0xBF00_FC00 == 0x0E00_3C00 {
        return Some(move_lane_to_register(machine, insn));
    }
    if insn & 0x7E00_0000 == 0x3600_0000 {
        return Some(test_bit_branch(machine, insn, pc));
    }
    if insn & 0x7E00_0000 == 0x3400_0000 {
        return Some(compare_branch(machine, insn, pc));
    }
    if insn & 0x3A00_0000 == 0x2800_0000 {
        return Some(load_store_pair(machine, insn));
    }
    if insn & 0xFFFF_FFE0 == 0xD53B_00E0 {
        let rt = (insn & 31) as u8;
        machine.regs.set_x(rt, 0); // DCZID_EL0 = 0 selects the ordinary memset path, not DC ZVA
        return Some(Ok(false));
    }
    if insn & 0xFFFF_FFE0 == 0xD51B_D040 {
        let rt = (insn & 31) as u8;
        machine.regs.tpidr = machine.regs.x(rt);
        return Some(Ok(false));
    }
    if insn & 0xFFFF_FFE0 == 0xD53B_D040 {
        let rt = (insn & 31) as u8;
        machine.regs.set_x(rt, machine.regs.tpidr);
        return Some(Ok(false));
    }
    if insn & 0x1FE0_0000 == 0x1A40_0000 {
        return Some(conditional_compare(machine, insn));
    }
    if insn & 0x1F00_0000 == 0x1200_0000 {
        return Some(logical_immediate(machine, insn));
    }
    if insn & 0x1F00_0000 == 0x1B00_0000 {
        return Some(multiply_add(machine, insn));
    }
    if insn & 0x1FE0_FC00 == 0x1AC0_0800 || insn & 0x1FE0_FC00 == 0x1AC0_0C00 {
        return Some(divide(machine, insn));
    }
    if insn & 0x7FE0_0000 == 0x1AC0_0000 && ((insn >> 10) & 0x3F) >= 8 {
        return Some(data_processing_two_source(machine, insn));
    }
    if insn & 0x1FE0_0000 == 0x1A00_0000 && (insn >> 10) & 0x3F == 0 {
        return Some(add_sub_carry(machine, insn));
    }
    if insn & 0xFFFF_FC00 == 0xDAC0_1000 || insn & 0xFFFF_FC00 == 0x5AC0_1000 {
        return Some(count_leading_zeros(machine, insn));
    }
    if insn & 0x7FA0_0000 == 0x1380_0000 {
        return Some(extract_register(machine, insn));
    }
    if insn & 0x9FF8_0400 == 0x0F00_0400 {
        return Some(move_immediate_vector(machine, insn));
    }
    if insn & 0xBF20_FC00 == 0x0E20_1C00 {
        return Some(vector_orr(machine, insn));
    }
    if insn & 0xFFFF_FFE0 == 0xD53B_4400 || insn & 0xFFFF_FFE0 == 0xD53B_4420 {
        machine.regs.set_x((insn & 31) as u8, 0); // FPCR/FPSR read as zero: default rounding, no exception flags
        return Some(Ok(false));
    }
    if insn & 0xFFFF_FFE0 == 0xD51B_4400 || insn & 0xFFFF_FFE0 == 0xD51B_4420 {
        return Some(Ok(false)); // FPCR/FPSR writes are accepted and ignored for the same reason
    }
    if insn & 0xFE20_CC00 == 0x1E20_0800 {
        return Some(fp_two_source(machine, insn));
    }
    if insn & 0xFF20_1FE0 == 0x1E20_1000 {
        return Some(move_immediate_fp(machine, insn));
    }
    if insn & 0x7F20_FC00 == 0x1E20_0000 {
        return Some(move_general_fp(machine, insn));
    }
    if insn & 0x1FE0_0000 == 0x1A80_0000 {
        return Some(select(machine, insn));
    }
    if insn & 0x1F80_0000 == 0x1300_0000 {
        return Some(bitfield(machine, insn));
    }
    if insn & 0x3B20_0000 == 0x3820_0000 && insn & 0x0C00 == 0x0800 {
        return Some(register_offset(machine, insn));
    }
    if insn & 0x3B00_0000 == 0x3800_0000 {
        return Some(unscaled(machine, insn));
    }
    None
}

fn duplicate_lane(machine: &mut Machine, insn: u32) -> Result<bool> {
    let imm5 = (insn >> 16) & 31;
    if imm5 == 0 {
        return bail("DUP has a zero element selector");
    }
    let size = imm5.trailing_zeros();
    let element_bytes = 1u64 << size;
    let lanes = if insn & 0x4000_0000 != 0 {
        16 / element_bytes
    } else {
        8 / element_bytes
    };
    let rn = machine.regs.x(((insn >> 5) & 31) as u8);
    let element_mask = if element_bytes == 8 {
        u64::MAX
    } else {
        (1u64 << (element_bytes * 8)) - 1
    };
    let element = rn & element_mask;
    let mut vector = [0u64; 2];
    for lane in 0..lanes {
        let bit = lane * element_bytes * 8;
        vector[(bit / 64) as usize] |= element << (bit % 64);
    }
    let rd = (insn & 31) as u8;
    machine.regs.set_v(rd, vector);
    Ok(false)
}

fn move_lane_to_register(machine: &mut Machine, insn: u32) -> Result<bool> {
    let imm5 = (insn >> 16) & 31;
    if imm5 == 0 {
        return bail("UMOV has a zero element selector");
    }
    let size = imm5.trailing_zeros();
    let element_bytes = 1u64 << size;
    let lane = (imm5 >> (size + 1)) as u64;
    if lane >= 16 / element_bytes {
        return bail("UMOV lane is outside its vector");
    }
    let vector = machine.regs.v(((insn >> 5) & 31) as u8);
    let bit = lane * element_bytes * 8;
    let element_mask = if element_bytes == 8 {
        u64::MAX
    } else {
        (1u64 << (element_bytes * 8)) - 1
    };
    let value = (vector[(bit / 64) as usize] >> (bit % 64)) & element_mask;
    let rd = (insn & 31) as u8;
    machine.regs.set_x(rd, value);
    Ok(false)
}

fn test_bit_branch(machine: &mut Machine, insn: u32, pc: u64) -> Result<bool> {
    let bit = ((insn >> 31) << 5) | ((insn >> 19) & 31);
    let nonzero = insn & 0x0100_0000 != 0;
    let rt = (insn & 31) as u8;
    let set = (machine.regs.x(rt) >> bit) & 1 != 0;
    if set == nonzero {
        machine.regs.pc = branch_target(pc, (insn >> 5) & 0x3FFF, 14);
    }
    Ok(false)
}

pub(crate) fn vector_unsigned(machine: &mut Machine, insn: u32) -> Result<bool> {
    let size = (insn >> 30) & 3;
    let scale = if size == 0 { 4 } else { size };
    let offset = (((insn >> 10) & 0xFFF) as u64) << scale;
    let rn = ((insn >> 5) & 31) as u8;
    let base = if rn == 31 { machine.regs.sp } else { machine.regs.x(rn) };
    vector_transfer(machine, insn, base.wrapping_add(offset))
}

fn vector_transfer(machine: &mut Machine, insn: u32, address: u64) -> Result<bool> {
    let size = (insn >> 30) & 3;
    let width = if size == 0 { 16u64 } else { 1u64 << size };
    let load = insn & 0x0040_0000 != 0;
    let rt = (insn & 31) as u8;
    if load {
        let mut vector = [0u64; 2];
        for (index, slot) in vector.iter_mut().enumerate().take((width / 8) as usize) {
            *slot = machine.mem.read_u64(address + index as u64 * 8)?;
        }
        machine.regs.set_v(rt, vector);
    } else {
        let vector = machine.regs.v(rt);
        for index in 0..width / 8 {
            machine.mem.write_u64(address + index * 8, vector[index as usize])?;
        }
    }
    Ok(false)
}

/// Load/store exclusive (LDXR/LDAXR/STXR/STLXR) and single-copy ordered accesses (LDAR/STLR).
/// Field layout: size[31:30] 001000[29:24] o2[23] L[22] o1[21] Rs[20:16] o0[15] Rt2[14:10] Rn[9:5] Rt[4:0].
fn exclusive_or_ordered(machine: &mut Machine, insn: u32) -> Result<bool> {
    let size = (insn >> 30) & 3;
    let ordered = (insn >> 23) & 1 != 0;
    let load = (insn >> 22) & 1 != 0;
    let rs = ((insn >> 16) & 31) as u8;
    let rt2 = (insn >> 10) & 31;
    let rn = ((insn >> 5) & 31) as u8;
    let rt = (insn & 31) as u8;
    let acquire_release = (insn >> 15) & 1 != 0;
    if rt2 != 31 || rn == 31 {
        return bail("unsupported exclusive pair or SP-based exclusive encoding");
    }
    let address = machine.regs.x(rn);
    if ordered {
        if rs != 31 || !acquire_release {
            return bail("unallocated ordered load/store encoding");
        }
        if load {
            let value = read_sized(machine, address, size)?;
            machine.regs.set_x(rt, value);
        } else {
            let value = machine.regs.x(rt);
            write_sized(machine, address, size, value)?;
        }
        return Ok(false);
    }
    if load {
        if rs != 31 {
            return bail("unallocated load-exclusive encoding");
        }
        let value = read_sized(machine, address, size)?;
        machine.regs.exclusive = Some(address);
        machine.regs.set_x(rt, value);
        return Ok(false);
    }
    if rs == 31 {
        return bail("unallocated store-exclusive encoding");
    }
    let stored = if machine.regs.exclusive == Some(address) {
        let value = machine.regs.x(rt);
        write_sized(machine, address, size, value)?;
        0
    } else {
        1
    };
    machine.regs.exclusive = None;
    machine.regs.set_x(rs, stored);
    Ok(false)
}

fn read_sized(machine: &Machine, address: u64, size: u32) -> Result<u64> {
    Ok(match size {
        0 => machine.mem.read_u8(address)? as u64,
        1 => machine.mem.read_u16(address)? as u64,
        2 => machine.mem.read_u32(address)? as u64,
        _ => machine.mem.read_u64(address)?,
    })
}

fn write_sized(machine: &mut Machine, address: u64, size: u32, value: u64) -> Result<()> {
    match size {
        0 => machine.mem.write_u8(address, value as u8),
        1 => machine.mem.write_u16(address, value as u16),
        2 => machine.mem.write_u32(address, value as u32),
        _ => machine.mem.write_u64(address, value),
    }
}

fn address_relative(machine: &mut Machine, insn: u32, pc: u64) -> Result<bool> {
    let page = insn & 0x8000_0000 != 0;
    let immediate = ((insn >> 29) & 3) | ((insn >> 3) & 0x001F_FFFC);
    let signed = sign_extend(immediate as u64, 21);
    let base = if page { pc & !0xFFF } else { pc };
    let offset = if page { signed << 12 } else { signed };
    let rd = (insn & 31) as u8;
    machine.regs.set_x(rd, base.wrapping_add(offset as u64));
    Ok(false)
}

fn compare_branch(machine: &mut Machine, insn: u32, pc: u64) -> Result<bool> {
    let is64 = insn & 0x8000_0000 != 0;
    let nonzero = insn & 0x0100_0000 != 0;
    let rt = (insn & 31) as u8;
    let value = if is64 {
        machine.regs.x(rt)
    } else {
        machine.regs.x(rt) & u32::MAX as u64
    };
    if (value != 0) == nonzero {
        machine.regs.pc = branch_target(pc, (insn >> 5) & 0x7FFFF, 19);
    }
    Ok(false)
}

fn load_store_pair(machine: &mut Machine, insn: u32) -> Result<bool> {
    if insn & 0x0400_0000 != 0 {
        return load_store_vector_pair(machine, insn);
    }
    let size = (insn >> 30) & 3;
    let is64 = match size {
        0 => false,
        2 => true,
        _ => return bail("only 32-bit and 64-bit load/store-pair forms are implemented"),
    };
    let width = if is64 { 8u64 } else { 4u64 };
    let load = insn & 0x0040_0000 != 0;
    let mode = (insn >> 23) & 3;
    if mode == 0 {
        return bail("load/store-pair non-temporal forms are not implemented");
    }
    let imm7 = (insn >> 15) & 0x7F;
    let offset = sign_extend(imm7 as u64, 7).wrapping_mul(width as i64) as u64;
    let rn = ((insn >> 5) & 31) as u8;
    let rt = (insn & 31) as u8;
    let rt2 = ((insn >> 10) & 31) as u8;
    let base = if rn == 31 { machine.regs.sp } else { machine.regs.x(rn) };
    let address = if mode == 1 { base } else { base.wrapping_add(offset) };
    for (index, register) in [rt, rt2].into_iter().enumerate() {
        let at = address.wrapping_add(index as u64 * width);
        if load {
            let value = if is64 {
                machine.mem.read_u64(at)?
            } else {
                machine.mem.read_u32(at)? as u64
            };
            machine.regs.set_x(register, value);
        } else {
            let value = machine.regs.x(register);
            if is64 {
                machine.mem.write_u64(at, value)?;
            } else {
                machine.mem.write_u32(at, value as u32)?;
            }
        }
    }
    if mode != 2 {
        let updated = if mode == 3 { address } else { base.wrapping_add(offset) };
        if rn == 31 {
            machine.regs.sp = updated;
        } else {
            machine.regs.set_x(rn, updated);
        }
    }
    Ok(false)
}

fn conditional_compare(machine: &mut Machine, insn: u32) -> Result<bool> {
    let is64 = insn & 0x8000_0000 != 0;
    let condition = ((insn >> 12) & 15) as u8;
    if condition_met(&machine.regs, condition) {
        let operand = if insn & 0x0800 != 0 {
            ((insn >> 16) & 31) as u64
        } else {
            machine.regs.x(((insn >> 16) & 31) as u8)
        };
        let rn = machine.regs.x(((insn >> 5) & 31) as u8);
        machine.compare(rn, operand, is64)?;
    } else {
        let flags = insn & 15;
        machine.regs.nzcv.negative = flags & 8 != 0;
        machine.regs.nzcv.zero = flags & 4 != 0;
        machine.regs.nzcv.carry = flags & 2 != 0;
        machine.regs.nzcv.overflow = flags & 1 != 0;
    }
    Ok(false)
}

fn logical_immediate(machine: &mut Machine, insn: u32) -> Result<bool> {
    let is64 = insn & 0x8000_0000 != 0;
    let opc = (insn >> 29) & 3;
    let n = insn & 0x0040_0000 != 0;
    let immr = (insn >> 16) & 0x3F;
    let imms = (insn >> 10) & 0x3F;
    let immediate = decode_bitmask(is64, n, immr, imms)?;
    let rn = machine.regs.x(((insn >> 5) & 31) as u8);
    let rd = (insn & 31) as u8;
    let result = match opc {
        0 | 3 => rn & immediate,
        1 => rn | immediate,
        _ => rn ^ immediate,
    };
    if rd == 31 && opc != 3 {
        machine.regs.sp = result;
    } else {
        // ANDS/BICS still write Rd; only the Rd = XZR form (TST) discards it. set_x handles that discard.
        machine.regs.set_x(rd, result);
    }
    if opc == 3 {
        machine.regs.nzcv.negative = result & (1u64 << if is64 { 63 } else { 31 }) != 0;
        machine.regs.nzcv.zero = result == 0;
        machine.regs.nzcv.carry = false;
        machine.regs.nzcv.overflow = false;
    }
    Ok(false)
}

/// ARM's rotated-and-replicated immediate encoding: N selects the top size bit, imms chooses the run of ones,
/// and immr rotates it inside the selected element before replication across the destination width.
fn decode_bitmask(is64: bool, n: bool, immr: u32, imms: u32) -> Result<u64> {
    if !is64 && n {
        return bail("a 32-bit logical immediate cannot have N set");
    }
    let combined = (if n { 1 << 6 } else { 0 }) | (!imms & 0x3F);
    if combined == 0 {
        return bail("logical immediate has no size bit");
    }
    let len = 31 - combined.leading_zeros();
    let levels = (1u32 << len) - 1;
    let ones = imms & levels;
    let rotation = immr & levels;
    if ones == levels {
        return bail("logical immediate uses the reserved all-ones encoding");
    }
    let element_bits = 1u32 << len;
    let element_mask = if element_bits == 64 { u64::MAX } else { (1u64 << element_bits) - 1 };
    let base = (1u64 << (ones + 1)) - 1;
    let rotated = if rotation == 0 {
        base
    } else {
        ((base >> rotation) | (base << (element_bits - rotation))) & element_mask
    };
    let mut result = 0u64;
    let mut offset = 0;
    while offset < if is64 { 64 } else { 32 } {
        result |= rotated << offset;
        offset += element_bits;
    }
    Ok(result)
}

fn load_store_vector_pair(machine: &mut Machine, insn: u32) -> Result<bool> {
    let load = insn & 0x0040_0000 != 0;
    let mode = (insn >> 23) & 3;
    if mode == 0 {
        return bail("SIMD pair non-temporal forms are not implemented");
    }
    let offset = sign_extend(((insn >> 15) & 0x7F) as u64, 7).wrapping_mul(16) as u64;
    let rn = ((insn >> 5) & 31) as u8;
    let rt = (insn & 31) as u8;
    let rt2 = ((insn >> 10) & 31) as u8;
    let base = if rn == 31 { machine.regs.sp } else { machine.regs.x(rn) };
    let address = if mode == 1 { base } else { base.wrapping_add(offset) };
    for (index, register) in [rt, rt2].into_iter().enumerate() {
        let at = address.wrapping_add(index as u64 * 16);
        if load {
            let vector = [machine.mem.read_u64(at)?, machine.mem.read_u64(at + 8)?];
            machine.regs.set_v(register, vector);
        } else {
            let vector = machine.regs.v(register);
            machine.mem.write_u64(at, vector[0])?;
            machine.mem.write_u64(at + 8, vector[1])?;
        }
    }
    if mode != 2 {
        let updated = if mode == 3 { address } else { base.wrapping_add(offset) };
        if rn == 31 {
            machine.regs.sp = updated;
        } else {
            machine.regs.set_x(rn, updated);
        }
    }
    Ok(false)
}

fn multiply_add(machine: &mut Machine, insn: u32) -> Result<bool> {
    let is64 = insn & 0x8000_0000 != 0;
    let op31 = (insn >> 21) & 7;
    let subtract = insn & 0x8000 != 0;
    let rm = machine.regs.x(((insn >> 16) & 31) as u8);
    let ra = machine.regs.x(((insn >> 10) & 31) as u8);
    let rn = machine.regs.x(((insn >> 5) & 31) as u8);
    let rd = (insn & 31) as u8;
    let result = match op31 {
        0 => {
            let mask = if is64 { u64::MAX } else { u32::MAX as u64 };
            let product = (rn & mask).wrapping_mul(rm & mask) & mask;
            let base = ra & mask;
            if subtract {
                base.wrapping_sub(product) & mask // MSUB
            } else {
                base.wrapping_add(product) & mask // MADD; MUL is the Ra = XZR alias
            }
        }
        1 if is64 => {
            // SMADDL/SMSUBL: signed 32-bit halves sign-extended to the full 64-bit result.
            let product = ((rn as u32 as i32) as i64).wrapping_mul((rm as u32 as i32) as i64) as u64;
            if subtract {
                ra.wrapping_sub(product)
            } else {
                ra.wrapping_add(product)
            }
        }
        2 if is64 && !subtract => ((rn as i64 as i128).wrapping_mul(rm as i64 as i128) >> 64) as u64, // SMULH
        5 if is64 => {
            // UMADDL/UMSUBL: unsigned 32-bit halves zero-extended.
            let product = (rn as u32 as u64).wrapping_mul(rm as u32 as u64);
            if subtract {
                ra.wrapping_sub(product)
            } else {
                ra.wrapping_add(product)
            }
        }
        6 if is64 && !subtract => ((rn as u128).wrapping_mul(rm as u128) >> 64) as u64, // UMULH
        _ => return bail("unsupported multiply-add encoding"),
    };
    machine.regs.set_x(rd, result);
    Ok(false)
}

fn divide(machine: &mut Machine, insn: u32) -> Result<bool> {
    let is64 = insn & 0x8000_0000 != 0;
    let signed = insn & 0x0C00 == 0x0C00;
    let rm = machine.regs.x(((insn >> 16) & 31) as u8);
    let rn = machine.regs.x(((insn >> 5) & 31) as u8);
    let rd = (insn & 31) as u8;
    let result = if signed {
        if is64 {
            signed_divide(rn as i64, rm as i64) as u64
        } else {
            signed_divide((rn as u32 as i32) as i64, (rm as u32 as i32) as i64) as u32 as u64
        }
    } else if is64 {
        rn.checked_div(rm).unwrap_or(0)
    } else {
        let (a, b) = (rn as u32, rm as u32);
        a.checked_div(b).unwrap_or(0) as u64
    };
    machine.regs.set_x(rd, result);
    Ok(false)
}

fn signed_divide(a: i64, b: i64) -> i64 {
    if b == 0 {
        0
    } else if a == i64::MIN && b == -1 {
        i64::MIN
    } else {
        a / b
    }
}

/// LSLV/LSRV/ASRV/RORV: register-controlled shifts with the amount taken modulo the operand width.
fn data_processing_two_source(machine: &mut Machine, insn: u32) -> Result<bool> {
    let is64 = insn & 0x8000_0000 != 0;
    let rm = machine.regs.x(((insn >> 16) & 31) as u8);
    let opcode = (insn >> 10) & 0x3F;
    let rn = machine.regs.x(((insn >> 5) & 31) as u8);
    let rd = (insn & 31) as u8;
    let width = if is64 { 64u32 } else { 32u32 };
    let amount = (rm % width as u64) as u32;
    let mask = width_mask(is64);
    let value = rn & mask;
    let result = match opcode {
        8 => (value << amount) & mask,
        9 => value >> amount,
        10 if is64 => ((value as i64) >> amount) as u64,
        10 => ((value as u32 as i32) >> amount) as u32 as u64,
        11 if is64 => value.rotate_right(amount),
        11 => (value as u32).rotate_right(amount) as u64,
        _ => return bail("unsupported data-processing two-source opcode"),
    };
    machine.regs.set_x(rd, result);
    Ok(false)
}

/// ADC/SBC: add the pair and the incoming carry, with NOT on the second operand for SBC.
fn add_sub_carry(machine: &mut Machine, insn: u32) -> Result<bool> {
    let is64 = insn & 0x8000_0000 != 0;
    let subtract = insn & 0x4000_0000 != 0;
    let set_flags = insn & 0x2000_0000 != 0;
    let rm = machine.regs.x(((insn >> 16) & 31) as u8);
    let rn = machine.regs.x(((insn >> 5) & 31) as u8);
    let rd = (insn & 31) as u8;
    let operand2 = if subtract { !rm & width_mask(is64) } else { rm };
    let (result, carry, overflow) = add_with_carry(rn, operand2, machine.regs.nzcv.carry, is64);
    machine.regs.set_x(rd, result);
    if set_flags {
        machine.regs.nzcv.negative = result & sign_bit(is64) != 0;
        machine.regs.nzcv.zero = result == 0;
        machine.regs.nzcv.carry = carry;
        machine.regs.nzcv.overflow = overflow;
    }
    Ok(false)
}

/// AddWithCarry from the ARM ARM: unsigned sum of the masked operands plus the carry-in, with the carry-out
/// taken from the bit above the operand width and overflow from the two's-complement sign agreement.
fn add_with_carry(a: u64, b: u64, carry: bool, is64: bool) -> (u64, bool, bool) {
    let width = if is64 { 64 } else { 32 };
    let mask = width_mask(is64);
    let a = a & mask;
    let b = b & mask;
    let sum = a as u128 + b as u128 + carry as u128;
    let result = (sum as u64) & mask;
    let carry_out = (sum >> width) != 0;
    let overflow = ((a ^ result) & (b ^ result) & sign_bit(is64)) != 0;
    (result, carry_out, overflow)
}

fn count_leading_zeros(machine: &mut Machine, insn: u32) -> Result<bool> {
    let is64 = insn & 0x8000_0000 != 0;
    let rn = machine.regs.x(((insn >> 5) & 31) as u8);
    let rd = (insn & 31) as u8;
    let result = if is64 {
        rn.leading_zeros() as u64
    } else {
        (rn as u32).leading_zeros() as u64
    };
    machine.regs.set_x(rd, result);
    Ok(false)
}

/// EXTR extracts from the concatenation Xn:Xm (or Wn:Wm); ROR immediate is EXTR with Xn = Xm.
fn extract_register(machine: &mut Machine, insn: u32) -> Result<bool> {
    let is64 = insn & 0x8000_0000 != 0;
    let n = insn & 0x0040_0000 != 0;
    if n != is64 {
        return bail("EXTR N bit does not match its register width");
    }
    let rm = machine.regs.x(((insn >> 16) & 31) as u8);
    let imms = (insn >> 10) & 0x3F;
    let rn = machine.regs.x(((insn >> 5) & 31) as u8);
    let rd = (insn & 31) as u8;
    let result = if is64 {
        if imms == 0 {
            rm
        } else {
            (rm >> imms) | (rn << (64 - imms))
        }
    } else {
        if imms >= 32 {
            return bail("EXTR 32-bit immediate is outside its register width");
        }
        let concat = ((rn & u32::MAX as u64) << 32) | (rm & u32::MAX as u64);
        (concat >> imms) & u32::MAX as u64
    };
    machine.regs.set_x(rd, result);
    Ok(false)
}

/// MOVI/MVNI vector modified immediate. Only the MOVI-op (op = 0) and 64-bit MOVI (op = 1, cmode = 1110)
/// forms are implemented; anything else fails closed instead of guessing an immediate.
fn move_immediate_vector(machine: &mut Machine, insn: u32) -> Result<bool> {
    let q = insn & 0x4000_0000 != 0;
    let op = insn & 0x2000_0000 != 0;
    let cmode = (insn >> 12) & 15;
    let imm8 = (((insn >> 16) & 7) << 5) | ((insn >> 5) & 31);
    let expanded = expand_vector_immediate(op, cmode, imm8 as u64)?;
    let vector = if q { [expanded, expanded] } else { [expanded, 0] };
    machine.regs.set_v((insn & 31) as u8, vector);
    Ok(false)
}

fn expand_vector_immediate(op: bool, cmode: u32, imm8: u64) -> Result<u64> {
    if op {
        if cmode == 0b1110 {
            return Ok(imm8 * 0x0101_0101_0101_0101);
        }
        return bail("unallocated MOVI immediate encoding");
    }
    Ok(match cmode {
        0b0000 | 0b0010 | 0b0100 | 0b0110 => {
            let shift = (cmode >> 1) * 8;
            let imm32 = imm8 << shift;
            imm32 | (imm32 << 32)
        }
        0b1000 | 0b1010 => {
            let shift = ((cmode >> 1) & 1) * 8;
            let imm16 = imm8 << shift;
            imm16 * 0x0001_0001_0001_0001
        }
        0b1100 | 0b1101 => {
            let shift = if cmode & 1 != 0 { 16 } else { 8 };
            let imm32 = (imm8 << shift) | ((1u64 << shift) - 1);
            imm32 | (imm32 << 32)
        }
        0b1110 => imm8 * 0x0101_0101_0101_0101,
        _ => return bail("unallocated MOVI immediate encoding"),
    })
}

/// ORR (vector, register): the only three-same logical form the compiler helpers needed, including the MOV
/// alias. Writes with Q = 0 clear the upper 64 bits.
fn vector_orr(machine: &mut Machine, insn: u32) -> Result<bool> {
    let q = insn & 0x4000_0000 != 0;
    let rm = machine.regs.v(((insn >> 16) & 31) as u8);
    let rn = machine.regs.v(((insn >> 5) & 31) as u8);
    let rd = (insn & 31) as u8;
    let mut vector = [rn[0] | rm[0], rn[1] | rm[1]];
    if !q {
        vector[1] = 0;
    }
    machine.regs.set_v(rd, vector);
    Ok(false)
}

/// Scalar FADD/FSUB/FMUL/FDIV: NaN-propagating IEEE arithmetic on one lane, with the upper bits cleared.
fn fp_two_source(machine: &mut Machine, insn: u32) -> Result<bool> {
    let ftype = (insn >> 22) & 3;
    let rm = ((insn >> 16) & 31) as u8;
    let opcode = (insn >> 12) & 15;
    let rn = ((insn >> 5) & 31) as u8;
    let rd = (insn & 31) as u8;
    match ftype {
        0 => {
            let a = f32::from_bits(machine.regs.v(rn)[0] as u32);
            let b = f32::from_bits(machine.regs.v(rm)[0] as u32);
            let value = match opcode {
                0 => a * b,
                1 => a / b,
                2 => a + b,
                3 => a - b,
                _ => return bail("unsupported single-precision two-source opcode"),
            };
            machine.regs.set_v(rd, [value.to_bits() as u64, 0]);
        }
        1 => {
            let a = f64::from_bits(machine.regs.v(rn)[0]);
            let b = f64::from_bits(machine.regs.v(rm)[0]);
            let value = match opcode {
                0 => a * b,
                1 => a / b,
                2 => a + b,
                3 => a - b,
                _ => return bail("unsupported double-precision two-source opcode"),
            };
            machine.regs.set_v(rd, [value.to_bits(), 0]);
        }
        _ => return bail("unsupported floating-point two-source type"),
    }
    Ok(false)
}

/// FMOV scalar immediate: VFPExpandImm builds the 32-bit or 64-bit pattern from the sign, six/four-bit run
/// exponent and four fraction bits.
fn move_immediate_fp(machine: &mut Machine, insn: u32) -> Result<bool> {
    let ftype = (insn >> 22) & 3;
    let imm8 = ((insn >> 13) & 0xFF) as u64;
    let rd = (insn & 31) as u8;
    let double = match ftype {
        0 => false,
        1 => true,
        _ => return bail("unsupported FMOV immediate type"),
    };
    machine.regs.set_v(rd, [vfp_expand_imm(imm8, double), 0]);
    Ok(false)
}

fn vfp_expand_imm(imm8: u64, double: bool) -> u64 {
    let sign = (imm8 >> 7) & 1;
    let bit6 = (imm8 >> 6) & 1;
    let two = (imm8 >> 4) & 3;
    let low = imm8 & 0xF;
    if double {
        let exponent = ((1 - bit6) << 10) | (bit6 * (0xFF << 2)) | two;
        (sign << 63) | (exponent << 52) | (low << 48)
    } else {
        let exponent = ((1 - bit6) << 7) | (bit6 * (0x1F << 2)) | two;
        (sign << 31) | (exponent << 23) | (low << 19)
    }
}

/// FMOV general-purpose forms: scalar GPR <-> FP register, plus the D[1] half-vector transfers.
fn move_general_fp(machine: &mut Machine, insn: u32) -> Result<bool> {
    let sf = insn & 0x8000_0000 != 0;
    let ftype = (insn >> 22) & 3;
    let rmode = (insn >> 19) & 3;
    let opcode = (insn >> 16) & 7;
    let rn = ((insn >> 5) & 31) as u8;
    let rd = (insn & 31) as u8;
    match (sf, ftype, rmode, opcode) {
        (false, 0, 0, 6) => {
            let value = machine.regs.v(rn)[0] & u32::MAX as u64;
            machine.regs.set_x(rd, value);
        }
        (false, 0, 0, 7) => {
            let value = machine.regs.x(rn) & u32::MAX as u64;
            machine.regs.set_v(rd, [value, 0]);
        }
        (true, 1, 0, 6) => {
            let value = machine.regs.v(rn)[0];
            machine.regs.set_x(rd, value);
        }
        (true, 1, 0, 7) => {
            let value = machine.regs.x(rn);
            machine.regs.set_v(rd, [value, 0]);
        }
        (true, 2, 1, 6) => {
            let value = machine.regs.v(rn)[1];
            machine.regs.set_x(rd, value);
        }
        (true, 2, 1, 7) => {
            let low = machine.regs.v(rd)[0];
            let high = machine.regs.x(rn);
            machine.regs.set_v(rd, [low, high]);
        }
        _ => return bail("unsupported FMOV general-purpose encoding"),
    }
    Ok(false)
}

fn select(machine: &mut Machine, insn: u32) -> Result<bool> {
    let is64 = insn & 0x8000_0000 != 0;
    let mask = if is64 { u64::MAX } else { u32::MAX as u64 };
    let invert = insn & 0x4000_0000 != 0;
    let increment = insn & 0x0400 != 0;
    let rm = machine.regs.x(((insn >> 16) & 31) as u8);
    let rn = machine.regs.x(((insn >> 5) & 31) as u8);
    let rd = (insn & 31) as u8;
    let condition = (insn >> 12) & 15;
    let otherwise = if invert {
        if increment {
            rm.wrapping_neg()
        } else {
            !rm
        }
    } else if increment {
        rm.wrapping_add(1)
    } else {
        rm
    };
    let result = if condition_met(&machine.regs, condition as u8) {
        rn
    } else {
        otherwise
    };
    machine.regs.set_x(rd, result & mask);
    Ok(false)
}

fn bitfield(machine: &mut Machine, insn: u32) -> Result<bool> {
    let is64 = insn & 0x8000_0000 != 0;
    let opc = (insn >> 29) & 3;
    let length = if is64 { 64u32 } else { 32u32 };
    let n = insn & 0x0040_0000 != 0;
    if n != is64 {
        return bail("bitfield N bit does not match its register width");
    }
    let immr = (insn >> 16) & 0x3F;
    let imms = (insn >> 10) & 0x3F;
    if immr >= length || imms >= length {
        return bail("bitfield immediate is outside its register width");
    }
    let rn = machine.regs.x(((insn >> 5) & 31) as u8);
    let rd = (insn & 31) as u8;
    let mask = if is64 { u64::MAX } else { u32::MAX as u64 };
    let source = rn & mask;
    let (value, sign_position) = if imms >= immr {
        let width = imms - immr + 1;
        ((source >> immr) & low_mask(width), imms - immr)
    } else {
        let width = imms + 1;
        ((source & low_mask(width)) << (length - immr), imms + length - immr)
    };
    let result = match opc {
        0 => sign_extend_to_width(value, sign_position) & mask, // SBFM, including SBFIZ/SBFX/ASR immediate
        1 => return bail("BFM is not implemented yet"),
        2 => value & mask, // UBFM, including UBFIZ/UBFX/LSL/LSR immediate
        _ => return bail("reserved bitfield opcode"),
    };
    machine.regs.set_x(rd, result);
    Ok(false)
}

fn register_offset(machine: &mut Machine, insn: u32) -> Result<bool> {
    let size = (insn >> 30) & 3;
    let option = (insn >> 13) & 7;
    let rm = machine.regs.x(((insn >> 16) & 31) as u8);
    let mut offset = match option {
        2 => rm & u32::MAX as u64,             // UXTW
        3 => rm,                               // LSL / UXTX
        6 => (rm as u32 as i32) as i64 as u64, // SXTW
        7 => rm,                               // SXTX
        _ => return bail("unsupported register-offset extension"),
    };
    if insn & 0x1000 != 0 {
        offset <<= size;
    }
    let rn = ((insn >> 5) & 31) as u8;
    let base = if rn == 31 { machine.regs.sp } else { machine.regs.x(rn) };
    let address = base.wrapping_add(offset);
    transfer(machine, insn, address)
}

fn unscaled(machine: &mut Machine, insn: u32) -> Result<bool> {
    let offset = sign_extend(((insn >> 12) & 0x1FF) as u64, 9) as u64;
    let rn = ((insn >> 5) & 31) as u8;
    let base = if rn == 31 { machine.regs.sp } else { machine.regs.x(rn) };
    let mode = (insn >> 10) & 3;
    if mode == 2 {
        return bail("unprivileged load/store forms are not implemented");
    }
    let address = if mode == 1 { base } else { base.wrapping_add(offset) };
    if insn & 0x0400_0000 != 0 {
        vector_transfer(machine, insn, address)?;
    } else {
        transfer(machine, insn, address)?;
    }
    if mode != 0 {
        let updated = if mode == 3 { address } else { base.wrapping_add(offset) };
        if rn == 31 {
            machine.regs.sp = updated;
        } else {
            machine.regs.set_x(rn, updated);
        }
    }
    Ok(false)
}

/// Shared by unscaled and register-offset forms. `opc` selects store, unsigned load, signed 64-bit result, signed 32-bit result.
fn transfer(machine: &mut Machine, insn: u32, address: u64) -> Result<bool> {
    let size = (insn >> 30) & 3;
    let opc = (insn >> 22) & 3;
    let rt = (insn & 31) as u8;
    if opc == 0 {
        let value = machine.regs.x(rt);
        match size {
            0 => machine.mem.write_u8(address, value as u8)?,
            1 => machine.mem.write_u16(address, value as u16)?,
            2 => machine.mem.write_u32(address, value as u32)?,
            _ => machine.mem.write_u64(address, value)?,
        }
        return Ok(false);
    }
    if size == 3 && opc == 2 {
        return Ok(false); // PRFUM/PRFM: a prefetch hint with no architectural effect here
    }
    if opc == 3 && size >= 2 {
        return bail("unallocated signed load encoding");
    }
    let (value, width) = match size {
        0 => (machine.mem.read_u8(address)? as u64, 8),
        1 => (machine.mem.read_u16(address)? as u64, 16),
        2 => (machine.mem.read_u32(address)? as u64, 32),
        _ => (machine.mem.read_u64(address)?, 64),
    };
    let result = match opc {
        1 => value,
        2 => sign_extend_to_width(value, width - 1),
        3 => sign_extend_to_width(value, width - 1) & u32::MAX as u64,
        _ => return bail("invalid load opcode for its operand size"),
    };
    machine.regs.set_x(rt, result);
    Ok(false)
}

fn width_mask(is64: bool) -> u64 {
    if is64 {
        u64::MAX
    } else {
        u32::MAX as u64
    }
}

fn sign_bit(is64: bool) -> u64 {
    1u64 << if is64 { 63 } else { 31 }
}

fn low_mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

fn sign_extend(value: u64, bits: u32) -> i64 {
    ((value << (64 - bits)) as i64) >> (64 - bits)
}

fn sign_extend_to_width(value: u64, sign_position: u32) -> u64 {
    let width = sign_position + 1;
    let mask = low_mask(width);
    let truncated = value & mask;
    if width < 64 && truncated & (1u64 << sign_position) != 0 {
        truncated | !mask
    } else {
        truncated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_division_has_arm_edge_semantics() {
        assert_eq!(0, signed_divide(10, 0));
        assert_eq!(i64::MIN, signed_divide(i64::MIN, -1));
        assert_eq!(-3, signed_divide(-12, 4));
    }

    #[test]
    fn logical_immediate_decodes_rotation_and_replication() {
        assert_eq!(0xFFFF_FFFF_FFFF_FFF0, decode_bitmask(true, true, 60, 59).unwrap());
        assert_eq!(0xAAAA_AAAA_AAAA_AAAA, decode_bitmask(true, false, 1, 0x3C).unwrap());
        assert_eq!(0xFF, decode_bitmask(false, false, 0, 7).unwrap());
        assert!(decode_bitmask(false, true, 0, 0).is_err());
    }

    #[test]
    fn sign_extension_is_width_aware() {
        assert_eq!(-1, sign_extend(0x7F, 7));
        assert_eq!(63, sign_extend(0x3F, 7));
        assert_eq!(u64::MAX, sign_extend_to_width(1, 0));
        assert_eq!(u64::MAX, sign_extend_to_width(0x7F, 6));
        assert_eq!(0x3F, sign_extend_to_width(0x3F, 6));
    }

    #[test]
    fn add_with_carry_produces_arm_carry_and_overflow() {
        assert_eq!((0, true, false), add_with_carry(u64::MAX, 1, false, true));
        assert_eq!((i64::MIN as u64, false, true), add_with_carry(i64::MAX as u64, 1, false, true));
        assert_eq!((0, true, false), add_with_carry(u32::MAX as u64, 1, false, false));
        assert_eq!((13, false, false), add_with_carry(5, 7, true, true));
    }

    #[test]
    fn vector_immediates_expand_by_lane_and_shift() {
        assert_eq!(0x0000_00FF_0000_00FF, expand_vector_immediate(false, 0b0000, 0xFF).unwrap());
        assert_eq!(0x0000_FF00_0000_FF00, expand_vector_immediate(false, 0b0010, 0xFF).unwrap());
        assert_eq!(0x00FF_0000_00FF_0000, expand_vector_immediate(false, 0b0100, 0xFF).unwrap());
        assert_eq!(0xFF00_0000_FF00_0000, expand_vector_immediate(false, 0b0110, 0xFF).unwrap());
        assert_eq!(0x00AB_00AB_00AB_00AB, expand_vector_immediate(false, 0b1000, 0xAB).unwrap());
        assert_eq!(0xAB00_AB00_AB00_AB00, expand_vector_immediate(false, 0b1010, 0xAB).unwrap());
        assert_eq!(0x0000_FFFF_0000_FFFF, expand_vector_immediate(false, 0b1100, 0xFF).unwrap());
        assert_eq!(0x00FF_FFFF_00FF_FFFF, expand_vector_immediate(false, 0b1101, 0xFF).unwrap());
        assert_eq!(0xABAB_ABAB_ABAB_ABAB, expand_vector_immediate(false, 0b1110, 0xAB).unwrap());
        assert_eq!(0xABAB_ABAB_ABAB_ABAB, expand_vector_immediate(true, 0b1110, 0xAB).unwrap());
        assert!(expand_vector_immediate(false, 0b1111, 0).is_err());
        assert!(expand_vector_immediate(true, 0b0000, 0).is_err());
    }

    #[test]
    fn vfp_expand_imm_matches_the_arm_expansion() {
        assert_eq!(0x3F80_0000, vfp_expand_imm(0x70, false));
        assert_eq!(0x3FF0_0000_0000_0000, vfp_expand_imm(0x70, true));
        assert_eq!(0x4000_0000, vfp_expand_imm(0x00, false));
        assert_eq!(0x3F00_0000, vfp_expand_imm(0x60, false));
        assert_eq!(0xBFF0_0000_0000_0000, vfp_expand_imm(0xF0, true));
    }
}
