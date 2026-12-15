//! E4 instruction-level proofs for exclusive/ordered atomics used by libc lock and thread code.

use aemu_cli::emu::machine::{Machine, Stop};
use aemu_cli::emu::memory::{Memory, EXEC, READ, WRITE};

fn run(code: &[u32]) -> Machine {
    let mut memory = Memory::new();
    memory.map(0x1000, 4096, READ | EXEC).unwrap();
    memory.map(0x2000, 4096, READ | WRITE).unwrap();
    memory.map(0x7000, 4096, READ | WRITE).unwrap();
    let bytes: Vec<u8> = code.iter().flat_map(|word| word.to_le_bytes()).collect();
    memory.initialize(0x1000, &bytes).unwrap();
    let mut machine = Machine::new(memory, 0x1000, 0x8000);
    let (steps, stop) = machine.run(10_000).unwrap();
    assert_eq!(Stop::Syscall, stop, "guest did not finish after {steps} instructions");
    machine
}

#[test]
fn load_exclusive_and_store_exclusive_update_a_word_without_losing_the_update() {
    let machine = run(&[
        0xD2840004, // movz x4, #0x2000
        0xD28000A5, // movz x5, #5
        0xD28000E6, // movz x6, #7
        0xF9000085, // str  x5, [x4]
        0xC85FFC80, // ldaxr x0, [x4]
        0x8B060000, // add  x0, x0, x6
        0xC801FC80, // stlxr w1, x0, [x4]
        0xF9400082, // ldr  x2, [x4]
        0xD4000001, // svc
    ]);
    assert_eq!(0, machine.regs.x(1), "the paired store-exclusive must report success");
    assert_eq!(12, machine.regs.x(2));
    assert_eq!(12, machine.mem.read_u64(0x2000).unwrap());
}

#[test]
fn store_exclusive_without_a_matching_reservation_reports_failure_and_skips_the_store() {
    let machine = run(&[
        0xD2840004, // movz x4, #0x2000
        0xD28000E5, // movz x5, #7
        0xD2800126, // movz x6, #9
        0xF9000085, // str  x5, [x4]
        0xC8037C86, // stxr w3, x6, [x4] (no reservation held)
        0xF9400082, // ldr  x2, [x4]
        0xD4000001, // svc
    ]);
    assert_eq!(1, machine.regs.x(3));
    assert_eq!(7, machine.regs.x(2));
    assert_eq!(7, machine.mem.read_u64(0x2000).unwrap());
}

#[test]
fn ordered_load_store_barriers_and_hints_are_architecturally_inert_here() {
    let machine = run(&[
        0xD2840004, // movz x4, #0x2000
        0xD2800245, // movz x5, #18
        0xC89FFC85, // stlr x5, [x4]
        0xD5033BBF, // dmb ish
        0xD5033B9F, // dsb ish
        0xD5033FDF, // isb
        0xD503203F, // yield
        0xC8DFFC86, // ldar x6, [x4]
        0xD4000001, // svc
    ]);
    assert_eq!(18, machine.regs.x(6));
    assert_eq!(18, machine.mem.read_u64(0x2000).unwrap());
}

#[test]
fn add_with_carry_uses_the_incoming_carry_flag() {
    let machine = run(&[
        0xD28000A1, // movz x1, #5
        0xD28000E2, // movz x2, #7
        0xEB01005F, // cmp  x2, x1        (7 - 5 sets C = 1)
        0x9A020023, // adc  x3, x1, x2    (5 + 7 + C = 13)
        0xDA010044, // sbc  x4, x2, x1    (7 + !5 + 1 = 2)
        0xBA020025, // adcs x5, x1, x2    (13, carry out 0)
        0xFA020026, // sbcs x6, x1, x2    (5 - 7 - 0 = -3, borrow so carry 0)
        0xD4000001, // svc
    ]);
    assert_eq!(13, machine.regs.x(3));
    assert_eq!(2, machine.regs.x(4));
    assert_eq!(13, machine.regs.x(5));
    assert_eq!(u64::MAX - 2, machine.regs.x(6));
    assert!(machine.regs.nzcv.negative);
    assert!(!machine.regs.nzcv.zero);
    assert!(!machine.regs.nzcv.carry);
    assert!(!machine.regs.nzcv.overflow);
}

#[test]
fn register_controlled_shifts_take_the_amount_modulo_the_width() {
    let machine = run(&[
        0xD2900201, // movz x1, #0x8010
        0xD2800082, // movz x2, #4
        0x9AC22023, // lslv x3, x1, x2
        0x9AC22424, // lsrv x4, x1, x2
        0x9AC22825, // asrv x5, x1, x2
        0x9AC22C26, // rorv x6, x1, x2
        0x928001E7, // movn x7, #0xF       (all ones except low nibble)
        0x9AC228E8, // asrv x8, x7, x2
        0x9AC224E9, // lsrv x9, x7, x2
        0x1AC2202A, // lslv w10, w1, w2
        0x1AC228EB, // asrv w11, w7, w2
        0xD4000001, // svc
    ]);
    assert_eq!(0x80100, machine.regs.x(3));
    assert_eq!(0x801, machine.regs.x(4));
    assert_eq!(0x801, machine.regs.x(5));
    assert_eq!(0x801, machine.regs.x(6));
    assert_eq!(u64::MAX, machine.regs.x(8));
    assert_eq!(0x0FFF_FFFF_FFFF_FFFF, machine.regs.x(9));
    assert_eq!(0x80100, machine.regs.x(10));
    assert_eq!(0xFFFF_FFFF, machine.regs.x(11));
}

#[test]
fn long_multiply_forms_widen_and_take_high_halves() {
    let machine = run(&[
        0x12800001, // movn w1, #0            (x1 = 0x0000_0000_FFFF_FFFF)
        0xD2800042, // movz x2, #2
        0x9BA27C23, // umull x3, w1, w2       (0xFFFF_FFFF * 2 = 0x1_FFFF_FFFE)
        0x9BC27C24, // umulh x4, x1, x2       (product fits in 64 bits)
        0x9B227C25, // smull x5, w1, w2       (w1 = -1, so -2)
        0x9B427C26, // smulh x6, x1, x2       (0xFFFF_FFFF is positive)
        0x92800007, // movn x7, #0            (x7 = all ones)
        0x9BC27CE8, // umulh x8, x7, x2       ((2^64 - 1) * 2 >> 64 = 1)
        0x9B427CE9, // smulh x9, x7, x2       (-1 * 2 = -2, high half all ones)
        0x9BA20C2A, // umaddl x10, w1, w2, x3 (0xFFFF_FFFE + 0x1_FFFF_FFFE)
        0xD4000001, // svc
    ]);
    assert_eq!(0x1_FFFF_FFFE, machine.regs.x(3));
    assert_eq!(0, machine.regs.x(4));
    assert_eq!(u64::MAX - 1, machine.regs.x(5));
    assert_eq!(0, machine.regs.x(6));
    assert_eq!(1, machine.regs.x(8));
    assert_eq!(u64::MAX, machine.regs.x(9));
    assert_eq!(0x3_FFFF_FFFC, machine.regs.x(10));
}

#[test]
fn count_leading_zeros_reads_each_operand_width() {
    let machine = run(&[
        0x92800001, // movn x1, #0          (all ones)
        0xDAC01022, // clz x2, x1           (0)
        0xD2800023, // movz x3, #1
        0xDAC01064, // clz x4, x3           (63)
        0x5AC01065, // clz w5, w3           (31)
        0xD4000001, // svc
    ]);
    assert_eq!(0, machine.regs.x(2));
    assert_eq!(63, machine.regs.x(4));
    assert_eq!(31, machine.regs.x(5));
}

#[test]
fn extract_and_rotate_pull_bits_across_the_register_pair() {
    let machine = run(&[
        0xD28ACF01, // movz x1, #0x5678
        0xF2A24681, // movk x1, #0x1234, lsl #16
        0xD2935782, // movz x2, #0x9ABC
        0xF2BBDE02, // movk x2, #0xDEF0, lsl #16
        0x93C14043, // extr x3, x2, x1, #16
        0x93C12024, // extr x4, x1, x1, #8   (ror x4, x1, #8)
        0x13812045, // extr w5, w2, w1, #8
        0xD4000001, // svc
    ]);
    assert_eq!(0x9ABC_0000_0000_1234, machine.regs.x(3));
    assert_eq!(0x7800_0000_0012_3456, machine.regs.x(4));
    assert_eq!(0xBC12_3456, machine.regs.x(5));
}

#[test]
fn scalar_floating_point_arithmetic_and_fmov_round_trip() {
    let machine = run(&[
        0x1E2E1000, // fmov s0, #1.0
        0x1E201001, // fmov s1, #2.0
        0x1E212802, // fadd s2, s0, s1
        0x1E203823, // fsub s3, s1, s0
        0x1E210804, // fmul s4, s0, s1
        0x1E201825, // fdiv s5, s1, s0
        0x1E260046, // fmov w6, s2
        0x1E6E1000, // fmov d0, #1.0
        0x1E602801, // fadd d1, d0, d0
        0x9E660028, // fmov x8, d1
        0xD4000001, // svc
    ]);
    assert_eq!([0x4040_0000, 0], machine.regs.v(2));
    assert_eq!([0x3F80_0000, 0], machine.regs.v(3));
    assert_eq!([0x4000_0000, 0], machine.regs.v(4));
    assert_eq!([0x4000_0000, 0], machine.regs.v(5));
    assert_eq!(0x4040_0000, machine.regs.x(6));
    assert_eq!([0x4000_0000_0000_0000, 0], machine.regs.v(1));
    assert_eq!(0x4000_0000_0000_0000, machine.regs.x(8));
}

#[test]
fn fmov_general_moves_scalar_bits_and_the_high_half_of_a_vector() {
    let machine = run(&[
        0xD2A7F001, // movz x1, #0x3F80, lsl #16
        0x1E27002A, // fmov s10, w1
        0x1E260142, // fmov w2, s10
        0x9EAF002A, // fmov v10.d[1], x1
        0x9EAE0143, // fmov x3, v10.d[1]
        0x9E67002B, // fmov d11, x1
        0x9E660164, // fmov x4, d11
        0xD4000001, // svc
    ]);
    assert_eq!([0x3F80_0000, 0x3F80_0000], machine.regs.v(10));
    assert_eq!(0x3F80_0000, machine.regs.x(2));
    assert_eq!(0x3F80_0000, machine.regs.x(3));
    assert_eq!([0x3F80_0000, 0], machine.regs.v(11));
    assert_eq!(0x3F80_0000, machine.regs.x(4));
}

#[test]
fn move_immediate_and_orr_build_vector_constants() {
    let machine = run(&[
        0x4F05E560, // movi v0.16b, #0xAB
        0x4EA01C01, // orr  v1.16b, v0.16b, v0.16b    (mov v1.16b, v0.16b)
        0x4F0767E2, // movi v2.4s, #0xFF, lsl #24
        0x6F05E563, // movi v3.2d, #0xAB              (byte-replicated address constant)
        0x4F07C7E4, // movi v4.4s, #0xFF, msl #8
        0x0F05E565, // movi v5.8b, #0xAB
        0xD4000001, // svc
    ]);
    assert_eq!([0xABAB_ABAB_ABAB_ABAB, 0xABAB_ABAB_ABAB_ABAB], machine.regs.v(0));
    assert_eq!(machine.regs.v(0), machine.regs.v(1));
    assert_eq!([0xFF00_0000_FF00_0000, 0xFF00_0000_FF00_0000], machine.regs.v(2));
    assert_eq!([0xABAB_ABAB_ABAB_ABAB, 0xABAB_ABAB_ABAB_ABAB], machine.regs.v(3));
    assert_eq!([0x0000_FFFF_0000_FFFF, 0x0000_FFFF_0000_FFFF], machine.regs.v(4));
    assert_eq!([0xABAB_ABAB_ABAB_ABAB, 0], machine.regs.v(5));
}

#[test]
fn fpcr_and_fpsr_read_as_zero() {
    let machine = run(&[
        0xD53B4400, // mrs x0, FPCR
        0xD53B4421, // mrs x1, FPSR
        0xD4000001, // svc
    ]);
    assert_eq!(0, machine.regs.x(0));
    assert_eq!(0, machine.regs.x(1));
}
