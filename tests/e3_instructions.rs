//! E3 instruction-level proofs for forms used by compiler output. Encodings and expectations are hand-derived.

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

fn words(machine: &Machine, count: usize) -> Vec<u64> {
    (0..count)
        .map(|index| machine.mem.read_u64(0x2000 + index as u64 * 8).unwrap())
        .collect()
}

#[test]
fn adrp_computes_a_page_relative_address() {
    let machine = run(&[
        0xB0000004, // adrp x4, 0x2000 (at pc 0x1000: immlo = 1, immhi = 0)
        0x91000084, // add  x4, x4, #0
        0xD2824680, // movz x0, #0x1234
        0xF9000080, // str  x0, [x4]
        0xD4000001, // svc
    ]);
    assert_eq!(0x1234, machine.mem.read_u64(0x2000).unwrap());
}

#[test]
fn stp_pre_index_and_ldp_post_index_restore_stack_and_values() {
    let machine = run(&[
        0xD2840004, // movz x4, #0x2000
        0xD28000A0, // movz x0, #5
        0xD28000E1, // movz x1, #7
        0xA9BF07E0, // stp x0, x1, [sp, #-16]! (imm7 = -2, scaled by 8)
        0xA8C10FE2, // ldp x2, x3, [sp], #16    (imm7 = 2)
        0xF9000082, // str x2, [x4]
        0xF9000483, // str x3, [x4, #8]
        0xD4000001, // svc
    ]);
    assert_eq!([5, 7], words(&machine, 2).as_slice());
    assert_eq!(0x8000, machine.regs.sp);
}

#[test]
fn multiply_and_divide_cover_aliases_and_divide_by_zero() {
    let machine = run(&[
        0xD2840005, // movz x5, #0x2000
        0xD28000C0, // movz x0, #6
        0xD28000E1, // movz x1, #7
        0x9B017C02, // mul  x2, x0, x1 = 42 (MADD with Ra = XZR)
        0x9AC00843, // udiv x3, x2, x0 = 7
        0x9AC10C44, // sdiv x4, x2, x1 = 6
        0x9ADF0846, // udiv x6, x2, xzr = 0 (architectural divide-by-zero result)
        0xF90000A2, // str x2, [x5]
        0xF90004A3, // str x3, [x5, #8]
        0xF90008A4, // str x4, [x5, #16]
        0xF9000CA6, // str x6, [x5, #24]
        0xD4000001, // svc
    ]);
    assert_eq!([42, 7, 6, 0], words(&machine, 4).as_slice());
}

#[test]
fn conditional_select_and_increment_follow_nzcv() {
    let machine = run(&[
        0xD2840005, // movz x5, #0x2000
        0xD2800000, // movz x0, #0
        0xF100001F, // cmp  x0, #0
        0xD2800DE2, // movz x2, #111
        0xD2801BC3, // movz x3, #222
        0x9A830041, // csel  x1, x2, x3, eq  => 111
        0x9A831444, // csinc x4, x2, x3, ne  => 223 because NE is false
        0xF90000A1, // str x1, [x5]
        0xF90004A4, // str x4, [x5, #8]
        0xD4000001, // svc
    ]);
    assert_eq!([111, 223], words(&machine, 2).as_slice());
}

#[test]
fn unsigned_extract_and_signed_insert_match_manual_bit_math() {
    let machine = run(&[
        0xD2840005, // movz x5, #0x2000
        0xD29579A0, // movz x0, #0xABCD
        0xD3483C01, // ubfx x1, x0, #8, #8 (UBFM immr = 8, imms = 15) => 0xAB
        0x93781C02, // sbfiz x2, x0, #8, #8 (SBFM immr = 56, imms = 7) => sign-extended 0xCD << 8
        0xF90000A1, // str x1, [x5]
        0xF90004A2, // str x2, [x5, #8]
        0xD4000001, // svc
    ]);
    assert_eq!([0xAB, 0xFFFF_FFFF_FFFF_CD00], words(&machine, 2).as_slice());
}

#[test]
fn post_index_load_updates_the_base_register() {
    let machine = run(&[
        0xD2840004, // movz x4, #0x2000
        0xD2800DE0, // movz x0, #111
        0xF9000080, // str x0, [x4]
        0xF8408481, // ldr x1, [x4], #8 => x1 = 111 and x4 = 0x2008 (imm9 = 8 at bit 12)
        0xD4000001, // svc
    ]);
    assert_eq!(111, machine.regs.x(1));
    assert_eq!(0x2008, machine.regs.x(4));
}

#[test]
fn neon_duplicate_and_qword_memory_round_trip() {
    let machine = run(&[
        0xD2800821, // movz x1, #0x41
        0x4E010C20, // dup v0.16b, w1 => every byte is 0x41
        0x4E083C02, // mov x2, v0.d[0]
        0xD2840004, // movz x4, #0x2000
        0x3D800080, // str q0, [x4]
        0x3DC00081, // ldr q1, [x4]
        0x4E183C03, // mov x3, v1.d[1] (imm5 = 0x18 selects lane 1)
        0xD4000001, // svc
    ]);
    assert_eq!(0x4141_4141_4141_4141, machine.regs.x(2));
    assert_eq!(0x4141_4141_4141_4141, machine.regs.x(3));
    assert_eq!(0x4141_4141_4141_4141, machine.mem.read_u64(0x2000).unwrap());
    assert_eq!(0x4141_4141_4141_4141, machine.mem.read_u64(0x2008).unwrap());
}

#[test]
fn unscaled_signed_loads_match_their_opc_width() {
    let machine = run(&[
        0xD2840004, // movz x4, #0x2000
        0x128FFFE0, // movn w0, #0x7FFF => 0xFFFF_8000
        0xB9000080, // str  w0, [x4]
        0xD2801002, // movz x2, #0x80
        0x39001082, // strb w2, [x4, #4]
        0xD2840088, // movz x8, #0x2004
        0xB89FC107, // ldursw x7, [x8, #-4]          => 0xFFFF_FFFF_FFFF_8000
        0x38800109, // ldursb x9, [x8]              => 0xFFFF_FFFF_FFFF_FF80
        0x38C0010A, // ldursb w10, [x8]             => 0x0000_0000_FFFF_FF80
        0x789FE10B, // ldursh x11, [x8, #-2]        => 0xFFFF_FFFF_FFFF_FFFF
        0x78DFE10C, // ldursh w12, [x8, #-2]        => 0x0000_0000_FFFF_FFFF
        0xD4000001, // svc
    ]);
    assert_eq!(0xFFFF_FFFF_FFFF_8000, machine.regs.x(7));
    assert_eq!(0xFFFF_FFFF_FFFF_FF80, machine.regs.x(9));
    assert_eq!(0x0000_0000_FFFF_FF80, machine.regs.x(10));
    assert_eq!(0xFFFF_FFFF_FFFF_FFFF, machine.regs.x(11));
    assert_eq!(0x0000_0000_FFFF_FFFF, machine.regs.x(12));
}

#[test]
fn register_offset_load_uses_the_unscaled_base_plus_register() {
    let machine = run(&[
        0xD2840004, // movz x4, #0x2000
        0xD2800105, // movz x5, #8
        0xD2800DE0, // movz x0, #111
        0xF9000080, // str x0, [x4]
        0xD2801BC1, // movz x1, #222
        0xF9000481, // str x1, [x4, #8]
        0xF8656886, // ldr x6, [x4, x5] (option = LSL, S = 0) => 222
        0xD2840007, // movz x7, #0x2000
        0xF90000E6, // str x6, [x7]
        0xD4000001, // svc
    ]);
    assert_eq!(222, machine.mem.read_u64(0x2000).unwrap());
}

#[test]
fn ands_immediate_writes_its_destination_while_tst_only_updates_flags() {
    let machine = run(&[
        0xD2808021, // movz x1, #0x401
        0x7200783B, // ands w27, w1, #0x7fffffff => w27 = 0x401, Z = 0
        0x1A9F17E4, // cset w4, eq => 0
        0xD2800002, // movz x2, #0
        0x72007843, // ands w3, w2, #0x7fffffff => w3 = 0, Z = 1
        0x1A9F17E5, // cset w5, eq => 1
        0x7200783F, // ands wzr, w1, #0x7fffffff (TST: nonzero, Z = 0, no destination write)
        0x1A9F17E6, // cset w6, eq => 0
        0xD4000001, // svc
    ]);
    assert_eq!(0x401, machine.regs.x(27));
    assert_eq!(0, machine.regs.x(3));
    assert_eq!(0, machine.regs.x(4));
    assert_eq!(1, machine.regs.x(5));
    assert_eq!(0, machine.regs.x(6));
    assert_eq!(0x8000, machine.regs.sp, "TST must not treat XZR as SP");
    assert!(!machine.regs.nzcv.zero);
    assert!(!machine.regs.nzcv.negative);
    assert!(!machine.regs.nzcv.carry);
    assert!(!machine.regs.nzcv.overflow);
}
