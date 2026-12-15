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
