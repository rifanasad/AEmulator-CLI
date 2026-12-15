//! End-to-end proof for E1/E2 using only hand-assembled guest programs and hand-computed expectations.

#[path = "guest/programs.rs"]
mod guest;

use aemu_cli::emu::linux::{self, LinuxState, MemoryHost};
use aemu_cli::emu::machine::{Machine, Stop};
use aemu_cli::emu::memory::{Memory, EXEC, READ, WRITE};

fn raw_machine(code: &[u32], data: &[(u64, &[u8])]) -> Machine {
    let mut memory = Memory::new();
    memory.map(0x1000, 4096, READ | EXEC).unwrap();
    memory.map(0x2000, 4096, READ | WRITE).unwrap();
    memory.map(0x3000, 8192, READ | WRITE).unwrap();
    memory.map(0x7000, 4096, READ | WRITE).unwrap();
    let bytes: Vec<u8> = code.iter().flat_map(|word| word.to_le_bytes()).collect();
    memory.initialize(0x1000, &bytes).unwrap();
    for (address, contents) in data {
        memory.initialize(*address, contents).unwrap();
    }
    Machine::new(memory, 0x1000, 0x8000)
}

fn run_e1(code: &[u32]) -> Machine {
    let mut machine = raw_machine(code, &[]);
    let (steps, stop) = machine.run(10_000).unwrap();
    assert_eq!(Stop::Syscall, stop, "guest did not reach its final SVC after {steps} instructions");
    machine
}

#[test]
fn e1_fibonacci_matches_hand_computed_values() {
    let mut machine = raw_machine(&guest::FIBONACCI, &[]);
    let (steps, stop) = machine.run(10_000).unwrap();
    println!(
        "fibonacci: steps={steps} stop={stop:?} pc={:#x} x0={} x1={} x2={} x3={} x4={:#x} nzcv={:?}",
        machine.regs.pc,
        machine.regs.x(0),
        machine.regs.x(1),
        machine.regs.x(2),
        machine.regs.x(3),
        machine.regs.x(4),
        machine.regs.nzcv
    );
    for (index, expected) in guest::FIBONACCI_EXPECTED.iter().enumerate() {
        let address = guest::FIBONACCI_BUFFER_ADDR + (index as u64) * 8;
        assert_eq!(
            *expected,
            machine.mem.read_u64(address).unwrap(),
            "wrong Fibonacci value at slot {index}"
        );
    }
}

#[test]
fn e1_bl_and_ret_preserve_control_flow_and_result() {
    let machine = run_e1(&guest::SUBROUTINE);
    assert_eq!(
        guest::SUBROUTINE_EXPECTED,
        machine.mem.read_u64(guest::SUBROUTINE_RESULT_ADDR).unwrap()
    );
    assert_eq!(0x1010, machine.regs.x(30), "BL must link to the instruction after itself");
}

#[test]
fn e1_literal_load_reads_the_embedded_u64() {
    let machine = run_e1(&guest::LITERAL);
    assert_eq!(guest::LITERAL_EXPECTED, machine.mem.read_u64(guest::LITERAL_RESULT_ADDR).unwrap());
}

#[test]
fn e2_hello_writes_exact_stdout_and_exit_code() {
    let mut machine = raw_machine(&guest::HELLO, &[(guest::HELLO_STRING_ADDR, &guest::HELLO_STRING)]);
    let mut host = MemoryHost::new();
    let mut state = LinuxState::new(0x5000);
    let exit = linux::run(&mut machine, &mut host, &mut state, 10_000).unwrap();
    assert_eq!(guest::HELLO_EXPECTED_EXIT, exit.code);
    assert_eq!(guest::HELLO_STRING, host.stdout().as_slice());
}

#[test]
fn e2_guest_reads_a_file_and_writes_its_contents() {
    const CONTENTS: &[u8] = b"contents supplied by the in-memory host\n";
    let mut machine = raw_machine(&guest::READFILE, &[(guest::READFILE_PATH_ADDR, b"fixture.txt\0")]);
    let mut host = MemoryHost::new();
    host.files.insert("fixture.txt".to_string(), CONTENTS.to_vec());
    let mut state = LinuxState::new(0x5000);
    let exit = linux::run(&mut machine, &mut host, &mut state, 10_000).unwrap();
    assert_eq!(guest::READFILE_EXPECTED_EXIT, exit.code);
    assert_eq!(CONTENTS, host.stdout().as_slice());
}

#[test]
fn e2_missing_file_returns_an_error_to_the_guest() {
    // Reuse the readfile program, but provide no file. Its stdout must be empty because read(-2) writes no data.
    let mut machine = raw_machine(&guest::READFILE, &[(guest::READFILE_PATH_ADDR, b"missing.txt\0")]);
    let mut host = MemoryHost::new();
    let mut state = LinuxState::new(0x5000);
    let exit = linux::run(&mut machine, &mut host, &mut state, 10_000).unwrap();
    assert_eq!(0, exit.code);
    assert!(host.stdout().is_empty());
    assert!(host.writes.iter().all(|(fd, bytes)| *fd != 1 || bytes.is_empty()));
}

#[test]
fn execution_is_bounded_instead_of_looping_forever() {
    let mut machine = raw_machine(&[0x14000000], &[]); // b . (branch to itself)
    let (steps, stop) = machine.run(123).unwrap();
    assert_eq!(123, steps);
    assert_eq!(Stop::StepLimit, stop);
}
