//! Thin command-line shell for the from-scratch emulator.

use aemu_cli::emu::elf::Elf;
use aemu_cli::emu::linux::{self, LinuxState, StdHost};
use aemu_cli::emu::machine::Machine;
use aemu_cli::{Error, Result};

const DEFAULT_MAX_STEPS: u64 = 10_000_000;

fn main() {
    let code = match dispatch(std::env::args().skip(1).collect()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("aemu: {error}");
            1
        }
    };
    std::process::exit(code);
}

fn dispatch(arguments: Vec<String>) -> Result<i32> {
    let Some(command) = arguments.first().map(String::as_str) else {
        return Err(Error::new(usage()));
    };
    match command {
        "info" => {
            if arguments.len() != 1 {
                return Err(Error::new("usage: aemu info"));
            }
            println!("aemu {} — a from-scratch AArch64 emulator in Rust", env!("CARGO_PKG_VERSION"));
            println!("core: sparse memory + ELF64 loader + bounded integer interpreter");
            println!("linux: write/read/openat/close/fstat/brk/mmap/munmap/getpid/exit");
            println!("Android is not running yet; see docs/emu-roadmap.md for the E0–E7 evidence ladder.");
            Ok(0)
        }
        "elf" => {
            if arguments.len() != 2 {
                return Err(Error::new("usage: aemu elf <path>"));
            }
            let bytes = std::fs::read(&arguments[1])?;
            let elf = Elf::parse(&bytes)?;
            println!("type: {}", elf.header.elf_type);
            println!("machine: AArch64");
            println!("entry: {:#x}", elf.header.entry);
            println!("program headers: {}", elf.header.program_count);
            for (index, program) in elf.programs.iter().enumerate() {
                println!(
                    "  [{index}] type={} flags={:#x} offset={:#x} vaddr={:#x} filesz={:#x} memsz={:#x} align={:#x}",
                    program.kind,
                    program.flags,
                    program.offset,
                    program.virtual_address,
                    program.file_size,
                    program.memory_size,
                    program.align
                );
            }
            Ok(0)
        }
        "exec" => {
            if !(2..=4).contains(&arguments.len()) {
                return Err(Error::new("usage: aemu exec <path> [--max-steps N]"));
            }
            let mut max_steps = DEFAULT_MAX_STEPS;
            if arguments.len() == 4 {
                if arguments[2] != "--max-steps" {
                    return Err(Error::new("usage: aemu exec <path> [--max-steps N]"));
                }
                max_steps = arguments[3]
                    .parse::<u64>()
                    .map_err(|_| Error::new("--max-steps must be a positive integer"))?;
                if max_steps == 0 {
                    return Err(Error::new("--max-steps must be greater than zero"));
                }
            }
            let bytes = std::fs::read(&arguments[1])?;
            let (mut machine, initial_brk) = Machine::from_elf(&bytes)?;
            let mut state = LinuxState::new(initial_brk);
            let mut host = StdHost::new();
            let exit = linux::run(&mut machine, &mut host, &mut state, max_steps)?;
            eprintln!("aemu: guest exited with code {} after {} instructions", exit.code, exit.steps);
            Ok(exit.code)
        }
        "help" | "--help" | "-h" => {
            println!("{}", usage());
            Ok(0)
        }
        _ => Err(Error::new(format!("unknown command '{command}'\n{}", usage()))),
    }
}

fn usage() -> &'static str {
    "usage:\n  aemu info\n  aemu elf <path>\n  aemu exec <path> [--max-steps N]\n\nexec runs a static AArch64 ELF with no emulator or translator outside this crate."
}
