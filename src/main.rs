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
            let (max_steps, path_index) = if arguments.get(1).map(String::as_str) == Some("--max-steps") {
                if arguments.len() < 4 {
                    return Err(Error::new("usage: aemu exec [--max-steps N] <path> [guest arguments...]"));
                }
                let parsed = arguments[2]
                    .parse::<u64>()
                    .map_err(|_| Error::new("--max-steps must be a positive integer"))?;
                (parsed, 3)
            } else {
                (DEFAULT_MAX_STEPS, 1)
            };
            if max_steps == 0 || path_index >= arguments.len() {
                return Err(Error::new("usage: aemu exec [--max-steps N] <path> [guest arguments...]"));
            }
            let guest_arguments = &arguments[path_index..];
            let bytes = std::fs::read(&guest_arguments[0])?;
            let (mut machine, initial_brk) = Machine::from_elf_with_args(&bytes, guest_arguments)?;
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
    concat!(
        "usage:\n",
        "  aemu info\n",
        "  aemu elf <path>\n",
        "  aemu exec [--max-steps N] <path> [guest arguments...]\n\n",
        "exec runs an AArch64 ELF and forwards argv; the guest dynamic linker performs its own relocations."
    )
}
