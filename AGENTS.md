# AGENTS.md — from-scratch emulator

AEmulator is being rebuilt on `feat/rust-android-port` as a machine written from zero in Rust. This includes the CPU
interpreter. Do not claim that Android runs until every E7 acceptance check in `docs/emu-roadmap.md` passes.

## Non-negotiable rules

1. **CI only.** Never run cargo, rustc, rustfmt, clippy, a compiler, a build tool, or tests on the local device.
   Compilation, formatting checks and tests run only in GitHub Actions after a push.
2. **No external emulator.** QEMU, Unicorn, RSEmu and prebuilt engines are forbidden as dependencies, runtimes,
   test tools and comparison oracles. Test vectors come from the ARM ARM and manual calculations.
3. **Pure core, thin shell.** CPU, memory, ELF decoding and syscall decisions are deterministic Rust data structures
   and functions. Host files, console I/O and other effects belong in explicit edge modules.
4. **Fail closed.** Execution has a finite step limit. Unknown instructions, invalid ELF input and unmapped or
   forbidden memory accesses are errors. Never substitute a pattern/diagnostic guest for a failed real machine.
5. **One instruction, one proof.** Every new instruction has decoding and behaviour tests derived from the ARM ARM.
   Guest programs are hand-assembled bytes with assembly comments until the roadmap says otherwise.
6. **Errors are sentences.** Guest-controlled input must not cause `unwrap`, panics, unbounded allocation or hangs.
   Return actionable error text with an address or encoding where it helps.
7. **Small commits and small dependencies.** Keep the core dependency-free. A new dependency needs justification in
   its commit message. Follow `rustfmt.toml` manually (edition 2021, maximum width 140); CI treats warnings as errors.
8. **Evidence before claims.** Update `docs/emu-roadmap.md` only with a green branch run id. Do not skip milestones.
   Keep `main` untouched; this work stays on `feat/rust-android-port` until the user asks for a merge.
9. **Guest relocations only.** Dynamic programs run through the guest dynamic linker, which maps libraries and resolves
   symbols itself. The host supplies the initial ELF, argv/auxv and syscalls, never a host-side symbol resolver.

## Layout at E0–E5 plus early E6

- `src/catalog.rs`: ROM catalog JSON/`rom.list` parsing and local AND search.
- `src/download.rs`: bounded HTTP redirect/download and SHA-256 verification for ROM files.
- `src/firmware.rs`: safe firmware staging, partition mapping, image magic and MD5 validation.
- `src/emu/memory.rs`: sparse guest pages and permissions.
- `src/emu/elf.rs`: checked ELF64 little-endian AArch64 parsing and program-header metadata.
- `src/emu/cpu/aarch64.rs`: architectural register state.
- `src/emu/machine.rs`: ET_EXEC/ET_DYN loader, argv/auxv, decoder and bounded interpreter.
- `src/emu/linux.rs`: syscall ABI, cooperative thread scheduler and real/in-memory host-effect adapters.
- `src/main.rs`: thin command-line shell.
- `tests/guest/programs.rs`: hand-assembled guest programs with manually derived expected results.
- `tests/guest_programs.rs`: end-to-end execution tests using those independent fixtures.
- `tests/e3_instructions.rs` and `tests/e4_threads.rs`: hand-derived instruction, atomic and flag proofs.
- `tests/catalog.rs`, `tests/download.rs`, `tests/firmware.rs` and `tests/firmware_archive.rs`: offline ROM catalog,
  HTTP-integrity, path/partition/MD5 and ZIP/TAR/Odin fixture checks.
- `tests/guest/e5_dynamic_hello.c`: PIE guest relocated by the musl dynamic linker running inside the emulator.

Read `docs/engine-direction.md` for the final product decision and `docs/emu-roadmap.md` for the only accepted
sequence of work.
