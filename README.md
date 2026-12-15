# AEmulator CLI (`aemu`)

A **from-scratch AArch64 emulator written in Rust**, developed in the open on the `feat/rust-android-port` branch.
The final goal is to run Android userland without QEMU, Unicorn, RSEmu or any prebuilt emulator. **Android does not
run yet.** The project proves progress with executable milestones rather than claiming compatibility early.

The released `main` branch remains the separate machine-control CLI. This branch is the new engine.

## What works now

- Sparse, page-granular guest memory with read/write/execute permissions and checked faults.
- Checked ELF64 little-endian AArch64 parsing and static PT_LOAD loading.
- A bounded AArch64 integer interpreter: move-wide, logic, arithmetic, flags, branches, link/return, literal and
  unsigned-offset loads/stores, NOP and SVC. Unsupported encodings fail with their address and instruction word.
- A small Linux syscall layer: `write`, `read`, `openat`, `close`, `fstat`, `brk`, anonymous `mmap`, `munmap`,
  `getpid`, `exit`/`exit_group`; unknown syscalls return `-ENOSYS`.
- Hand-assembled guest tests for Fibonacci, subroutines, literal loads, exact stdout/exit status and file I/O.

See [docs/emu-roadmap.md](docs/emu-roadmap.md) for the E0–E7 acceptance ladder and
[docs/engine-direction.md](docs/engine-direction.md) for the architectural decision.

## Build and run

All official builds and tests run in **GitHub Actions**. Do not use a local device as the build farm.

```bash
cargo build --release
cargo test --all-targets

target/release/aemu info
target/release/aemu elf ./program
target/release/aemu exec ./program --max-steps 10000000
```

`aemu exec` runs a static AArch64 ELF and forwards its file/console syscalls to the host. It is not a Linux
distribution or an Android system yet; dynamically linked programs and most syscalls are still ahead on the roadmap.

## Repository layout

```text
src/
  main.rs                 command-line shell
  error.rs                user-readable error type
  emu/
    memory.rs             sparse guest pages and permissions
    elf.rs                checked ELF64 parser
    machine.rs            ELF loader and bounded AArch64 interpreter
    linux.rs              syscall ABI plus real and in-memory hosts
    cpu/aarch64.rs        architectural register state
tests/
  guest_programs.rs       end-to-end E1/E2 checks
  guest/programs.rs       hand-assembled programs and expected results
docs/                     architecture decision and milestone evidence
.github/workflows/ci.yml  formatting, clippy, tests, release build
```

For contributors and AI agents, read [AGENTS.md](AGENTS.md) first. The short rules: no local builds, no external
emulator even as a test oracle, no unbounded execution, no silently accepting unknown instructions, and no Android
compatibility claim without the E7 evidence.

## CI evidence

**E0–E2 are green in run [49479868717](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49479868717)** at
commit `5e23abe`. The workflow runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, all unit and
guest tests, and a release build. Test logs are uploaded and the Linux binary is available as a build artifact. A
green run is required before marking a roadmap milestone complete.
