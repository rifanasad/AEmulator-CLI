# AEmulator CLI (`aemu`)

A **from-scratch AArch64 emulator written in Rust**, developed in the open on the `feat/rust-android-port` branch.
The final goal is to run Android userland without QEMU, Unicorn, RSEmu or any prebuilt emulator. **Android does not
run yet.** The project proves progress with executable milestones rather than claiming compatibility early.

The released `main` branch remains the separate machine-control CLI. This branch is the new engine.

## What works now

- Sparse, page-granular guest memory with read/write/execute permissions and checked faults.
- Checked ELF64 little-endian AArch64 parsing and static PT_LOAD loading.
- A bounded AArch64 integer interpreter with compiler coverage: move-wide, logic, arithmetic, flags, branches,
  link/return, literal/unsigned-offset/unscaled/register-offset loads and stores, load/store pairs with pre/post-index,
  conditional compare/select, bitfield, multiply/divide including long and high-half forms, exclusive/ordered atomics,
  logical immediates, shifted/extended register forms, scalar FP and a small NEON subset, TPIDR_EL0, and PAC/BTI hints
  treated as NOP. Unsupported encodings fail with their address and word.
- A Linux syscall layer for files, memory, clocks, signals, random data and thread lifecycle, plus a cooperative
  round-robin guest scheduler with per-thread TLS and futex sleep/wake. Unknown syscalls return `-ENOSYS`.
- Hand-assembled guest tests for Fibonacci, subroutines, literal loads, exact stdout/exit status and file I/O, plus
  CI-built clang freestanding and static AArch64 musl guests: `hello from clang`, `hello from musl`, and a two-pthread
  mutex/join program that prints exactly `threads ok 100 3`.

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
    cpu/aarch64/extra.rs  compiler instruction families used from E3
tests/
  guest_programs.rs       end-to-end E1/E2 checks
  guest/programs.rs       hand-assembled programs and expected results
  e3_instructions.rs      hand-derived E3 instruction proofs
  e4_threads.rs           hand-derived E4 instruction and atomic proofs
  guest/e3_hello.c        freestanding clang guest
  guest/e3_musl_hello.c   static AArch64 musl guest
  guest/e4_threads.c      static musl pthread mutex/join guest
docs/                     architecture decision and milestone evidence
.github/workflows/ci.yml  formatting, clippy, tests, release build
```

For contributors and AI agents, read [AGENTS.md](AGENTS.md) first. The short rules: no local builds, no external
emulator even as a test oracle, no unbounded execution, no silently accepting unknown instructions, and no Android
compatibility claim without the E7 evidence.

## CI evidence

**E0–E4 are green in run [49588221664](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49588221664)** at
commit `27ccb13`: strict `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, 30 unit + 9 E3 + 12 E4 +
7 guest tests, a release build, the clang freestanding guest (`hello from clang`), the static AArch64 musl guest
(`hello from musl`), and the static musl pthread guest (`threads ok 100 3`, exit 0 after 10,342 instructions). The
first E4 pthread proof landed in run [49581312998](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49581312998)
at commit `876b8fd`; E0–E3 were previously verified in run
[49553327189](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49553327189) at commit `e1ab004`, and E0–E2 in
run [49479868717](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49479868717) at commit `5e23abe`. Test logs
are uploaded and the Linux binary is available as a build artifact. A green run is required before marking a roadmap
milestone complete.
