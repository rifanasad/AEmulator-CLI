# AEmulator CLI (`aemu`)

A **from-scratch AArch64 emulator written in Rust**, developed in the open on the `feat/rust-android-port` branch.
The final goal is to run Android userland without QEMU, Unicorn, RSEmu or any prebuilt emulator. **Android does not
run yet.** The project proves progress with executable milestones rather than claiming compatibility early.

The released `main` branch remains the separate machine-control CLI. This branch is the new engine.

## What works now

- Sparse, page-granular guest memory with read/write/execute permissions and checked faults.
- Checked ELF64 little-endian AArch64 parsing, ET_EXEC and ET_DYN PT_LOAD loading, real argv/auxv, file-backed
  `mmap`/`pread64`, and `MAP_FIXED` replacement. The musl dynamic linker runs in the guest and performs relocations.
- A bounded AArch64 integer interpreter with compiler coverage: move-wide, logic, arithmetic, flags, branches,
  link/return, literal/unsigned-offset/unscaled/register-offset loads and stores, load/store pairs with pre/post-index,
  conditional compare/select, bitfield, multiply/divide including long and high-half forms, exclusive/ordered atomics,
  logical immediates, shifted/extended register forms, scalar FP and a small NEON subset, TPIDR_EL0, and PAC/BTI hints
  treated as NOP. Unsupported encodings fail with their address and word.
- A Linux syscall layer for files, memory, clocks, signals, random data and thread lifecycle, plus a cooperative
  round-robin guest scheduler with per-thread TLS and futex sleep/wake. Unknown syscalls return `-ENOSYS`.
- Hand-assembled guest tests for Fibonacci, subroutines, literal loads, exact stdout/exit status and file I/O, plus
  CI-built clang freestanding and musl guests: `hello from clang`, `hello from musl`, a two-pthread mutex/join program
  that prints exactly `threads ok 100 3`, and a PIE dynamically linked by the guest musl ldso
  (`hello from dynamic musl`).
- E6 (bounded) ROM workflows and device bus: offline-tested JSON and legacy `rom.list` catalog parsing with local AND search,
  bounded HTTP downloads with redirect limits and SHA-256 verification, plus firmware staging import for
  ZIP, TAR, `TAR.MD5`, Odin `.md5` names and raw IMG. Android sparse structure is validated and the bounded
  `expand_android_sparse` API materializes dense RAW/FILL/DONT_CARE output with cleanup on failure. Importer still
  stores the original sparse image unless expansion is explicitly requested. Guest device files now exist for exact
  `/dev/console` and `/dev/graphics/fb0`, with bounded open/write/read/writev/readv/fstat/close routing; device
  descriptors now allocate the lowest free fd and reuse numbers after close, enforce `O_RDONLY`/`O_WRONLY`/`O_RDWR`
  access with `EBADF`, and expose signed `lseek` for the framebuffer; console and stdio streams return `ESPIPE`, while
  host-backed regular files seek through the Host trait (including past the end). `pread64` on the console returns
  `ESPIPE`, framebuffer `mmap` supports read-only `MAP_PRIVATE` snapshots plus bounded shared-live `MAP_SHARED`
  windows, ashmem regions are independently opened, bounded, and shareable live, and near-miss paths stay host files. Ext4 filesystem
  extraction, archive/updater-script symlink metadata, and bounded updater-script mode rules (`set_perm`,
  `set_perm_recursive`, `set_metadata`, and `set_metadata_recursive`) are present; modes apply only to staged regular
  files, map partition layout prefixes, and never follow host symlinks. The property store is guest-visible as a
  bounded read-only `/dev/__properties__` snapshot, and `/dev/input/event0` exposes whole 24-byte host-seeded evdev
  records plus bounded identity, name, property, and capability bitmap ioctl queries; a CI-built small userspace
  program opens four of the virtual devices through raw syscalls. `/dev/ashmem` adds a bounded metadata-only region
  with exact name, size, and protection-mask ioctls, but no shared-live mapping or data path. Boot/ramdisk analysis
  and the full device bus/input path remain unfinished.
  Imported `image.json` is staging metadata and sets `bootable: false`.

See [docs/emu-roadmap.md](docs/emu-roadmap.md) for the E0–E7 acceptance ladder and
[docs/engine-direction.md](docs/engine-direction.md) for the architectural decision.

## Build and run

All official builds and tests run in **GitHub Actions**. Do not use a local device as the build farm.

```bash
cargo build --release
cargo test --all-targets

target/release/aemu info
target/release/aemu elf ./program
target/release/aemu exec --max-steps 10000000 ./program
target/release/aemu supervisor --fb 2x1 ./init.rc ./root
target/release/aemu console ./program
target/release/aemu exec /lib/ld-musl-aarch64.so.1 --library-path /usr/lib/aarch64-linux-musl ./dynamic-program
target/release/aemu rom list
target/release/aemu rom search "pixel 15"
target/release/aemu rom download https://example.com/rom.zip --sha256 <64-hex> --import
target/release/aemu rom import ./rom.zip --images-dir ./images
target/release/aemu rom import ./sparse-system.img --images-dir ./images --expand
```

`aemu exec` runs an AArch64 ELF and forwards argv and its file/console syscalls to the host. The second form runs the
musl dynamic linker as a guest; that linker maps and relocates the dynamic program. `aemu console` reads
whitespace-separated `pause`, `resume`, `step`, and `stop` commands from stdin and executes one instruction per
`step` through the bounded console state machine. `aemu supervisor` parses the bounded init.rc subset from a file,
resolves each declared service's absolute normalized command path under the root directory, runs the chosen trigger
with shared binder, property, and framebuffer state, forwards each started service's stdout, reports the final
framebuffer dimensions, format, and FNV-1a 64-bit fingerprint on stderr, and fails closed on unsafe paths, missing
programs, empty runs, or non-zero exits. Top-level `import` lines are resolved from files
under the same root, depth-first at the import line, with the same absolute literal normalized path, file-count,
depth, and cycle bounds as the core parser, and fail closed on missing or unsafe imports. A `ctl.start` property set
from the guest property node is not stored: the supervisor treats it as a bounded control message, starts the named
service at most once per run, and fails closed on an unknown name. Init.rc `setprop` refuses special property names
the bounded store cannot model (`ctl.*`, `selinux.restorecon_recursive`, `sys.powerctl`, `persist.*`,
`next_boot.*`) at parse time; the guest node keeps `ctl.start` as its one control message and refuses any other
`ctl.*`, `selinux.restorecon_recursive`, `sys.powerctl`, `persist.*`, or `next_boot.*` set. A `class_start` plans the
non-disabled services of its class and records a pending start for each `disabled` one, mirroring init's
`SVC_DISABLED_START`; an `enable` action clears the flag and starts a service that holds such a pending start, while
an explicit `start` may launch a disabled service at any time and clears its disabled state. This is not a Linux
distribution or an Android system yet; devices,
Android's bionic ABI and most syscalls are still ahead on the roadmap.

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
    device.rs             bounded virtual UART, framebuffer, and property store
    snapshot.rs           bounded in-process core snapshots
    console.rs            console pause/resume/stop control
  catalog.rs             ROM catalog JSON and rom.list parsing/search
  analyzer.rs            bounded firmware profile analysis
  download.rs            bounded HTTP downloads and SHA-256 verification
  firmware.rs            ZIP/TAR/Odin/IMG staging import primitives
  updater.rs             bounded updater-script parsing and mode rules
tests/
  guest_programs.rs       end-to-end E1/E2 checks
  guest/programs.rs       hand-assembled programs and expected results
  e3_instructions.rs      hand-derived E3 instruction proofs
  e4_threads.rs           hand-derived E4 instruction and atomic proofs
  catalog.rs              offline catalog parser and AND search checks
  download.rs             fake-HTTP redirect, integrity and partial-file checks
  device_syscalls.rs      hand-derived device syscall ABI checks
  firmware.rs             path, partition, MD5 and raw-image checks
  firmware_archive.rs     ZIP/TAR/Odin fixture checks
  firmware_sparse.rs      Android sparse validation and expansion checks
  guest/e3_hello.c        freestanding clang guest
  guest/e3_musl_hello.c   static AArch64 musl guest
  guest/e4_threads.c      static musl pthread mutex/join guest
  guest/e5_dynamic_hello.c  PIE guest linked by musl ldso in the emulator
  guest/e6_devices.c      freestanding device ABI guest
  guest/e7_chain.c        six-role freestanding E7 supervisor chain guest
docs/                     architecture decision and milestone evidence
.github/workflows/ci.yml  formatting, clippy, tests, release build
```

For contributors and AI agents, read [AGENTS.md](AGENTS.md) first. The short rules: no local builds, no external
emulator even as a test oracle, no unbounded execution, no silently accepting unknown instructions, and no Android
compatibility claim without the E7 evidence.

## CI evidence

**E0–E5 are green in run [49627246353](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49627246353)** at
commit `426523a`: strict `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, 32 unit + 10 E3 + 12 E4 +
7 guest tests, a release build, and all clang/static-musl/pthread guests. The E5 guest is verified as PIE with
`PT_INTERP` and `DT_NEEDED libc.so`; the guest musl dynamic linker maps and relocates it, producing exactly
`hello from dynamic musl` and exiting 0 after 29,416 instructions. Early E6 ROM catalog, download and firmware
import foundations are green in run
[49699750193](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49699750193) at commit `00f7af8`; that run runs
84 tests offline, including ZIP/TAR/Odin fixtures, MD5 sidecar/trailer validation, fake-HTTP downloads and CLI
argument checks. Android sparse structural validation is additionally green in run
[49705124984](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49705124984) at commit `238006d`, bringing the
suite to 87 tests. Bounded sparse expansion and output-cleanup behavior are additionally green in run
[49709396484](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49709396484) at commit `9c76bcb`, bringing the
suite to 89 tests. Explicit `--expand` support in raw IMG and TAR import is green in run
[49713239328](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49713239328) at commit `669a1dd`, bringing the
suite to 91 tests. First guest device-file routing is green in run
[49729473726](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49729473726) at commit `9da1088`, bringing the
suite to 105 tests; that run proves exact `/dev/console` and `/dev/graphics/fb0` open/write/read/writev/readv/
fstat/close, short framebuffer transfers, ESPIPE pread, ENOSYS mmap, and host path fallback. Device descriptor
semantics are green in run
[49805463691](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49805463691) at commit `fbbd981`, bringing the
suite to 121 tests; that run proves lowest-free fd allocation and reuse across files/devices, access-mode denial with
`EBADF`, signed `lseek` offsets with SEEK_END/-1 and invalid-whence error paths, and post-close device use. Host
descriptor `lseek` semantics are green in run
[49815009134](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49815009134) at commit `5e6414e`, bringing the
suite to 123 tests; that run proves SEEK_SET/CUR/END on in-memory and real host files, past-end seeks reading zero
bytes, negative-target and invalid-whence EINVAL leaving the position unchanged, stdio streams returning ESPIPE,
unknown descriptors EBADF, and the restored positive `SEEK_END` framebuffer clamp. Ext4 rootfs extraction is green
in run [49885679740](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49885679740) at commit `8406db1`,
bringing the suite to 152 tests; that run proves hand-built 1/4 KiB ext4 images, htree directories, extent trees
with uninitialized and malformed branches, legacy pointers, fast/slow symlinks, system-as-root mappings, 64-bit
GDT checks, archive collision handling, global staging budgets, and bounded warnings. Archive symlink and
updater-script symlink analysis are green in run
[49892541929](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49892541929) at commit `7bb765c`, bringing the
suite to 164 tests; that run proves ZIP/TAR symlink metadata, bounded `symlink(...)` parsing, guest-root target
containment, archive precedence over ext4, deterministic `image.json` ordering, staging cleanup, and the absence of
host symlinks. Shared symlink-target validation is green in run
[49895500723](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49895500723) at commit `927eb33`, bringing the
suite to 167 tests; ext4 and archive/importer symlink metadata now use one bounded target validator and guest-root
containment resolver, with unit and ext4 regression coverage for backslash, control characters, escaping targets, and
valid relative targets. Updater-script mode application is green in run
[49920515631](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49920515631) at commit `621689f`, bringing
suite to 179 tests; that run proves bounded `set_perm`, `set_perm_recursive`, `set_metadata`, and
`set_metadata_recursive` parsing, staging-regular-file-only mode application, partition-layout mapping, missing-target
no-ops, no symlink following, and staging cleanup on mode failure. `image.json` remains schema 1 with `bootable: false`.
Property-store guest visibility is green in run
[49924555862](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49924555862) at commit `0f80bc6`, bringing
the suite to 181 tests; that run proves the exact `/dev/__properties__` path opens a deterministic read-only
character-device snapshot, control-character values are rejected, writes fail, and `lseek`/`pread` return `ESPIPE`.
The basic input event node is green in run
[49926173876](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49926173876) at commit `c1d30b5`, bringing
the suite to 183 tests; that run proves `/dev/input/event0` drains bounded host-seeded AArch64 evdev records as
whole 24-byte events, denies guest writes, and keeps `lseek`/`pread` at `ESPIPE`. It does not yet provide evdev
capability ioctls or the full device bus.
The first framebuffer mapping is green in run
[49930444958](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49930444958) at commit `a9de5ca`, bringing
the suite to 184 tests; that run proves a bounded read-only `MAP_PRIVATE` snapshot of `/dev/graphics/fb0`,
rejects shared or writable mappings, returns `ENXIO` for other devices, and validates offset/length bounds.
Framebuffer information ioctls are green in run
[49935109328](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49935109328) at commit `1a99cdf`, bringing
the suite to 186 tests; that run proves exact AArch64 LP64 `FBIOGET_VSCREENINFO` and `FBIOGET_FSCREENINFO` layouts,
RGB565 bitfields, packed/truecolor metadata, line length, and fail-closed `ENOTTY`/`EFAULT` paths. Mutating ioctls,
panning, colormap ioctls, and evdev capability ioctls remain absent.
The bounded firmware analyzer profile is green in run
[49944358571](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49944358571) at commit `eb4942b`, bringing
the suite to 196 tests; that run proves additive `image.json` profile extraction from staged regular files,
bounded property parsing, 64-bit-first ELF probes with ABI fallback, no symlink following, and `bootable: false`.
Boot planning and bootability analysis remain absent.
The bounded in-process core snapshot is green in run
[49963769007](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49963769007) at commit `90c1129`, bringing
the suite to 202 tests; that run proves coherent `Machine` + `LinuxState` pause/restore with slot/page/byte limits,
overwrite semantics, boundary validation, and missing-restore failure without mutating live state. Host-backed
descriptors are not captured; persistent snapshots and the console CLI remain absent.
Console pause/resume/stop control is green in run
[49990543859](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49990543859) at commit `1e6df65`, bringing
the suite to 206 tests; that run proves single-instruction stepping, pending-SVC pause with no output, stop from
Running/Paused, invalid-transition fail-closed behavior, and thread rotation at the same 512-instruction boundary
as `linux::run`. The interactive `aemu console` script command is green in run
[50072553179](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50072553179) at commit `706ae5b`, bringing
the suite to 208 tests; it reads `pause`/`resume`/`step`/`stop` commands from stdin, reports the guest exit code,
and rejects unknown commands without advancing the guest. Evdev capability ioctls are green in run
[50083274794](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50083274794) at commit `a2acb17`, bringing
the suite to 213 tests; that run proves exact AArch64 `EVIOCGVERSION`, `EVIOCGID`, `EVIOCGNAME`, `EVIOCGPROP`,
and `EVIOCGBIT` encodings and results for `/dev/input/event0`, fixed queries returning status zero, variable
queries returning the copied byte count, zero-length queries leaving memory untouched, `EFAULT` on bad pointers,
`EINVAL` on foreign or malformed requests, `ENOTTY` on other devices, and no mutation of the event queue or
framebuffer. A small CI-built userspace guest now proves the device path end to end: run
[50094113244](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50094113244) at commit `7fa05a2` keeps the
suite at 213 tests and adds `tests/guest/e6_devices.c`, which opens `/dev/graphics/fb0`, `/dev/input/event0`,
`/dev/console`, and `/dev/__properties__` through raw syscalls, reads exact `fb_var_screeninfo`/`fb_fix_screeninfo`
and evdev identity, writes an RGB565 red pixel to fb0 and reads the same bytes back through a second lease, writes
the virtual UART, reads the empty property snapshot, prints `devices ok`, and exits 0 after 392 instructions.
Strict mutating framebuffer ioctls are green in run
[50103281598](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50103281598) at commit `315ae43`, bringing
the suite to 216 tests; `FBIOPUT_VSCREENINFO` accepts only the exact current geometry and copies the identical var
back, every other var is `EINVAL`, `FBIOPAN_DISPLAY` always fails with `EINVAL` because the virtual surface has no
pan operation, bad pointers fault before validation, other devices report `ENOTTY`, unknown descriptors report
`EBADF`, and no request mutates the framebuffer.
A descriptive boot plan is green in run
[50116272789](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50116272789) at commit `5bcd1f4`, bringing the
suite to 219 tests; `image.json` gains an additive top-level `boot_plan` listing the E7 supervisor service chain
(servicemanager, surfaceflinger, zygote, system_server) with each step's required staged paths, a `present` flag, an
ordered `missing` list, and a `complete` flag. The plan starts at servicemanager because the E7 supervisor replaces
the guest init, is computed only from the bounded staged file list, never follows symlinks, and never flips
`bootable`, which stays `false`.
A bounded ashmem compatibility surface is green in run
[50139272569](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50139272569) at commit `9133ad8`, bringing
the suite to 222 tests; `/dev/ashmem` supports exact `ASHMEM_SET_NAME`/`GET_NAME`, `SET_SIZE`/`GET_SIZE`, and
`SET_PROT_MASK`/`GET_PROT_MASK` requests, including the default `dev/ashmem` name, 255-byte truncation with a final
NUL, `EFAULT` on bad pointers, a 16 MiB size bound, and `ENOTTY` for pin and unknown requests. Read/write, `lseek`,
and mmap remain fail-closed; this is a metadata/ABI surface, not shared-live ashmem backing or purge semantics.
A bounded snapshot file format and `aemu snapshot save|load|info` CLI are green in run
[50165254169](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50165254169) at commit `391ffc8`, bringing
the suite to 228 tests; `AUEMSNP1` version 1 captures registers, sparse guest pages, console streams, framebuffer
layout and pixels, the property snapshot, input events, ashmem metadata, and the cooperative thread table, and is
bounded to 8192 pages, 1024 threads, 64 MiB of core bytes plus a 1 MiB file overhead. Decoding is fail-closed: the
wrong magic or version, truncated, trailing, oversized, unaligned, or incoherent thread tables are rejected, and
`aemu snapshot info`/`load` pre-check the file size before reading.
A descriptive boot-readiness report is green in run
[50170541931](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50170541931) at commit `d4624a6`, bringing
the suite to 230 tests; `image.json` gains an additive top-level `boot_readiness` listing the base runtime
components (init, linker, libc, zygote, framework) with each component's accepted staged alternatives, a `present`
flag, the first matching `found` path, an ordered `missing` list, and a `ready` completeness flag. It is computed
only from the bounded staged file list, never follows symlinks, and never flips `bootable`, which stays `false`;
it is descriptive readiness, not a decision that Android boots.
A bounded shared-live framebuffer mapping is green in run
[50187107468](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50187107468) at commit `9616d76`, bringing
the suite to 233 tests; a `MAP_SHARED` mapping of `/dev/graphics/fb0` is a live window initialized from the device
bytes. Guest stores reach the framebuffer before the next framebuffer read/ioctl/exit, and a descriptor or host
framebuffer write is copied back into the shared window, so both directions are covered. The surface is bounded to
one live share per process, rejects nonzero offsets/over-long lengths/unreadable protections, releases the share on
an exact `munmap`, and persists the live share in the snapshot file. Snapshot files are now `AUEMSNP` version 2 for
this added state; the earlier version 1 format is rejected fail-closed. `MAP_PRIVATE` remains a read-only snapshot.
A bounded shared-live ashmem mapping is green in run
[50201231319](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50201231319) at commit `5179407`, bringing
the suite to 236 tests; `ASHMEM_SET_SIZE` allocates a zeroed region, a `MAP_SHARED` mapping of `/dev/ashmem`
requires a sized region, a length within the region, and a protection subset of its mask. Guest stores through the
mapping reach the bounded ashmem region before an ashmem read or exit, and the region then feeds the read/lseek and
snapshot paths. `ASHMEM_SET_SIZE` is rejected while a mapping is live, one shared ashmem window is allowed, an exact
`munmap` syncs and releases it, and `MAP_PRIVATE` remains a documented deferred anonymous surface. Snapshot files
are now `AUEMSNP` version 3, capturing the live ashmem share and region bytes; earlier versions are rejected.
Independent ashmem regions are green in run
[50225029266](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50225029266) at commit `36b88b9`, bringing
the suite to 238 tests; every `/dev/ashmem` open creates an independent bounded region with its own name, size,
protection mask and zeroed data, while `MAP_SHARED` windows for distinct regions stay live in parallel. Guest
stores through a mapping reach that region, so independent read/lseek paths return different contents. Size changes
are rejected only for the mapped region, an exact `munmap` syncs and releases the share, and snapshot files are now
`AUEMSNP` version 4, capturing every region and its live shares. With the device bus, shared-live framebuffer and
ashmem, and bounded snapshot persistence all verified, E6 is complete (bounded surface, not a bootable VM claim).
E7 has started with a bounded userspace binder broker: run
[50247041980](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50247041980) at commit `0b2feff`, bringing
the suite to 241 tests. `BinderBroker` registers named services, resolves names, links clients for death
notifications, queues and replies transactions with bounded payload and outstanding state, and on process close
removes dying services while delivering exactly one notice per linked client. It returns only the notices created by
that close and cancels pending traffic involving the closed process. This is a broker-only gate, not a running
Android userspace. The guest-facing adapter over that broker is green in run
[50300090620](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50300090620) at commit `0d66339`, bringing
the suite to 252 tests: `/dev/binder` is a syscall-level device with a bounded ioctl ABI, every declared byte of the
48-byte call and 16-byte drain structs is read before use so a truncated struct faults with `EFAULT` while a payload
error propagates as its own errno, and the incoming/replies/deaths drains deliver one record per call with a
peek-then-commit scheme that never consumes a record whose guest copy faulted. Two guest processes (service owner
pid 10, clients 20 and 30) drive register, lookup, transact, reply, and death-link round trips in CI, alongside
0–65-byte names, pid zero, unmapped payload pointers, the 64 KiB payload limit, and page-boundary call and drain
structs; `lseek`, `fstat`, read, write, mmap, and unknown ioctls stay fail-closed. Snapshot files are `AUEMSNP`
version 5 and round-trip the whole broker state with `state_bytes()` matching the written bytes exactly, while every
other version is rejected. This is a bounded adapter over the userspace broker, not bionic compatibility and not a
running Android userspace. The first bionic syscall step is green in run
[50317417232](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50317417232) at commit `afaff22`, bringing the
suite to 258 tests: `prctl` answers `PR_SET_NAME`/`PR_GET_NAME` on a 16-byte NUL-padded comm, `PR_GET_DUMPABLE`/
`PR_SET_DUMPABLE` with the kernel's argument validation, and the one-way `PR_SET_NO_NEW_PRIVS` with its exact
five-register request, while the AArch64 pointer-authentication and tagged-address controls keep their documented
bounds and every option without interpreter-backed semantics (map names, seccomp, capability sets, timerslack,
pdeath signals, subreaper) returns `-EINVAL` instead of a faked success. Those three stateful answers live in the
cooperative thread, so snapshot files become `AUEMSNP` version 6 with a length-prefixed comm and both flags per
thread; versions 0-5, 7 and `u32::MAX` stay rejected. The broker limits now have ioctl-level coverage too: the 65th
service and the 257th outstanding transaction are refused without disturbing the queues already accepted. The Android
mmap flag step is green in run
[50322708816](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50322708816) at commit `964c04e`, bringing the
suite to 259 tests: `mmap` refuses an unimplemented flag with `-EOPNOTSUPP` and requires exactly one mapping type,
while Android's `MAP_STACK`, `MAP_NORESERVE`, `MAP_POPULATE` and `MAP_FIXED_NOREPLACE` are accepted —
`MAP_FIXED_NOREPLACE` keeps a live range and reports `-EEXIST` rather than replacing it. `MAP_SYNC`,
`MAP_SHARED_VALIDATE` and `MAP_UNINITIALIZED` stay refused so a guest can tell a supported mapping from a guessed
one, and every E3-E6 guest still passes on the same run. `sigaltstack` is green in run
[50330727325](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50330727325) at commit `4cfcd06`, bringing the
suite to 261 tests: the 24-byte `stack_t` is read and written field by field so a truncated struct is `EFAULT`, the
flag word is validated against the two flags Linux accepts, a new stack must reach the AArch64 `MINSIGSTKSZ` size,
`SS_ONSTACK` is refused on a new request, and the old stack is written before the new one is validated the way the
kernel does. The recorded range is reported back verbatim, so snapshot files become `AUEMSNP` version 7 carrying base,
size and flags per thread. This surface delivers no signals, so no handler runs on the recorded stack and the request
exists only for a guest to observe its own setting. `uname` is green in run
[50334086600](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50334086600) at commit `303b7df`, bringing the
suite to 263 tests: the 390-byte six-field `utsname` struct is filled deterministically, with `sysname` `"Linux"` and
`machine` `"aarch64"` describing the emulated guest exactly, the node name fixed at `localhost`, and the release and
version fields naming this interpreter instead of pretending to be a Linux kernel build. A value that would not fit
its 65-byte slot is an error sentence rather than a silent truncation, and an unwritable guest buffer is `EFAULT`.
`getrusage` is green in run
[50336160468](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50336160468) at commit `212c873`, bringing the
suite to 264 tests: for the two targets Linux defines, `RUSAGE_SELF` reports the guest's own virtual time as `ru_utime`
and `RUSAGE_CHILDREN` reports zeros because a bounded child that has not reported its usage has none, while the system
time and the page, signal and context-switch counters are zero since the interpreter has no host scheduler to attribute
them to. Any other target is `EINVAL` and an unwritable buffer is `EFAULT`. `eventfd2` is green in run
[50357083890](https://github.com/rifanasad/AEmulator-CLI/actions/runs/50357083890) at commit `654420c`, bringing the
suite to 266 tests: the counter follows the kernel's `eventfd_ctx_do_read` and `eventfd_write` — a plain read drains
the whole counter, `EFD_SEMAPHORE` hands out one unit per read, a read buffer shorter than eight bytes is `EINVAL`,
the `u64::MAX` sentinel is not writable, and a sum past `u64::MAX` is `EAGAIN` rather than a wrap. An empty counter
answers `EAGAIN` because the surface refuses to create a blocking eventfd (`EOPNOTSUPP`) instead of parking a guest
thread, and a flag word outside the `EFD` set is `EINVAL` exactly as the kernel's `do_eventfd` answers. The counter
lives beside the descriptor lease so closing it drops the state, `lseek` reports the unchanged position the way the
kernel's `noop_llseek` does, `fstat` reports the anonymous-inode regular-file shape, and `ioctl` reports `ENOTTY`.
`epoll` is green in run
[52589800594](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52589800594) at commit `dff2a35`, bringing the
suite to 272 tests: `epoll_create1` accepts only `EPOLL_CLOEXEC` and binds one instance in the device bus, and
`epoll_ctl` follows the kernel's check order — the 16-byte record is copied before any descriptor is inspected for
every op but `DEL`, then the descriptors, then the epoll-specific refusals, then the opcode — answering `EBADF`,
`EINVAL`, `EEXIST`, `ENOENT`, `ENOSPC`, and `EFAULT` accordingly. `EPOLLWAKEUP` is stripped as the kernel does,
a self-registration, a nested epoll instance, and `EPOLLEXCLUSIVE` are refused with `EINVAL`, and the interest list is
bounded at 256 entries so the 257th add is `ENOSPC`. `epoll_pwait` answers an immediate poll only: any timeout other
than zero or any signal mask is refused with `EOPNOTSUPP` instead of parking a guest thread, while `maxevents` is
validated as a positive int and the whole output range is checked for write access before a single record is copied.
Readiness is reported only where it can be proven — the device bus masks, the eventfd counter, the in-memory file
cursor, `EPOLLERR` for binder and for a write interest on ashmem — and host stdio is refused with `EPERM`;
`EPOLLONESHOT` is disarmed once reported and re-armed by `MOD`, and `EPOLLET` is served as a level query. Snapshot
version 8 carries the epoll interest lists, while the eventfd counter lives on the host and must be re-bound on
restore. A syscall-number audit is green in run
[52590703480](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52590703480) at commit `5926a66`, bringing the
suite to 273 tests: every implemented `__NR_*` constant is asserted against the values in
`include/uapi/asm-generic/unistd.h`, and `sigaltstack` was corrected from `131` (the `tgkill` slot) to the kernel's
`132` for AArch64, so a guest issuing the real ABI number now reaches the handler. `inotify` is green in run
[52641912099](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52641912099) at commit `90cb23e`, bringing the
suite to 280 tests: `inotify_init1` accepts only `IN_CLOEXEC` and `IN_NONBLOCK` and refuses a blocking instance with
`EOPNOTSUPP`, `inotify_add_watch` follows the kernel's ordering and mask set (22 bits, `EEXIST` for `IN_MASK_CREATE`
on an existing watch, `ENOSPC` past 256 watches, `EBADF`/`EINVAL`/`EFAULT`/`ENOENT` where the kernel answers them),
and `inotify_rm_watch` queues the `IN_IGNORED` record behind the removal. Events are generated only from operations
this interpreter can prove: `IN_OPEN` and `IN_CREATE` with the child name on `openat`, `IN_ACCESS` on a read,
`IN_MODIFY` on a write, `IN_CLOSE_WRITE`/`IN_CLOSE_NOWRITE` on close, `IN_ONESHOT` delivery followed by
`IN_IGNORED`, and one `IN_Q_OVERFLOW` when the 1024-event queue is full. The wire format is the kernel's 16-byte
header plus the padded name, an empty queue is `EAGAIN`, and a first record too small for the buffer is `EINVAL`.
Directory-child events for rename and unlink are not generated because this guest surface has no rename or unlink
syscall, and the watch table and queue are host state that a snapshot does not carry, so a restore re-binds them.
`memfd_create` is green in run
[52660883266](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52660883266) at commit `38f1699`, bringing the
suite to 284 tests: the flag word is validated exactly as `SYSCALL_DEFINE2(memfd_create)` validates it (an unknown
bit and `MFD_EXEC` with `MFD_NOEXEC_SEAL` are `EINVAL`, a huge-page file is `EOPNOTSUPP` because this surface has no
backing store for it, and a name with no terminator inside the kernel's 250-byte window is `EFAULT`), and the file is
an anonymous inode reported by `fstat` as a 0600 regular file whose size is the bytes written. Reads are short at the
end, a write past the end zero-fills the gap the way shmem does, `pread64` reads at an offset without moving the
lease, `lseek` moves anywhere from the start, and a write past the 16 MiB bound is `EFBIG`. Snapshot version 9 carries
the memfd table, so a restore keeps the name, the flags, and the bytes.
A first bounded init.rc supervisor is green in run
[52668167823](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52668167823) at commit `7473036`, bringing
the suite to 288 tests: `emu::supervisor` parses the `service` subset of `init.rc` (service lines in file order,
comments, blank lines, and indented option lines that are counted but not acted on) and fails closed on any other
directive, a duplicate service name, an over-long table, or a service line without a command. `Supervisor::run`
starts each service in order as its own guest program with its own `MemoryHost` and `LinuxState`, records the name,
exit code, steps, and stdout of each one, and stops on a missing program or a guest error instead of continuing the
chain. A report counts as a completed chain only when it is non-empty and every service exited zero; the supervisor
does not boot an OS or claim a boot beyond that. The supervisor now carries one binder broker across the whole
service chain, green in run
[52669177180](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52669177180) at commit `ab11fe4`, bringing
the suite to 290 tests: a service that registers `/dev/binder` through the guest ioctl ABI is visible to a service
started after it, and a lookup with no prior registration is still `ENOENT` in a fresh run. Each service keeps its
own address space, host, and descriptor table; only the broker is shared, and `run_with_binder` leaves it observable
after the chain returns so a host or a later service can inspect registrations, links, and transactions. A service
that exits without `BINDER_CLOSE` leaves its registrations in place, which is a documented bounded-adapter
simplification rather than the kernel's binder death cleanup.
The supervisor now plans services through init.rc `on <trigger>` actions, green in run
[52670230524](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52670230524) at commit `2679135`, bringing
the suite to 292 tests: services may declare `class` (default `default`), `disabled`, and `oneshot`; actions accept
`start <service>` and `class_start <class>`; `class_start` skips `disabled` services while an explicit `start` may
launch them, and planning the same service twice is a no-op. `run` executes the `on boot` action and `run_trigger`
runs any bare trigger, combining repeated blocks in file order; an unknown trigger, service, class, action command,
or malformed option fails closed, and the supervisor still does not boot an OS.
The supervisor now resolves top-level init.rc imports out of a caller-supplied file map, green in run
[52670984522](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52670984522) at commit `d268b6a`, bringing
the suite to 295 tests: imports are parsed depth-first at the import line, so imported services and actions keep
their file order, and action references are validated across the merged file set. Import paths must be absolute,
literal, normalized ASCII under the 256-byte path, 16-file total, and 8-level depth bounds; property expansion,
wildcards, relative paths, `.`/`..` segments, missing files, repeated or cyclic imports, and indented imports fail
closed. `parse` still handles one source and rejects `import` without a file map; the supervisor still does not
boot an OS.
The supervisor now applies init.rc `setprop` commands, green in run
[52671612046](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52671612046) at commit `af050e4`, bringing
the suite to 296 tests: actions accept `setprop <name> <value>` validated with the same bounded rules as the guest
property store, and matching action blocks execute in textual order. Each service receives a copy of the store as
it stands at its `start`, so it reads those properties through `/dev/__properties__`; a `setprop` after a `start`
is not visible to the service already run, and a guest cannot mutate the caller's store.
`run_trigger_with_properties` exposes a caller-owned store, while `run`, `run_with_binder`, and `run_trigger` use
a fresh store per call; action commands misplaced in a service block fail closed.
The supervisor now accepts init.rc `trigger <name>` commands as well, green in run
[52672249648](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52672249648) at commit `6456b2f`, bringing
the suite to 299 tests: a `trigger` command queues another bare trigger to run after the current event's remaining
commands and actions finish, so a queued `setprop` is still later than the current event's services and a repeated
`start` across events is a no-op. The trigger target must exist among the parsed `on` actions and obey the same
short bare-word rule; deferred work is bounded at 64 events and 64 pending triggers, and a trigger cycle or a full
queue fails closed. `trigger` misplaced in a service block is rejected, and the supervisor still does not boot an
OS.
The supervisor now triggers exact init.rc `property:<name>=<value>` actions from `setprop`, green in run
[52673299760](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52673299760) at commit `3211ac6`, bringing
the suite to 302 tests: `on property:<name>=<value>` accepts exactly one name/value pair validated with the
property store's own rules, rejects wildcards, empty values, and malformed names, and is distinct from a bare
trigger; a `setprop` whose new name and value match an action queues that event behind the rest of the current
event, including when the stored value is unchanged, and all matching action blocks run in file order. Initial
properties already in a caller's store queue nothing by themselves, a `trigger` command may only target a bare
trigger, and a property trigger cycle fails closed at the same 64-event bound as bare triggers. The supervisor
still does not boot an OS.
The supervisor now accepts `&&`-joined compound init.rc triggers, green in run
[52674920095](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52674920095) at commit `02b00c9`, bringing
the suite to 307 tests: `on <trigger> [&& <trigger>]*` takes at most one bare event trigger and exact
`property:<name>=<value>` conditions, limited to 8 triggers, and rejects stray or missing `&&`, repeated event
triggers, duplicate property names, invalid properties, and wildcard property patterns. An event-triggered action
runs only when its event is processed with every property condition satisfied by the live store, so a property set
later does not revive a past event; a property-only compound action runs when a queued `setprop` change matches one
of its conditions with the captured value while the rest are checked against the live store, in file order with
plain actions. The supervisor still does not boot an OS.
The supervisor now shares one framebuffer across the whole service chain, green in run
[52684989108](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52684989108) at commit `bc58c87`, bringing
the suite to 308 tests: `run_trigger_with_framebuffer` carries a caller-owned `FrameBuffer` between services with
the same `mem::take` hand-off the binder broker uses, so a service that draws to `/dev/graphics/fb0` is visible to
the next service and to the caller after the run; `run_trigger_with_properties` keeps its signature and delegates
with an internal framebuffer. A hand-assembled surfaceflinger writes an RGB565 pattern and a launcher reads it back
in one boot-ordered chain, proving the display leg of the E7 service order; the supervisor still does not boot an OS.
The supervisor now orchestrates the full E7 boot chain in one proven run, green in run
[52687095139](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52687095139) at commit `2c3c22d`, bringing
the suite to 309 tests: a single `on boot` action starts servicemanager (which registers its binder name), then
surfaceflinger draws an RGB565 frame, and a two-stage `property:` gate starts system_server and finally the launcher
only after `sys.boot_completed` is set; the launcher reads the property store back and sees `sys.boot_completed=1`,
while the binder registration outlives the run and surfaceflinger's frame is in the shared framebuffer. This is the
E7 service order proven end to end over the shared binder, property, and framebuffer state; the supervisor still does
not boot an OS.
The supervisor now lets a guest set properties through a bounded property-service node, green in run
[52693715329](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52693715329) at commit `e5728f1`, bringing
the suite to 313 tests: a guest opens the ioctl-only `/dev/aemu/property_service` node and issues `PROP_SET` with a
name/value record, which is validated at request time with AOSP's `PropertySet` rules and queued for the supervisor
to apply to the caller's store after the service exits, firing its `on property:` action in the same run. `ro.*`
properties are write-once (a second set is `EACCES`), `ctl.*`, `sys.powerctl`, `persist.*`, and `next_boot.*` are
refused as `EOPNOTSUPP`, and an illegal name or value is `EINVAL`; AOSP's real property service is an AF_UNIX socket
that this bounded surface deliberately does not implement. The supervisor still does not boot an OS.
The supervisor now closes the guest-driven `boot_completed` loop, green in run
[52694875792](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52694875792) at commit `cd37922`, bringing
the suite to 314 tests: a system_server guest sets `sys.boot_completed=1` through the bounded property-service
node, which fires `on property:sys.boot_completed=1` to start the launcher, and the launcher guest reads
`sys.boot_completed=1` back from the cloned property store. The supervisor still does not boot an OS.
The launcher leg is now painted on the shared display, green in run
[52698015540](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52698015540) at commit `8e88920`, bringing
the suite to 315 tests: after the system_server guest sets `sys.boot_completed=1`, the launcher guest reads its
property snapshot back and paints its RGB565 frame into the shared framebuffer. The supervisor still does not boot
an OS.
The package-manager leg now answers the launcher through the guest binder broker, green in run
[52698854951](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52698854951) at commit `8765db5`, bringing
the suite to 316 tests: a system_server guest registers a `package` binder service, a client guest looks it up and
transacts a `com.android.launcher` query, a package_manager guest drains the queued transaction and replies with
`com.android.launcher/.Launcher`, and the launcher guest drains the reply and reads the answer. Because the
supervisor runs services to completion sequentially, the transaction waits until the owner's later guest run drains
it; the supervisor still does not boot an OS.
One integrated run now chains all three E7 elements, green in run
[52699624679](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52699624679) at commit `9965319`, bringing
the suite to 317 tests: a servicemanager guest registers handle 1, a surfaceflinger guest paints a boot frame, and a
system_server guest registers the `package` service and sets `sys.boot_completed=1`; the property trigger then runs
the package client, the package manager that drains the query and replies `com.android.launcher/.Launcher`, and a
launcher guest that reads the reply and the property snapshot and paints its own frame over the boot frame. The
supervisor still runs guest programs to completion sequentially rather than booting an OS.
The bounded init.rc supervisor is now reachable from the binary itself, green in run
[52700622026](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52700622026) at commit `9a44ec9`, bringing
the suite to 321 tests across 15 test binaries and the release binary to 3.232.448 bytes: `aemu supervisor
[--trigger NAME] [--max-steps N] [--fb WIDTHxHEIGHT] <init.rc> <root-dir>` parses the same init.rc subset, maps
each declared service's absolute normalized command path under the root directory, runs the chosen trigger with
shared binder, property, and framebuffer state, forwards each started service's stdout, prints exit/step summaries
on stderr, and fails closed on unsafe paths, missing programs, empty runs, or non-zero exits. Top-level imports stay
outside this CLI form and the supervisor still does not boot an OS.
A clang-built freestanding guest C chain now runs the same E7 sequence through `aemu supervisor`, green in run
[52701191573](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52701191573) at commit `63b012d`, with the
suite at 321 tests across 15 test binaries and the release binary at 3.232.448 bytes. CI compiles one source file,
`tests/guest/e7_chain.c`, into six AArch64 static binaries selected by `-DE7_ROLE=1..6`, lays them out under an
init.rc root directory, and runs `aemu supervisor --trigger boot --fb 2x1`; servicemanager (315 instructions),
surfaceflinger (30), system_server (645), package_client (417), package_manager (1110), and launcher (1110) all exit
zero, and stdout is exactly `com.android.launcher/.Launcher` followed by the `sys.boot_completed=1` property
snapshot. The guest programs use the same bounded binder/property ioctl adapter as the hand-assembled fixtures, not
the AOSP binder wire protocol or a real init/bionic userland, and the supervisor still does not boot an OS.
The `aemu supervisor` CLI now resolves top-level `import` lines under the root directory with the core parser's
path, file-count, depth, and cycle bounds; green in run
[52702576731](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52702576731) at commit `b5caded`, with 324
tests across 15 test binaries and the release binary at 3.233.568 bytes. The CI E7 step now writes the services to
an imported `/system/etc/init/e7.rc` under the guest root and gives the CLI an init.rc containing only
`import /system/etc/init/e7.rc`; the same six clang-built guest services exit zero and print the same answer and
property snapshot. Imported paths are literal paths under the root, never host-absolute paths, and the supervisor
still does not boot an OS.
The supervisor now treats `ctl.start` as a bounded control message, green in run
[52703540934](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52703540934) at commit `c2ba85e`, with 327
tests across 15 test binaries and the release binary at 3.234.624 bytes. A `ctl.start` set from the guest property
node or an init.rc `setprop` command is not stored; it schedules the named service at most once and an unknown
service fails closed, while other `ctl.*` names, `sys.powerctl`, `persist.*`, and `next_boot.*` stay `EOPNOTSUPP` on
the guest node. In the CI E7 chain package_manager (1440 instructions) now hands off to the launcher by setting
`ctl.start=launcher` after replying, and the `on property:` action starts only package_client and package_manager;
all six clang-built guest services still exit zero with the same answer and property snapshot, and the supervisor
still does not boot an OS.
The guest property node now also reads one property by name, green in run
[52705180161](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52705180161) at commit `718486a`, with 330
tests across 15 test binaries and the release binary at 3.235.584 bytes. `PROP_GET` (`_IOWR('P', 2, 32)`) on
`/dev/aemu/property_service` takes the same 32-byte name/value record, validates the name with AOSP's `PropertySet`
rules, and copies the NUL-terminated value from the guest's own store clone into the caller's buffer with the value
length as return; a missing property is `ENOENT`, an illegal name `EINVAL`, a buffer shorter than the value plus NUL
`ENOSPC` before any byte is written, and an unreadable record or unwritable buffer `EFAULT`, while an unknown
request stays `ENOTTY`. In the CI E7 chain the launcher (1292 instructions) now reads `sys.boot_completed` by name
through `PROP_GET` instead of the `/dev/__properties__` snapshot and prints `sys.boot_completed=1` from that value;
all six clang-built guest services still exit zero with the same answer and property output, and the supervisor
still does not boot an OS.
The supervisor now supports the init.rc `enable` action command, green in run
[52706303611](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52706303611) at commit `c7020ba`, with 332
tests across 15 test binaries and the release binary at 3.236.448 bytes. `enable <service>` names a declared service
and clears its `disabled` flag for the rest of the run, so a later `class_start` can plan it while a `class_start`
before the `enable` still skips it; an explicit `start` may launch a disabled service at any time, an unknown name or
misplaced command fails closed, and the flag is runtime state that starts fresh on each run. In the CI E7 chain the
six clang-built services still exit zero with the same answer and `sys.boot_completed=1` output, and the supervisor
still does not boot an OS. The init.rc `disable` command remains outside the subset and fails closed, so a service's
runtime enabled state only ever clears.
The supervisor CLI now reports the final display state, green in run
[52707058341](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52707058341) at commit `0804b96`, with 333
tests across 15 test binaries and the release binary at 3.236.704 bytes. After the services exit, `aemu supervisor`
prints `aemu: framebuffer <width>x<height> <format> fnv1a64=<hex>` on stderr with the FNV-1a 64-bit fingerprint of
the raw framebuffer bytes, so a run reports up to 64 MiB of display state compactly. The CI E7 step now also checks
that the final frame is exactly the launcher frame, `fnv1a64=fbd613ec258af0cd` for its four bytes on the 2x1 RGB565
surface, alongside the unchanged stdout of all six services, and the supervisor still does not boot an OS.
The supervisor now accepts wildcard init.rc property triggers, green in run
[52707608050](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52707608050) at commit `5125962`, with 336
tests across 15 test binaries and the release binary at 3.237.024 bytes. `property:<name>=*` uses `*` as the whole
value to match any value of a set property, while exact values keep the property store's validation; an empty
name or value, a wildcard anywhere other than the whole value, and duplicate property names still fail closed. A
property-only wildcard action runs when the named property changes to any value, and in a `&&` compound a wildcard
condition on another property requires that property to be set, so an unset property satisfies no condition. The
CI E7 chain still runs the same six clang-built services to zero exits with the same output and launcher frame,
and the supervisor still does not boot an OS.
The supervisor now accepts multiple class names on a service's `class` option, green in run
[52708610475](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52708610475) at commit `342ccd3`, with 338
tests across 15 test binaries and the release binary at 3.242.272 bytes. A `class` option takes one or more names
(up to eight), replaces any earlier class list for that service, and deduplicates the names into sorted order,
mirroring init's class set; a service with no `class` option remains in `default`. `class_start <class>` now matches
a service when any of its class names equals the target, and validation still fails closed on unknown classes. The
CI E7 chain still runs the same six clang-built services to zero exits with the same output and launcher frame, and
the supervisor still does not boot an OS.
The supervisor now rejects special init.rc `setprop` names, green in run
[52709587519](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52709587519) at commit `5fc9833`, with 339
tests across 15 test binaries and the release binary at 3.243.040 bytes. Init's `do_setprop` refuses every `ctl.*`
name and `selinux.restorecon_recursive`, and the parser now fails closed on those at parse time plus `sys.powerctl`,
`persist.*`, and `next_boot.*`, whose semantics the bounded store does not model; previously an init.rc
`setprop ctl.start` was accepted, which did not match init. The guest property node still treats `ctl.start` as a
bounded control message and now also refuses `selinux.restorecon_recursive` with `EOPNOTSUPP`. The CI E7 chain
still runs the same six clang-built services to zero exits with the same output and launcher frame, and the
supervisor still does not boot an OS.
The supervisor now mirrors init's `SVC_DISABLED_START` for disabled services, green in run
[52710407362](https://github.com/rifanasad/AEmulator-CLI/actions/runs/52710407362) at commit `16670bf`, with 340
tests across 15 test binaries and the release binary at 3.243.488 bytes. A `class_start` now plans the non-disabled
services of its class and records a pending start for each `disabled` one instead of merely skipping it; a later
`enable` clears the flag and starts the service at that point when a pending start exists, while without one it only
marks the service enabled for a later `class_start`, and an explicit `start` clears the disabled state it launches.
The dead init.rc `ctl.start` branch in the supervisor's property step was also removed, since the parser already
rejects `ctl.*`. The CI E7 chain still runs the same six clang-built services to zero exits with the same output and
launcher frame, and the supervisor still does not boot an OS.
E4 was verified in run
[49588221664](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49588221664) at commit `27ccb13`, E0–E3 in run
[49553327189](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49553327189) at commit `e1ab004`, and E0–E2 in
run [49479868717](https://github.com/rifanasad/AEmulator-CLI/actions/runs/49479868717) at commit `5e23abe`. Test logs
are uploaded and the Linux binary is available as a build artifact. A green run is required before marking a roadmap
milestone complete.
