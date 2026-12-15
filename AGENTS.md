# AGENTS.md — working on AEmulator CLI

Read this before changing anything. It is the short version of the design and of the rules that keep the binary
small, fast and correct. [README.md](README.md) is the user-facing document; [docs/architecture.md](docs/architecture.md)
explains the internals.

## What this project is

`aemu` is a **single Rust binary** for AEmulator machines: profile management (JSON) plus a machine session with
headless / VNC / web-VNC / desktop displays and a QEMU-style console. It is **not** an Android emulator by itself:
the engine is an external process (`--exec`), and a built-in diagnostic guest (`pattern` backend) exists so displays
and control can be used and tested without one.

## Rules

1. **Build and test in GitHub Actions.** `.github/workflows/ci.yml` is the source of truth: `cargo fmt --check`,
   `cargo clippy --all-targets -- -D warnings` (warnings are errors), `cargo test --all-targets`, release build,
   desktop smoke test on Xvfb, and per-OS release builds. Do not claim a change works without a green run.
2. **Keep it light.** No async runtime, no GUI framework, no image/HTTP crates. New dependencies need a reason in the
   commit message. The release binary has a size budget in CI.
3. **Pure core, thin shell.** Logic that decides something (profiles, props, boot plan, search, command parsing,
   protocol framing) must be a pure function with unit tests. File/network/process effects live at the edges
   (`image`, `machine`, `monitor`, `vnc`, `web`, `desktop`, `main`).
4. **Never lose user data.** Edit image JSON as `serde_json::Value` and write it with `image::save_atomic`
   (temporary file + rename). Unknown keys must survive every write.
5. **One control surface.** New machine controls go into `console::execute` and are then available in the REPL, the
   monitor socket and the tests automatically. Do not add a second implementation.
6. **Errors are sentences.** Return `error::Error::Message` with text a user can act on. No `unwrap` on user input,
   no silent failures. Protocol reads must handle disconnects without panicking.
7. **Document what you change.** Update README (usage), the relevant doc in `docs/`, and `NOTICE.md` when you port or
   change behaviour. Update this file if the structure or the rules change.
8. **Respect the portability table** in [docs/compatibility.md](docs/compatibility.md): platform-specific code stays
   behind `#[cfg(unix)]`, `#[cfg(windows)]` or `#[cfg(not(target_os = "android"))]`.

## Layout

```
src/
  main.rs      argument dispatch + the session loop (thin)
  cli.rs       clap definitions: subcommands, not a pile of flags
  lib.rs       module map and crate documentation
  error.rs     one error type, user-readable messages
  image.rs     profile JSON: load, discover, resolve, atomic save
  props.rs     time zone / locale / boot properties (pure)
  profile.rs   eco/balanced/turbo, detect/apply/next, power advice (pure)
  search.rs    multi-word machine search (pure)
  boot.rs      fast-boot plan and apply (pure)
  host.rs      OS/arch/cores/memory
  output.rs    tables, key-value lists, human sizes
  display.rs   framebuffer, pixel conversions, PPM screenshots
  machine.rs   machine state, pattern + process backends, pause/resume/stop, input
  console.rs   the command language and the REPL
  monitor.rs   control socket (Unix / TCP), server and client
  vnc.rs       RFB 3.8 server (handshake, raw frames, input events)
  web.rs       HTTP + WebSocket transport, noVNC page
  desktop.rs   native window (minifb), desktop platforms only
tests/
  cli_smoke.rs end-to-end tests of the real binary, including a headless session driven through its monitor
docs/          architecture, engine protocol, OS compatibility
```

## Verification checklist for a change

1. `cargo fmt --all`
2. `cargo clippy --all-targets -- -D warnings`
3. `cargo test --all-targets` (new logic = new tests; protocol changes = a test that speaks the protocol)
4. `cargo build --release`
5. If the display changed: the Xvfb smoke test in CI must still print `desktop: N frames presented` with N > 0.
6. Push and read the CI result. Fix the failure in the next commit; never merge a red run.

## Release

Releases are cut by tagging `v*` only after a green `main`. Binaries come from the `build` matrix job (Linux gnu
x86_64/aarch64, macOS x86_64/arm64, Windows msvc, Android aarch64 via `cargo ndk`). Keep `README.md`'s limitation list honest when you add or remove capabilities.
