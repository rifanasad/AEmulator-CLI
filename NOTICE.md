# NOTICE

AEmulator CLI is a new, independent Rust project. It is not a port of the AEmulator application's emulator core, and
it contains no Android firmware, engine binaries, or proprietary components.

## Ported behaviour (GPL-3.0, from AEmulator Plus)

The following rules were ported from AEmulator Plus (https://github.com/rifanasad/AEmulator-Plus) so that the CLI and
the app agree on a machine's configuration:

- `src/props.rs` — `core/GuestTimeZone.kt` (region ids pass through, fixed offsets keep minute precision, POSIX
  `Etc/GMT±h` whole hours) and `core/GuestLocale.kt` (`persist.sys.locale` on 5.0+, `persist.sys.language`/`country`
  on older guests, script subtags on 7.0+, validation that leaves the firmware default alone).
- `src/profile.rs` — `core/PerfProfile.kt` (Eco/Balanced/Turbo, `detect`/`apply`/`next`, Eco also skipping the boot
  animation) and `core/PowerAdvice.kt` (Eco when hot or at ≤25 % battery off charger).
- `src/search.rs` — `ui/LibrarySearch.kt` (every query word must match one of the machine's labels).
- `src/boot.rs` — the fast-boot reasoning behind `skipBootAnimation`, JIT and `fullDexopt`.
- `src/machine.rs` — the process-group `SIGSTOP`/`SIGCONT` model of `core/GuestFreezer.kt`.

Everything else (framebuffer, VNC server, WebSocket transport, desktop window, monitor protocol, console, CLI) is new
code written for this project.

## Dependencies

`clap`, `serde`, `serde_json`, `libc`, `sha1`, `base64`, `minifb` — all permissively licensed Rust crates, used as
libraries. noVNC is loaded by the served web page from its CDN and is not bundled.
