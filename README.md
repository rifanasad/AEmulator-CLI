# AEmulator CLI (`aemu`)

One small **Rust** binary for AEmulator machines: inspect and tune image profiles in milliseconds, and run a guest
with **headless**, **VNC**, **web-VNC** or a **desktop window** display, controlled by a **QEMU-style console**.

- **No boot needed to manage machines.** `list`, `inspect`, `search`, `profile`, `props`, `recommend` and `boot` are
  plain file operations — there is no JVM, no Android start-up, nothing to wait for.
- **Real displays, not a demo stream.** The VNC server speaks RFB 3.8, the web display wraps the same stream in
  WebSockets for noVNC, and the desktop display opens a native window (`minifb`: X11, Windows, macOS).
- **One control surface.** The interactive console, the monitor socket (`aemu ctl`) and VNC input all drive the same
  machine: `pause`, `resume`, `stop`, `key`, `text`, `mouse`, `screenshot`, `status`.
- **Light on purpose.** No async runtime, no GUI framework, no image crate. `clap` + `serde_json` + `libc` +
  `sha1`/`base64` + `minifb`, release builds with LTO and symbols stripped.

## Build & test

Everything is built and tested in **GitHub Actions** (see [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

| Job | What it proves |
| --- | --- |
| `checks` | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, all unit/protocol/CLI tests, release build, binary-size budget, start-up time |
| `desktop-smoke` | a real window on Xvfb opens and presents frames |
| `build` | release binaries for Linux (x86_64/aarch64 musl), macOS (x86_64/arm64), Windows (x86_64), Android (aarch64) |

Local commands, if you have Rust stable installed:

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release        # produces target/release/aemu
```

## Quick start

```bash
aemu info                              # host info + the profile this machine suggests
aemu list /path/to/profiles            # every machine profile in a directory
aemu inspect abc123 --dir /path/to/profiles
aemu search /path/to/profiles "miui 4.4"
aemu props --zone Asia/Jakarta --language in --country ID --api 30
aemu recommend --mb 12288 --cores 8 --battery 12 --charging false
aemu profile eco /path/to/image.json --write
aemu boot /path/to/image.json --write  # fast-boot prep: no animation, JIT, no full AOT
```

Every command that reads profiles also has a scriptable form: `aemu info --json`, `aemu list --json`,
`aemu inspect --json`, `aemu props --json`, `aemu recommend --json`.

## Running a machine

All modes take the same options (`--name`, `--size WxH`, `--fps`, `--monitor`, `--seconds`, `--console`).
Without `--exec` they run the **built-in diagnostic guest**: a moving pattern with pause/resume/input working, which
is the fastest way to check a display setup — no engine or image required.

```bash
aemu headless --name demo                       # no display, monitor socket only
aemu vnc --name demo                            # VNC on 127.0.0.1:5900
aemu vnc.web --name demo                        # browser display on http://127.0.0.1:6080/
aemu desktop --name demo                        # native window (Linux/X11, Windows, macOS)
aemu headless --name demo --console             # headless + interactive console on this terminal
```

### Desktop keyboard and mouse

The native `desktop` window sends input through the same machine channel as VNC and the console. An external engine
therefore needs `--input`; with the diagnostic guest, use `aemu ctl MONITOR inputs` to inspect delivered events.

| Desktop input | Behaviour |
| --- | --- |
| Keyboard | Press/release events use RFB keysyms (letters, digits, modifiers, arrows, function keys, editing keys) |
| Mouse motion | Absolute position, scaled from the current window size to the guest framebuffer |
| Left / middle / right mouse buttons | VNC-compatible button mask bits 0 / 1 / 2 |
| Escape or close window | Stop the machine and close the session |

With a real engine (see [docs/engine-protocol.md](docs/engine-protocol.md)):

```bash
aemu vnc --name miui --exec "/opt/aemu/engine --image /roms/miui" \
        --size 720x1280 --fb /tmp/miui.rgbx --input /tmp/miui.in
```

### Controlling it

```bash
aemu ctl unix:/tmp/aemu-demo.sock status        # one-shot commands for scripts
aemu ctl unix:/tmp/aemu-demo.sock pause
aemu ctl unix:/tmp/aemu-demo.sock "screenshot /tmp/demo.ppm"
aemu console --monitor unix:/tmp/aemu-demo.sock # interactive prompt (aemu>)
```

| Command | Effect |
| --- | --- |
| `status` / `info` | state, backend, size, frames, inputs, uptime |
| `pause` | freeze the guest (`SIGSTOP` for an engine process group on Unix) |
| `resume` | let it run again |
| `stop` | stop the machine and end the session |
| `key <code> [down\|up]` | key event |
| `text <string>` | type text |
| `mouse <x> <y> [buttons]` | pointer event |
| `screenshot <file.ppm>` | save the current frame (binary PPM) |
| `inputs` | input lines the diagnostic guest received |
| `quit` | detach / end the session |

## Documentation

- [docs/architecture.md](docs/architecture.md) — modules, threads, protocols, state machine, test strategy
- [docs/engine-protocol.md](docs/engine-protocol.md) — how a real engine plugs in (framebuffer + input + signals)
- [docs/compatibility.md](docs/compatibility.md) — what works on each OS, and the current limitations
- [AGENTS.md](AGENTS.md) — how to work on this repository (for AI agents and contributors)
- [NOTICE.md](NOTICE.md) — what was ported from AEmulator Plus

## Honest limitations

- The CLI does **not** emulate Android itself. It manages profiles and drives an engine (or the built-in diagnostic
  guest). `aemu boot` prepares a *faster next boot* of the app; it never boots a guest.
- VNC uses RFB "security type None" = **no password**. Keep the listen address on `127.0.0.1`.
- The noVNC page loads its JavaScript from a CDN, so that page needs internet; the VNC stream itself is local.
- Pausing an *external engine process* is implemented for Unix. On Windows the diagnostic guest pauses fine, but
  suspending another process is not implemented yet ([details](docs/compatibility.md)).

GPL-3.0-only. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
