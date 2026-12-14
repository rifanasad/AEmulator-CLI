# OS compatibility

`aemu` is built for every platform in the CI matrix, and the parts that are platform-specific are isolated behind
`#[cfg(unix)]`, `#[cfg(windows)]` and `#[cfg(not(target_os = "android"))]`.

| Capability | Linux | macOS | Windows | Android (Termux) |
| --- | --- | --- | --- | --- |
| Profile commands (`list`, `inspect`, `search`, `profile`, `props`, `recommend`, `boot`) | ✅ | ✅ | ✅ | ✅ |
| `headless` | ✅ | ✅ | ✅ | ✅ |
| `vnc` (RFB 3.8) | ✅ | ✅ | ✅ | ✅ |
| `vnc.web` (WebSocket + noVNC) | ✅ | ✅ | ✅ | ✅ |
| `desktop` (native window) | ✅ X11 | ✅ | ✅ | — no window system; use `vnc` / `vnc.web` |
| Monitor socket | Unix domain socket | Unix domain socket | loopback TCP (`tcp:127.0.0.1:45777`) | Unix domain socket |
| Diagnostic guest (`pattern` backend): run/pause/resume/stop/input | ✅ | ✅ | ✅ | ✅ |
| External engine (`--exec`): start, framebuffer, input, stop | ✅ | ✅ | ✅ | ✅ |
| External engine: **pause/resume** | ✅ `SIGSTOP`/`SIGCONT` of the process group | ✅ | ⚠️ not implemented yet | ✅ |

## Current limitations, stated plainly

- **Windows process pause.** Suspending another process means enumerating and suspending its threads
  (Toolhelp + `SuspendThread`); that is not implemented, so `pause` on a Windows `--exec` machine returns an explicit
  error instead of pretending to work. The diagnostic guest pauses everywhere, and `stop` works everywhere.
- **VNC authentication.** Only RFB security type None is offered (no password). The default listen address is
  `127.0.0.1`; do not expose it to a network you do not control.
- **noVNC assets.** `vnc.web` serves the page itself, but the noVNC JavaScript comes from a CDN, so that page needs
  internet access. The VNC stream is local.
- **Input is a line protocol, not a driver.** It covers keys, text and pointer events; gamepads, multi-touch and
  Unicode IME composition are out of scope for now.

## Targets built in CI

| Artifact | Target |
| --- | --- |
| `aemu-linux-x86_64` | `x86_64-unknown-linux-musl` (static) |
| `aemu-linux-aarch64` | `aarch64-unknown-linux-musl` (static) |
| `aemu-macos-x86_64` | `x86_64-apple-darwin` |
| `aemu-macos-aarch64` | `aarch64-apple-darwin` |
| `aemu-windows-x86_64.exe` | `x86_64-pc-windows-msvc` |
| `aemu-android-aarch64` | `aarch64-linux-android` (via `cargo ndk`) |
