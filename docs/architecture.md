# Architecture

`aemu` is one binary with two families of commands:

- **Profile commands** (`list`, `inspect`, `search`, `profile`, `props`, `recommend`, `boot`) read and write image
  JSON. No guest is started; they finish in milliseconds.
- **Session commands** (`headless`, `vnc`, `vnc.web`, `desktop`) start a machine, a monitor, and one or more
  displays, and stay up until the machine stops.

## Data flow in a session

```
                    ┌────────────────────────────────────────────┐
 engine process     │                 Machine                    │
 (or the built-in   │  name · backend · phase · frames · inputs  │
  diagnostic guest) │                                            │
        │           │  pause / resume / stop / key / text / mouse│
        ▼           └───────┬───────────────────┬────────────────┘
  raw RGBX file             │                   │
        │                   ▼                   ▼
        │             Framebuffer         console::execute
        │        (frame + version,        (one command language)
        │         shared by readers)              │
        │                   │                   ├──────────────► interactive REPL (aemu console / --console)
        │                   │                   └──────────────► monitor socket ──► aemu ctl / scripts
        ▼                   ▼
  watch thread       ┌──────┴───────┬───────────────┐
  (fb + exit)        ▼              ▼               ▼
                  vnc.rs         web.rs         desktop.rs
               RFB 3.8 over    RFB over        native window
               TCP (any VNC    WebSocket       (minifb: X11,
               client)         (+ noVNC page)  Windows, macOS)
```

The important property: **every display and every control path shares one `Machine`**. Pausing from a VNC client is
the same operation as `aemu ctl … pause`, and the desktop window shows the same frozen frame the web client sees.
Desktop keys are translated to RFB keysyms with press/release events; pointer positions are scaled from the current
window size to the framebuffer and use VNC's button-mask bits. Both call the same `Machine::key`/`Machine::mouse`
methods as the network displays.

## Threads

| Thread | Job |
| --- | --- |
| main | dispatch, then the desktop loop (desktop mode) or the wait loop |
| `aemu-pattern` | draws the diagnostic guest, honours pause/stop |
| `aemu-engine-watch` | re-reads the engine's framebuffer file and notices its exit |
| `aemu-monitor` | accepts monitor connections |
| one per client | VNC / web / monitor connection handlers |

No async runtime: blocking I/O on real threads is smaller and is exactly what these few connections need.
Synchronisation is a `Mutex` around the framebuffer and around the machine's small state record. Frame readers take
a **versioned snapshot**, so an idle guest is not re-encoded or re-uploaded.

## Protocols

- **Monitor** (`monitor.rs`): one request per connection, one line of UTF-8 in, the reply out, then EOF. Unix domain
  socket on Unix, loopback TCP elsewhere. This makes `printf 'status\n' | nc -U /tmp/aemu-demo.sock` work.
- **VNC** (`vnc.rs`): RFB 3.8 handshake, security type None, ServerInit with 32 bpp true colour little endian,
  `SetPixelFormat`/`SetEncodings` accepted, raw full-frame updates on `FramebufferUpdateRequest` (zero rectangles when
  nothing changed), `KeyEvent`, `PointerEvent` and `ClientCutText` forwarded to the machine's input channel. TCP reads
  and writes have a 30-second timeout so an abandoned client cannot leave a handler blocked forever.
- **Web** (`web.rs`): HTTP for the page and `/status`, then `/ws` upgrades to WebSocket. Binary frames carry the same
  RFB byte stream, so `vnc::handle_client` is reused unchanged over `WsStream`. Masked client frames are unmasked,
  ping is answered with pong, close ends the stream.

## Backends

- `pattern`: a diagnostic guest drawn in Rust (gradient, moving block, state bar; paused = blue tint). It records the
  input it receives, which is how tests assert that VNC keys and console commands actually arrive.
- `process`: `Command::spawn` of the engine, in its own process group on Unix. `SIGSTOP`/`SIGCONT` freeze and resume
  the whole group, `SIGKILL` ends it. Its framebuffer is a raw RGBX file; its input is a FIFO or file of text lines
  (see [engine-protocol.md](engine-protocol.md)).

## Testing strategy

- **Pure logic** has unit tests next to the code (`props`, `profile`, `search`, `boot`, `output`, `display`).
- **Protocols** are tested by speaking them: a real RFB conversation over a loopback socket, WebSocket frames parsed
  and re-encoded, monitor requests over a real Unix socket.
- **Machine control** is tested on the diagnostic guest (frames advance, pause stops them, resume continues, input is
  recorded) and, on Unix, on a real `sleep` process.
- **The binary itself** is tested end-to-end in `tests/cli_smoke.rs`, including a headless session driven through its
  monitor and a screenshot written by a monitor command.
- **The desktop window** is tested in CI on Xvfb: it must open and present at least one frame.

Nothing in the test suite needs an Android image, an Android SDK, a phone, or a network beyond loopback.
