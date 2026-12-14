# Engine protocol

How a real engine (AEmulator's, or anything else that can draw pixels) plugs into `aemu`. The contract is deliberately
three small pieces: a **command**, a **framebuffer file**, and an **input channel**. No library to link, no RPC to
learn.

```bash
aemu vnc --name miui \
        --exec "/opt/aemu/engine --image /roms/miui --fb /tmp/miui.rgbx --input /tmp/miui.in" \
        --size 720x1280 --fb /tmp/miui.rgbx --input /tmp/miui.in --fps 15
```

## 1. The command (`--exec`)

`--exec` is split on whitespace and spawned directly (no shell). For anything complicated, point it at a script.

- On Unix the engine is started in **its own process group**, so pause/resume/stop reach the engine and everything it
  forks.
- Its stdout/stderr are discarded; log to a file if you need diagnostics.
- When the engine exits, the session ends (`phase: exited`). `aemu ctl … status` reports it.

## 2. The framebuffer (`--fb PATH`)

A raw binary file of `width * height * 4` bytes: **R, G, B, X** per pixel, row-major, no padding, with the size given
by `--size WxH`.

- The watcher re-reads it at `--fps` and publishes each complete frame. Partial or short reads are treated as "no
  signal" and never shown — so write it atomically (write a temporary file and rename, or write into a second buffer
  and swap).
- Only full frames are supported; there is no dirty-rectangle protocol to get wrong.
- Conversions are done by `aemu`, not by you: packed `0x00RRGGBB` for the desktop window, little-endian RGBX for VNC,
  PPM for screenshots.

## 3. The input channel (`--input PATH`)

A FIFO (or a file the engine watches) carrying **one command per line**:

| Line | Meaning |
| --- | --- |
| `key <code> down` / `key <code> up` | a key event; `<code>` is the VNC keysym for VNC input, or your own code for console input |
| `text <string>` | type the string (VNC cut text, console `text`, desktop typing) |
| `mouse <x> <y> <buttons>` | pointer position and button mask (bit 0 = left) |

The console's `key`, `text` and `mouse` commands, VNC `KeyEvent`/`PointerEvent`/`ClientCutText`, and desktop input all
produce exactly these lines, so one parser covers everything.

## 4. Signals (Unix)

| Action | What the engine receives |
| --- | --- |
| `pause` | `SIGSTOP` to the process group — the guest freezes with its memory, sockets and state intact |
| `resume` | `SIGCONT` to the process group |
| `stop` | `SIGCONT` (so nothing is left frozen), then `SIGKILL` to the group, then a `wait()` |

This is the same model AEmulator Plus uses for its background pause: a frozen guest is not a crashed guest, and a
resume is instant because nothing was thrown away. On Windows, suspending another process is not implemented yet;
`stop` works there (see [compatibility.md](compatibility.md)).

## Minimal engine skeleton (shell)

```bash
#!/bin/sh
# aemu-engine: draw a green frame, log input, exit on request
FB=$1
SIZE=$2   # 64x48 for this example
W=${SIZE%x*}; H=${SIZE#*x}
python3 - "$FB" "$W" "$H" <<'EOF'
import sys
fb, w, h = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
with open(fb, "wb") as f:
    f.write(bytes([0, 200, 0, 0]) * w * h)
EOF
cat   # keep the process alive and let the input channel be read
```
