//! `vnc.web`: the same VNC session in a browser, no VNC client install needed.
//!
//! Two small pieces, both dependency-light:
//! - an HTTP endpoint that serves a status JSON and a minimal page driving [noVNC](https://novnc.com) (loaded from a
//!   CDN, so the page needs internet; everything else is local);
//! - `/ws`, a WebSocket (RFC 6455) endpoint whose binary frames carry the **ordinary RFB stream**. The VNC handler in
//!   [`crate::vnc`] does not know the difference: it just gets a `Read + Write` transport.
//!
//! Handshake and framing are implemented here instead of pulling in a WebSocket framework — a few hundred lines for a
//! protocol this binary uses in exactly one place. `sha1` and `base64` are the only extra crates.

use crate::machine::Machine;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use sha1::{Digest, Sha1};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `Sec-WebSocket-Accept` for a client's `Sec-WebSocket-Key`.
pub fn accept_key(client_key: &str) -> String {
    let mut sha = Sha1::new();
    sha.update(client_key.as_bytes());
    sha.update(WS_GUID.as_bytes());
    B64.encode(sha.finalize())
}

/// One WebSocket frame: FIN + opcode, no masking (servers do not mask).
pub fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// A `Read + Write` transport that wraps a byte stream in WebSocket binary frames.
pub struct WsStream<S> {
    inner: S,
    buffered: std::collections::VecDeque<u8>,
    closed: bool,
}

impl<S: Read + Write> WsStream<S> {
    pub fn new(inner: S) -> Self {
        WsStream {
            inner,
            buffered: std::collections::VecDeque::new(),
            closed: false,
        }
    }

    /// Reads the next complete data frame, unmasking it. Control frames are answered inline.
    fn next_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut assembled = Vec::new();
        loop {
            let mut head = [0u8; 2];
            self.inner.read_exact(&mut head)?;
            let opcode = head[0] & 0x0f;
            let masked = head[1] & 0x80 != 0;
            let mut length = (head[1] & 0x7f) as u64;
            if length == 126 {
                let mut ext = [0u8; 2];
                self.inner.read_exact(&mut ext)?;
                length = u16::from_be_bytes(ext) as u64;
            } else if length == 127 {
                let mut ext = [0u8; 8];
                self.inner.read_exact(&mut ext)?;
                length = u64::from_be_bytes(ext);
            }
            if length > 16 * 1024 * 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "WebSocket frame too large"));
            }
            let mut mask = [0u8; 4];
            if masked {
                self.inner.read_exact(&mut mask)?;
            }
            let mut payload = vec![0u8; length as usize];
            self.inner.read_exact(&mut payload)?;
            if masked {
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[i % 4];
                }
            }
            match opcode {
                0x8 => {
                    self.closed = true;
                    let _ = self.inner.write_all(&encode_frame(0x8, &[]));
                    return Ok(None);
                }
                0x9 => {
                    self.inner.write_all(&encode_frame(0xA, &payload))?;
                    self.inner.flush()?;
                }
                0xA => {} // pong: nothing to do
                0x0..=0x2 => {
                    assembled.extend_from_slice(&payload);
                    if head[0] & 0x80 != 0 {
                        return Ok(Some(assembled));
                    }
                }
                _ => {} // unknown opcodes are skipped, not fatal
            }
        }
    }
}

impl<S: Read + Write> Read for WsStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.buffered.is_empty() {
            if self.closed {
                return Ok(0);
            }
            match self.next_frame() {
                Ok(Some(payload)) => self.buffered.extend(payload),
                Ok(None) => return Ok(0),
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e),
            }
        }
        let n = buf.len().min(self.buffered.len());
        for slot in &mut buf[..n] {
            *slot = self.buffered.pop_front().unwrap_or_default();
        }
        Ok(n)
    }
}

impl<S: Read + Write> Write for WsStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write_all(&encode_frame(0x2, buf))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The page. noVNC comes from a CDN; the VNC stream itself never leaves the machine.
pub const INDEX_HTML: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><title>aemu · web vnc</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{margin:0;background:#101418;color:#dbe4ee;font:14px system-ui}
header{padding:10px 14px;display:flex;gap:12px;align-items:center;background:#18202a}
#screen{width:100%;height:calc(100vh - 46px)}code{color:#8fd3ff}</style></head>
<body><header><strong>aemu</strong><span id="state">connecting…</span>
<span>console: <code>aemu ctl MONITOR status</code></span></header>
<div id="screen"></div>
<script src="https://cdn.jsdelivr.net/npm/@novnc/novnc@1.4.0/lib/rfb.min.js"></script>
<script>
const state = document.getElementById('state');
const proto = location.protocol === 'https:' ? 'wss' : 'ws';
const rfb = new RFB(document.getElementById('screen'), `${proto}://${location.host}/ws`);
rfb.scaleViewport = true;
rfb.addEventListener('connect', () => state.textContent = 'connected');
rfb.addEventListener('disconnect', () => state.textContent = 'disconnected');
rfb.addEventListener('credentialsrequired', () => state.textContent = 'no password required');
</script></body></html>"#;

/// Serves HTTP + WebSocket until the process ends.
pub fn serve(addr: SocketAddr, machine: Arc<Machine>, fps: u32) -> io::Result<()> {
    let listener = std::net::TcpListener::bind(addr)?;
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let machine = machine.clone();
        std::thread::spawn(move || {
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
            let _ = handle_http(&mut stream, &machine, fps);
        });
    }
    Ok(())
}

/// One HTTP request: a page, a status document, or a WebSocket upgrade into the VNC handler.
fn handle_http(stream: &mut (impl Read + Write), machine: &Arc<Machine>, fps: u32) -> io::Result<()> {
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    while request.len() < 16 * 1024 {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        request.extend_from_slice(&chunk[..n]);
        if request.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&request);
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let path = first.split_whitespace().nth(1).unwrap_or("/");
    let websocket = text.to_lowercase().contains("upgrade: websocket");
    let key = lines
        .find(|l| l.to_lowercase().starts_with("sec-websocket-key:"))
        .and_then(|l| l.split_once(':').map(|x| x.1))
        .map(str::trim)
        .unwrap_or_default()
        .to_string();

    if path == "/ws" && websocket {
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            accept_key(&key)
        );
        stream.write_all(response.as_bytes())?;
        stream.flush()?;
        // from here on it is a plain RFB conversation, wrapped in WebSocket frames
        let mut ws = WsStream {
            inner: stream,
            buffered: std::collections::VecDeque::new(),
            closed: false,
        };
        return crate::vnc::handle_client(&mut ws, machine, fps);
    }

    let (status, content_type, body) = match path {
        "/" => ("200 OK", "text/html; charset=utf-8", INDEX_HTML.to_string()),
        "/status" => {
            let status = machine.status();
            (
                "200 OK",
                "application/json",
                serde_json::to_string(&status).unwrap_or_else(|_| "{}".into()),
            )
        }
        _ => ("404 Not Found", "text/plain; charset=utf-8", "not found\n".to_string()),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn the_accept_key_matches_the_rfc_example() {
        assert_eq!("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", accept_key("dGhlIHNhbXBsZSBub25jZQ=="));
    }

    #[test]
    fn frames_are_encoded_with_the_right_lengths() {
        assert_eq!(vec![0x82, 3, 1, 2, 3], encode_frame(0x2, &[1, 2, 3]));
        let medium = encode_frame(0x2, &vec![0u8; 300]);
        assert_eq!(126, medium[1]);
        assert_eq!(300, u16::from_be_bytes([medium[2], medium[3]]) as usize);
        let large = encode_frame(0x2, &vec![0u8; 70_000]);
        assert_eq!(127, large[1]);
        assert_eq!(70_000, u64::from_be_bytes(large[2..10].try_into().unwrap()) as usize);
    }

    #[test]
    fn a_masked_client_frame_is_read_back() {
        // "hi" as a masked binary client frame
        let payload = *b"hi";
        let mask = [1u8, 2, 3, 4];
        let mut raw = vec![0x82, 0x80 | 2];
        raw.extend_from_slice(&mask);
        raw.extend_from_slice(&[payload[0] ^ mask[0], payload[1] ^ mask[1]]);
        let mut ws = WsStream::new(Cursor::new(raw));
        let mut text = String::new();
        ws.read_to_string(&mut text).unwrap();
        assert_eq!("hi", text);
    }

    #[test]
    fn ping_is_answered_with_pong_and_close_ends_the_stream() {
        let mut raw = encode_frame(0x9, b"ok");
        raw.extend_from_slice(&encode_frame(0x8, &[]));
        let mut client = Cursor::new(raw);
        let mut written = Vec::new();
        let mut ws = WsStream::new(Duplex {
            read: &mut client,
            write: &mut written,
        });
        let mut buf = [0u8; 8];
        assert_eq!(0, ws.read(&mut buf).unwrap(), "close means EOF");
        assert!(written.windows(2).any(|w| w == [0x8A, 2]), "a pong went out: {written:?}");
    }

    #[test]
    fn the_status_page_is_served() {
        let machine = Machine::start_pattern("web-test", 16, 16, 30);
        let mut client = Cursor::new(b"GET /status HTTP/1.1\r\nHost: x\r\n\r\n".to_vec());
        let mut response = Vec::new();
        {
            let mut duplex = Duplex {
                read: &mut client,
                write: &mut response,
            };
            handle_http(&mut duplex, &machine, 30).unwrap();
        }
        let text = String::from_utf8(response).unwrap();
        assert!(text.contains("200 OK"), "{text}");
        assert!(text.contains("web-test"), "{text}");
        machine.stop().unwrap();
    }

    /// A tiny two-ended stand-in for a socket, so HTTP handlers can be tested without a network.
    struct Duplex<'a> {
        read: &'a mut Cursor<Vec<u8>>,
        write: &'a mut Vec<u8>,
    }

    impl Read for Duplex<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.read.read(buf)
        }
    }

    impl Write for Duplex<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.write.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
