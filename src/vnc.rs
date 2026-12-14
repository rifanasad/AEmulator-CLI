//! A VNC server (RFB 3.8) for the machine's framebuffer: raw encoding, no authentication, on loopback by default.
//!
//! This is a real protocol implementation, not a screenshot stream: any VNC client can connect, watch the guest and
//! control it. Keyboard, pointer and cut text are forwarded to the machine's input channel, so `vnc`, `vnc.web` and
//! the console all drive the same guest.
//!
//! Security note, deliberately explicit: RFB "security type None" means **no password**. The default listen address is
//! `127.0.0.1`, and that is where it should stay unless you know your network.

use crate::display::Framebuffer;
use crate::machine::Machine;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Listens for VNC clients until the process ends. One thread per client; the framebuffer is shared.
pub fn serve(addr: SocketAddr, machine: Arc<Machine>, fps: u32) -> io::Result<()> {
    let listener = std::net::TcpListener::bind(addr)?;
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let machine = machine.clone();
        std::thread::spawn(move || {
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            let _ = handle_client(&mut stream, &machine, fps);
        });
    }
    Ok(())
}

/// Reads exactly `buf.len()` bytes, returning `false` on a clean disconnect instead of an error.
fn fill(stream: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    match stream.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(false),
        Err(e) => Err(e),
    }
}

fn be16(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&(value as u16).to_be_bytes());
}

fn be32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// Serves one client, over any `Read + Write` transport (a TCP socket, or a WebSocket from `vnc.web`).
pub fn handle_client(stream: &mut (impl Read + Write), machine: &Arc<Machine>, fps: u32) -> io::Result<()> {
    // RFB starts with the server's version. Sending it first also lets a standard client and this server make
    // progress without relying on the client to violate the handshake by speaking first.
    stream.write_all(b"RFB 003.008\n")?;
    stream.flush()?;
    let mut version = [0u8; 12];
    if !fill(stream, &mut version)? {
        return Ok(());
    }
    stream.write_all(&[1, 1])?; // one security type: None (no password, see the module docs)
    let mut choice = [0u8; 1];
    if !fill(stream, &mut choice)? {
        return Ok(());
    }
    stream.write_all(&0u32.to_be_bytes())?; // SecurityResult: OK
    let mut shared = [0u8; 1];
    if !fill(stream, &mut shared)? {
        return Ok(());
    }

    let (width, height) = machine.framebuffer().size();
    let mut init = Vec::new();
    be16(&mut init, width);
    be16(&mut init, height);
    init.extend_from_slice(&[
        32, // bits per pixel
        24, // depth
        0,  // little endian
        1,  // true colour
    ]);
    for _ in 0..3 {
        be16(&mut init, 255); // red/green/blue max
    }
    init.extend_from_slice(&[16, 8, 0, 0, 0, 0]); // shifts + padding
    let name = format!("aemu: {}", machine.name());
    be32(&mut init, name.len() as i32);
    init.extend_from_slice(name.as_bytes());
    stream.write_all(&init)?;
    stream.flush()?;

    let mut last_version = u64::MAX;
    loop {
        let mut kind = [0u8; 1];
        if !fill(stream, &mut kind)? {
            return Ok(());
        }
        match kind[0] {
            0 => {
                // SetPixelFormat: we keep serving our own format, which the client must handle
                let mut rest = [0u8; 19];
                if !fill(stream, &mut rest)? {
                    return Ok(());
                }
            }
            2 => {
                let mut header = [0u8; 3];
                if !fill(stream, &mut header)? {
                    return Ok(());
                }
                let count = u16::from_be_bytes([header[1], header[2]]) as usize;
                let mut encodings = vec![0u8; count * 4];
                if !fill(stream, &mut encodings)? {
                    return Ok(());
                }
            }
            3 => {
                let mut request = [0u8; 9];
                if !fill(stream, &mut request)? {
                    return Ok(());
                }
                let (version, frame) = machine.framebuffer().snapshot();
                let incremental = request[0] != 0;
                if incremental && version == last_version {
                    stream.write_all(&[0, 0, 0, 0])?; // FramebufferUpdate with zero rectangles
                } else {
                    let pixels = Framebuffer::to_rfb_rgbx32(&frame);
                    let mut update = vec![0u8, 0];
                    be16(&mut update, 1); // one rectangle, the whole frame
                    be16(&mut update, 0);
                    be16(&mut update, 0);
                    be16(&mut update, frame.width);
                    be16(&mut update, frame.height);
                    be32(&mut update, 0); // raw encoding
                    update.extend_from_slice(&pixels);
                    stream.write_all(&update)?;
                    last_version = version;
                }
                stream.flush()?;
                // a client that asks as fast as it can must not turn into a busy loop
                std::thread::sleep(Duration::from_millis((1000 / fps.max(1)) as u64));
            }
            4 => {
                let mut event = [0u8; 7];
                if !fill(stream, &mut event)? {
                    return Ok(());
                }
                let keysym = i32::from_be_bytes([event[3], event[4], event[5], event[6]]);
                let _ = machine.key(keysym, event[0] != 0);
            }
            5 => {
                let mut event = [0u8; 5];
                if !fill(stream, &mut event)? {
                    return Ok(());
                }
                let x = u16::from_be_bytes([event[1], event[2]]) as i32;
                let y = u16::from_be_bytes([event[3], event[4]]) as i32;
                let _ = machine.mouse(x, y, event[0]);
            }
            6 => {
                let mut header = [0u8; 7];
                if !fill(stream, &mut header)? {
                    return Ok(());
                }
                let length = u32::from_be_bytes([header[3], header[4], header[5], header[6]]) as usize;
                if length > 1024 * 1024 {
                    return Ok(()); // a bogus length is not worth a gigabyte of allocation
                }
                let mut text = vec![0u8; length];
                if !fill(stream, &mut text)? {
                    return Ok(());
                }
                let _ = machine.text(&String::from_utf8_lossy(&text));
            }
            _ => return Ok(()), // an unknown message ends this client, never the machine
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::TcpListener;

    /// A full RFB conversation against a real socket: handshake, ServerInit, one raw frame, and a key event.
    #[test]
    fn a_vnc_client_gets_pixels_and_sends_keys() {
        let machine = Machine::start_pattern("vnc-test", 32, 16, 60);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = machine.clone();
        let serving_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            stream.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
            handle_client(&mut stream, &serving, 60).unwrap();
        });
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut version = [0u8; 12];
        client.read_exact(&mut version).unwrap();
        assert_eq!(b"RFB 003.008\n", &version);
        client.write_all(b"RFB 003.008\n").unwrap();

        let mut security = [0u8; 2];
        client.read_exact(&mut security).unwrap();
        assert_eq!([1, 1], security, "no-password security type");
        client.write_all(&[1]).unwrap();
        let mut result = [0u8; 4];
        client.read_exact(&mut result).unwrap();
        assert_eq!([0, 0, 0, 0], result);
        client.write_all(&[1]).unwrap(); // ClientInit: shared

        // ServerInit's fixed portion is width + height + pixel format (4 + 16 bytes). The following four bytes
        // are the name length; including them here would mistake the first four name bytes for another length.
        let mut fixed = [0u8; 20];
        client.read_exact(&mut fixed).unwrap();
        assert_eq!(32, u16::from_be_bytes([fixed[0], fixed[1]]));
        assert_eq!(16, u16::from_be_bytes([fixed[2], fixed[3]]));
        assert_eq!(32, fixed[4], "32 bits per pixel");
        let mut name_len = [0u8; 4];
        client.read_exact(&mut name_len).unwrap();
        let name_len = u32::from_be_bytes(name_len) as usize;
        let mut name = vec![0u8; name_len];
        client.read_exact(&mut name).unwrap();
        assert!(String::from_utf8_lossy(&name).contains("vnc-test"));

        // ask for a full frame: 4 header + 12 rectangle + width*height*4 pixels
        client.write_all(&[3, 0, 0, 0, 0, 0, 0, 32, 0, 16]).unwrap();
        let mut header = [0u8; 4];
        client.read_exact(&mut header).unwrap();
        assert_eq!([0, 0, 0, 1], header, "one rectangle");
        let mut rect = [0u8; 12];
        client.read_exact(&mut rect).unwrap();
        assert_eq!(0, i32::from_be_bytes([rect[8], rect[9], rect[10], rect[11]]), "raw encoding");
        let mut pixels = vec![0u8; 32 * 16 * 4];
        client.read_exact(&mut pixels).unwrap();
        assert!(pixels.iter().any(|b| *b != 0), "the diagnostic guest is not a black screen");

        // a key event travels to the machine's input channel
        client.write_all(&[4, 1, 0, 0, 0, 0, 0, 103]).unwrap();
        for _ in 0..50 {
            if machine.recorded_inputs().iter().any(|l| l == "key 103 down") {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(machine.recorded_inputs().contains(&"key 103 down".to_string()));
        drop(client);
        serving_thread.join().unwrap();
        machine.stop().unwrap();
    }

    #[test]
    fn an_idle_client_does_not_block_the_server_forever() {
        let machine = Machine::start_pattern("vnc-timeout", 16, 16, 30);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = machine.clone();
        let serving_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            handle_client(&mut stream, &serving, 30)
        });
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut version = [0u8; 12];
        client.read_exact(&mut version).unwrap();
        let result = serving_thread.join().unwrap();
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut));
        drop(client);
        machine.stop().unwrap();
    }

    #[test]
    fn a_disconnect_is_not_an_error() {
        let machine = Machine::start_pattern("vnc-eof", 16, 16, 30);
        let mut stream = Cursor::new(Vec::<u8>::new());
        // an empty stream ends the handshake cleanly instead of panicking
        handle_client(&mut stream, &machine, 30).unwrap();
        machine.stop().unwrap();
    }
}
