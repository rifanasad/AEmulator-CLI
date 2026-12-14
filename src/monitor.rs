//! The monitor: a QEMU-style control socket for a running session.
//!
//! One request per connection, one line of text in, the reply out, then EOF. That keeps the protocol trivial to test
//! and usable from anywhere: `aemu ctl /tmp/aemu.sock pause`, `printf 'status\n' | nc -U /tmp/aemu.sock`, or the
//! interactive `aemu console`.
//!
//! Unix builds use a Unix domain socket (a file, with the machine's name in it); other platforms use loopback TCP.
//! The same [`console::execute`] answers both, so a script and a human see identical behaviour.

use crate::console;
use crate::error::{msg, Result};
use crate::machine::Machine;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

/// Where a monitor listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorAddr {
    Unix(PathBuf),
    Tcp(SocketAddr),
}

impl std::fmt::Display for MonitorAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MonitorAddr::Unix(path) => write!(f, "unix:{}", path.display()),
            MonitorAddr::Tcp(addr) => write!(f, "tcp:{addr}"),
        }
    }
}

/// Parses `unix:/path`, `tcp:127.0.0.1:5901`, or a bare path / host:port.
pub fn parse_addr(text: &str) -> Result<MonitorAddr> {
    if let Some(path) = text.strip_prefix("unix:") {
        return Ok(MonitorAddr::Unix(PathBuf::from(path)));
    }
    if let Some(addr) = text.strip_prefix("tcp:") {
        return addr
            .parse()
            .map(MonitorAddr::Tcp)
            .map_err(|e| crate::error::Error::Message(format!("invalid monitor address '{addr}': {e}")));
    }
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(MonitorAddr::Tcp(addr));
    }
    if text.is_empty() {
        return msg("the monitor address is empty");
    }
    Ok(MonitorAddr::Unix(PathBuf::from(text)))
}

/// The socket a session listens on when `--monitor` is not given.
pub fn default_addr(machine_name: &str) -> MonitorAddr {
    #[cfg(unix)]
    {
        let safe: String = machine_name
            .chars()
            .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        MonitorAddr::Unix(std::env::temp_dir().join(format!("aemu-{safe}.sock")))
    }
    #[cfg(not(unix))]
    {
        let _ = machine_name;
        MonitorAddr::Tcp("127.0.0.1:45777".parse().expect("a literal socket address"))
    }
}

/// A accepted connection, whichever transport it came from.
pub enum Stream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            Stream::Unix(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            Stream::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Tcp(s) => s.flush(),
            #[cfg(unix)]
            Stream::Unix(s) => s.flush(),
        }
    }
}

impl Stream {
    fn shutdown(&self) {
        match self {
            Stream::Tcp(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            #[cfg(unix)]
            Stream::Unix(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }
}

/// Answers one connection: at most 8 KiB in, the reply out, close. Public so tests can drive it directly.
pub fn handle_stream(mut stream: Stream, machine: &Arc<Machine>) {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 1024];
    while bytes.len() < 8192 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                bytes.extend_from_slice(&chunk[..n]);
                if bytes.contains(&b'\n') {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let line = String::from_utf8_lossy(&bytes);
    let reply = console::execute(machine, &line);
    let _ = stream.write_all(reply.text.as_bytes());
    let _ = stream.write_all(b"\n");
    let _ = stream.flush();
    stream.shutdown();
}

/// Listens on `addr` and answers forever (each connection on its own thread). Call it on a thread of the session.
pub fn serve(addr: &MonitorAddr, machine: Arc<Machine>) -> std::io::Result<()> {
    match addr {
        MonitorAddr::Tcp(addr) => {
            let listener = std::net::TcpListener::bind(addr)?;
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let machine = machine.clone();
                std::thread::spawn(move || handle_stream(Stream::Tcp(stream), &machine));
            }
            Ok(())
        }
        MonitorAddr::Unix(path) => {
            #[cfg(unix)]
            {
                // a leftover socket of a dead session must not block a new one
                let _ = std::fs::remove_file(path);
                let listener = std::os::unix::net::UnixListener::bind(path)?;
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { continue };
                    let machine = machine.clone();
                    std::thread::spawn(move || handle_stream(Stream::Unix(stream), &machine));
                }
                Ok(())
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "Unix sockets are not available on this platform",
                ))
            }
        }
    }
}

/// Connects to a monitor. Used by `aemu console` and `aemu ctl`.
pub fn connect(addr: &MonitorAddr) -> Result<Stream> {
    match addr {
        MonitorAddr::Tcp(addr) => TcpStream::connect(addr)
            .map(Stream::Tcp)
            .map_err(|e| crate::error::Error::Message(format!("cannot reach the monitor at {addr}: {e}"))),
        MonitorAddr::Unix(path) => {
            #[cfg(unix)]
            {
                std::os::unix::net::UnixStream::connect(path)
                    .map(Stream::Unix)
                    .map_err(|e| crate::error::Error::Message(format!("cannot reach the monitor at {}: {e}", path.display())))
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                msg("Unix sockets are not available on this platform; use a tcp: monitor address")
            }
        }
    }
}

/// One-shot request: send a command, read the reply to EOF.
pub fn request(addr: &MonitorAddr, command: &str) -> Result<String> {
    let mut stream = connect(addr)?;
    stream.write_all(command.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    // half-close, so the server knows the request is complete and closes after answering
    match &stream {
        Stream::Tcp(s) => {
            let _ = s.shutdown(Shutdown::Write);
        }
        #[cfg(unix)]
        Stream::Unix(s) => {
            let _ = s.shutdown(Shutdown::Write);
        }
    }
    let mut text = String::new();
    stream.read_to_string(&mut text)?;
    Ok(text.trim_end().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Phase;
    use std::time::Duration;

    #[test]
    fn addresses_parse() {
        assert!(matches!(parse_addr("unix:/tmp/a.sock"), Ok(MonitorAddr::Unix(_))));
        assert!(matches!(parse_addr("tcp:127.0.0.1:5901"), Ok(MonitorAddr::Tcp(_))));
        assert!(matches!(parse_addr("127.0.0.1:5901"), Ok(MonitorAddr::Tcp(_))));
        assert!(matches!(parse_addr("/tmp/a.sock"), Ok(MonitorAddr::Unix(_))));
        assert!(parse_addr("").is_err());
        assert!(parse_addr("tcp:not-an-address").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_monitor_answers_scripts_and_the_console() {
        let machine = Machine::start_pattern("monitor-test", 32, 32, 60);
        let addr = default_addr("monitor-test");
        let MonitorAddr::Unix(path) = addr.clone() else {
            panic!("unix expected")
        };
        let serving = machine.clone();
        let addr_for_thread = addr.clone();
        std::thread::spawn(move || {
            let _ = serve(&addr_for_thread, serving);
        });
        // the listener needs a moment to bind; a monitor that is not there yet is not a test failure to retry forever
        let mut reply = String::new();
        for _ in 0..50 {
            match request(&addr, "status") {
                Ok(text) => {
                    reply = text;
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        assert!(reply.contains("monitor-test"), "reply was {reply:?}");
        assert_eq!("paused", request(&addr, "pause").unwrap());
        assert_eq!(Phase::Paused, machine.phase());
        assert_eq!("key 42 down", request(&addr, "key 42").unwrap());
        assert!(request(&addr, "inputs").unwrap().contains("key 42 down"));
        request(&addr, "stop").unwrap();
        assert_eq!(Phase::Stopped, machine.phase());
        let _ = std::fs::remove_file(path);
    }
}
