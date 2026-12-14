//! The machine console, QEMU-monitor style: one command language, three ways to reach it.
//!
//! The same [`execute`] serves the interactive prompt (`aemu console` against a session), the monitor socket
//! (`--monitor`, for scripts and for `aemu ctl`), and the tests. Nothing here reads a TTY or prints to stdout, so the
//! whole control surface is testable with strings.

use crate::machine::Machine;
use std::io::{BufRead, Write};
use std::sync::Arc;

/// The answer to one command. `quit` asks the caller's loop to end (`quit`, `stop` for the session).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub text: String,
    pub quit: bool,
}

impl Reply {
    fn ok(text: impl Into<String>) -> Self {
        Reply {
            text: text.into(),
            quit: false,
        }
    }

    fn error(text: impl Into<String>) -> Self {
        Reply {
            text: format!("error: {}", text.into()),
            quit: false,
        }
    }
}

/// The commands, also printed by `help`.
pub const HELP: &str = "\
status                     machine state, backend, frames, uptime
info                       the same, one field per line
pause                      freeze the guest (SIGSTOP for an engine process)
resume                     let it run again
stop                       stop the machine and end the session
key <code> [down|up]       send a key event
text <string>              type text into the guest
mouse <x> <y> [buttons]    move/click the pointer
screenshot <file.ppm>      save the current frame (binary PPM)
inputs                     input lines the diagnostic guest received
help                       this text
quit                       detach / end the session";

/// Runs one command line against a machine. Empty lines are ignored and say nothing.
pub fn execute(machine: &Arc<Machine>, line: &str) -> Reply {
    let line = line.trim();
    if line.is_empty() {
        return Reply::ok("");
    }
    let mut parts = line.splitn(2, char::is_whitespace);
    let command = parts.next().unwrap_or_default().to_lowercase();
    let rest = parts.next().unwrap_or_default().trim();
    match command.as_str() {
        "help" | "?" => Reply::ok(HELP),
        "status" => {
            let s = machine.status();
            Reply::ok(format!(
                "{} [{}] {} {}x{} frames={} inputs={} uptime={}s",
                s.name, s.backend, s.phase, s.width, s.height, s.frames, s.inputs, s.uptime_s
            ))
        }
        "info" => {
            let s = machine.status();
            Reply::ok(format!(
                "name: {}\nbackend: {}\nphase: {}\nsize: {}x{}\nframes: {}\ninputs: {}\nuptime: {}s",
                s.name, s.backend, s.phase, s.width, s.height, s.frames, s.inputs, s.uptime_s
            ))
        }
        "pause" => reply_of(machine.pause().map(|_| "paused".to_string())),
        "resume" => reply_of(machine.resume().map(|_| "running".to_string())),
        "stop" => match machine.stop() {
            Ok(()) => Reply {
                text: "stopped".into(),
                quit: true,
            },
            Err(e) => Reply::error(e.to_string()),
        },
        "key" => {
            let mut args = rest.split_whitespace();
            let code = args.next().and_then(|v| v.parse::<i32>().ok());
            let down = !matches!(args.next(), Some("up"));
            match code {
                Some(code) => reply_of(machine.key(code, down)),
                None => Reply::error("usage: key <code> [down|up]"),
            }
        }
        "text" => {
            if rest.is_empty() {
                Reply::error("usage: text <string>")
            } else {
                reply_of(machine.text(rest))
            }
        }
        "mouse" => {
            let args: Vec<&str> = rest.split_whitespace().collect();
            let parsed = (
                args.first().and_then(|v| v.parse::<i32>().ok()),
                args.get(1).and_then(|v| v.parse::<i32>().ok()),
                args.get(2).and_then(|v| v.parse::<u8>().ok()).unwrap_or(1),
            );
            match parsed {
                (Some(x), Some(y), buttons) => reply_of(machine.mouse(x, y, buttons)),
                _ => Reply::error("usage: mouse <x> <y> [buttons]"),
            }
        }
        "screenshot" | "screendump" => {
            if rest.is_empty() {
                Reply::error("usage: screenshot <file.ppm>")
            } else {
                let path = std::path::Path::new(rest);
                match machine.screenshot(path) {
                    Ok(()) => Reply::ok(format!("saved {}", path.display())),
                    Err(e) => Reply::error(e.to_string()),
                }
            }
        }
        "inputs" => {
            let lines = machine.recorded_inputs();
            if lines.is_empty() {
                Reply::ok("(no input yet)")
            } else {
                Reply::ok(lines.join("\n"))
            }
        }
        "quit" | "exit" => Reply {
            text: "bye".into(),
            quit: true,
        },
        other => Reply::error(format!("unknown command '{other}' (try 'help')")),
    }
}

fn reply_of(result: crate::error::Result<String>) -> Reply {
    match result {
        Ok(text) => Reply::ok(text),
        Err(e) => Reply::error(e.to_string()),
    }
}

/// The interactive prompt. Generic over input/output so a test can drive it with a cursor instead of a terminal.
/// Returns the number of commands that were run.
pub fn repl(machine: &Arc<Machine>, mut input: impl BufRead, output: &mut impl Write, prompt: bool) -> std::io::Result<usize> {
    let mut line = String::new();
    let mut count = 0;
    loop {
        if prompt {
            write!(output, "aemu> ")?;
            output.flush()?;
        }
        line.clear();
        if input.read_line(&mut line)? == 0 {
            break; // EOF (Ctrl-D) leaves the machine running in the background
        }
        let reply = execute(machine, &line);
        count += 1;
        if !reply.text.is_empty() {
            writeln!(output, "{}", reply.text)?;
        }
        output.flush()?;
        if reply.quit {
            break;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::Duration;

    fn machine() -> Arc<Machine> {
        Machine::start_pattern("console-test", 32, 32, 60)
    }

    #[test]
    fn status_and_info_describe_the_machine() {
        let m = machine();
        let status = execute(&m, "status");
        assert!(status.text.contains("console-test"), "{}", status.text);
        assert!(status.text.contains("pattern"), "{}", status.text);
        assert!(status.text.contains("32x32"), "{}", status.text);
        let info = execute(&m, "info");
        assert!(info.text.contains("phase: running"), "{}", info.text);
        assert!(execute(&m, "help").text.contains("screenshot"));
        assert_eq!("", execute(&m, "   ").text);
        m.stop().unwrap();
    }

    #[test]
    fn the_lifecycle_is_controllable_from_the_console() {
        let m = machine();
        assert_eq!("paused", execute(&m, "pause").text);
        assert_eq!("paused", m.status().phase);
        assert_eq!("running", execute(&m, "resume").text);
        let stop = execute(&m, "stop");
        assert!(stop.quit, "stop ends the session");
        assert!(execute(&m, "pause").text.starts_with("error:"));
    }

    #[test]
    fn input_commands_reach_the_guest() {
        let m = machine();
        assert_eq!("key 103 down", execute(&m, "key 103").text);
        assert_eq!("key 103 up", execute(&m, "key 103 up").text);
        assert_eq!("text hello world", execute(&m, "text hello world").text);
        assert_eq!("mouse 5 6 1", execute(&m, "mouse 5 6").text);
        let inputs = execute(&m, "inputs").text;
        assert!(inputs.contains("text hello world"), "{inputs}");
        assert!(inputs.contains("mouse 5 6 1"), "{inputs}");
        assert!(execute(&m, "key").text.starts_with("error:"));
        assert!(execute(&m, "text").text.starts_with("error:"));
        assert!(execute(&m, "mouse").text.starts_with("error:"));
        assert!(execute(&m, "nonsense").text.contains("unknown command"));
        m.stop().unwrap();
    }

    #[test]
    fn a_screenshot_command_writes_a_file() {
        let m = machine();
        std::thread::sleep(Duration::from_millis(30));
        let path = std::env::temp_dir().join(format!("aemu-console-{}.ppm", std::process::id()));
        let reply = execute(&m, &format!("screenshot {}", path.display()));
        assert!(reply.text.starts_with("saved "), "{}", reply.text);
        assert!(path.exists());
        std::fs::remove_file(&path).unwrap();
        m.stop().unwrap();
    }

    #[test]
    fn the_repl_runs_commands_until_quit() {
        let m = machine();
        let script = "status\npause\nresume\n\nquit\n";
        let mut out = Vec::new();
        let count = repl(&m, Cursor::new(script), &mut out, false).unwrap();
        assert_eq!(5, count);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("paused"), "{text}");
        assert!(text.contains("bye"), "{text}");
        m.stop().unwrap();
    }
}
