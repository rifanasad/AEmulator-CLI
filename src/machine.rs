//! A running machine: its framebuffer, its lifecycle, and the ways to control it.
//!
//! Two backends share one control surface, so the VNC server, the desktop window and the console never care which
//! one is driving the screen:
//!
//! - **`pattern`** is a built-in diagnostic guest. It draws a moving pattern, honours pause/resume/stop and records
//!   the input it receives. It needs no Android image and no engine, which makes it the way to test a display setup
//!   (and the way the CI tests exercise the whole stack).
//! - **`process`** runs a real engine command. The engine draws into a raw RGBX framebuffer file and reads input
//!   lines from a channel (see `docs/engine-protocol.md`). On Unix the whole process group is frozen with `SIGSTOP`
//!   and resumed with `SIGCONT`, exactly like AEmulator Plus' background pause.

use crate::display::{Frame, Framebuffer};
use crate::error::{msg, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What the machine is doing right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Running,
    Paused,
    Stopped,
    Exited,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Running => "running",
            Phase::Paused => "paused",
            Phase::Stopped => "stopped",
            Phase::Exited => "exited",
        }
    }
}

/// `aemu ctl status`, `aemu ctl info` and the monitor's `status` command all return this.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub name: String,
    pub backend: String,
    pub phase: String,
    pub width: u32,
    pub height: u32,
    pub frames: u64,
    pub uptime_s: u64,
    pub inputs: u64,
}

#[derive(Debug)]
struct Shared {
    phase: Phase,
    frames: u64,
    inputs: u64,
    started: Instant,
}

/// Where input lines go. `Queue` is the diagnostic backend's record; `Channel` is a real engine's FIFO or file.
#[derive(Debug, Clone)]
enum InputSink {
    Queue(Arc<Mutex<Vec<String>>>),
    Channel(PathBuf),
}

impl InputSink {
    fn send(&self, line: &str) -> Result<()> {
        match self {
            InputSink::Queue(lines) => {
                lines.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
                Ok(())
            }
            InputSink::Channel(path) => {
                use std::io::Write;
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .open(path)
                    .map_err(|e| crate::error::Error::Message(format!("cannot write to the engine input {}: {e}", path.display())))?;
                file.write_all(line.as_bytes())?;
                file.write_all(b"\n")?;
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackendKind {
    Pattern,
    Process,
}

/// A machine plus everything needed to stop it. Cheap to clone: all of them point at the same guest.
#[derive(Debug)]
pub struct Machine {
    name: String,
    kind: BackendKind,
    fb: Arc<Framebuffer>,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
    pid: Option<u32>,
    input: Option<InputSink>,
}

impl Machine {
    fn new(name: String, kind: BackendKind, width: u32, height: u32, pid: Option<u32>, input: Option<InputSink>) -> Self {
        Machine {
            name,
            kind,
            fb: Framebuffer::new(width, height).into(),
            shared: Arc::new(Mutex::new(Shared {
                phase: Phase::Running,
                frames: 0,
                inputs: 0,
                started: Instant::now(),
            })),
            stop: Arc::new(AtomicBool::new(false)),
            child: Arc::new(Mutex::new(None)),
            pid,
            input,
        }
    }

    /// Starts the diagnostic guest: no engine, no image, a screen that actually changes.
    pub fn start_pattern(name: &str, width: u32, height: u32, fps: u32) -> Arc<Self> {
        let machine = Arc::new(Machine::new(
            name.to_string(),
            BackendKind::Pattern,
            width,
            height,
            None,
            Some(InputSink::Queue(Arc::new(Mutex::new(Vec::new())))),
        ));
        let fb = machine.fb.clone();
        let shared = machine.shared.clone();
        let stop = machine.stop.clone();
        let tick_ms = (1000 / fps.max(1)) as u64;
        std::thread::Builder::new()
            .name("aemu-pattern".into())
            .spawn(move || {
                let mut tick = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    let phase = shared.lock().unwrap_or_else(|e| e.into_inner()).phase;
                    if phase == Phase::Running {
                        fb.update(|frame| draw_pattern(frame, tick, false));
                        shared.lock().unwrap_or_else(|e| e.into_inner()).frames += 1;
                        tick += 1;
                        std::thread::sleep(Duration::from_millis(tick_ms));
                    } else if phase == Phase::Paused {
                        // one static blue-tinted frame: a paused guest must look paused, not merely stop changing
                        fb.update(|frame| draw_pattern(frame, tick, true));
                        std::thread::sleep(Duration::from_millis(100));
                    } else {
                        break;
                    }
                }
            })
            .expect("spawn the pattern renderer");
        machine
    }

    /// Starts a real engine. `command_line` is split on whitespace (use `--exec` with a script for complex cases);
    /// `fb_path` is the raw RGBX file it draws into, `input_path` the channel it reads input lines from.
    #[cfg(unix)]
    pub fn start_process(
        name: &str,
        command_line: &str,
        width: u32,
        height: u32,
        fb_path: Option<PathBuf>,
        input_path: Option<PathBuf>,
        fps: u32,
    ) -> Result<Arc<Self>> {
        let mut parts = command_line.split_whitespace();
        let program = parts
            .next()
            .ok_or_else(|| crate::error::Error::Message("--exec needs a program to run".into()))?;
        let mut command = Command::new(program);
        command.args(parts).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        // its own process group: pause/resume/stop then reach the engine *and* everything it forks
        use std::os::unix::process::CommandExt;
        command.process_group(0);
        let child = command
            .spawn()
            .map_err(|e| crate::error::Error::Message(format!("cannot start '{program}': {e}")))?;
        let pid = child.id();
        let machine = Arc::new(Machine::new(
            name.to_string(),
            BackendKind::Process,
            width,
            height,
            Some(pid),
            input_path.map(InputSink::Channel),
        ));
        *machine.child.lock().unwrap_or_else(|e| e.into_inner()) = Some(child);
        machine.watch_engine(fb_path, fps);
        Ok(machine)
    }

    /// Windows has no `SIGSTOP`. The rest of the process backend (framebuffer, input, stop) works there too.
    #[cfg(windows)]
    pub fn start_process(
        name: &str,
        command_line: &str,
        width: u32,
        height: u32,
        fb_path: Option<PathBuf>,
        input_path: Option<PathBuf>,
        fps: u32,
    ) -> Result<Arc<Self>> {
        let mut parts = command_line.split_whitespace();
        let program = parts
            .next()
            .ok_or_else(|| crate::error::Error::Message("--exec needs a program to run".into()))?;
        let mut command = Command::new(program);
        command.args(parts).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let child = command
            .spawn()
            .map_err(|e| crate::error::Error::Message(format!("cannot start '{program}': {e}")))?;
        let pid = child.id();
        let machine = Arc::new(Machine::new(
            name.to_string(),
            BackendKind::Process,
            width,
            height,
            Some(pid),
            input_path.map(InputSink::Channel),
        ));
        *machine.child.lock().unwrap_or_else(|e| e.into_inner()) = Some(child);
        machine.watch_engine(fb_path, fps);
        Ok(machine)
    }

    /// Watches the engine's framebuffer file and its exit status. One thread per machine.
    fn watch_engine(self: &Arc<Self>, fb_path: Option<PathBuf>, fps: u32) {
        let machine = self.clone();
        let tick_ms = (1000 / fps.max(1)) as u64;
        std::thread::Builder::new()
            .name("aemu-engine-watch".into())
            .spawn(move || {
                let (width, height) = machine.fb.size();
                let mut no_signal = false;
                loop {
                    if machine.stop.load(Ordering::Relaxed) {
                        return;
                    }
                    if let Some(path) = &fb_path {
                        match std::fs::read(path) {
                            Ok(bytes) if bytes.len() == (width * height * 4) as usize => {
                                machine.fb.replace(Frame {
                                    width,
                                    height,
                                    pixels: bytes,
                                });
                                machine.shared.lock().unwrap_or_else(|e| e.into_inner()).frames += 1;
                            }
                            _ => {
                                // the engine has not drawn yet (or wrote a partial frame): show "no signal", not garbage
                                if !no_signal {
                                    machine.fb.replace(Frame::solid(width, height, [24, 24, 32]));
                                    no_signal = true;
                                }
                            }
                        }
                    }
                    let exited = {
                        let mut slot = machine.child.lock().unwrap_or_else(|e| e.into_inner());
                        match slot.as_mut() {
                            Some(child) => child.try_wait().ok().flatten(),
                            None => None,
                        }
                    };
                    if exited.is_some() {
                        machine.shared.lock().unwrap_or_else(|e| e.into_inner()).phase = Phase::Exited;
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(tick_ms));
                }
            })
            .expect("spawn the engine watcher");
    }

    pub fn framebuffer(&self) -> Arc<Framebuffer> {
        self.fb.clone()
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn phase(&self) -> Phase {
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).phase
    }

    pub fn is_finished(&self) -> bool {
        matches!(self.phase(), Phase::Stopped | Phase::Exited)
    }

    pub fn status(&self) -> Status {
        let (width, height) = self.fb.size();
        let shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        Status {
            name: self.name.clone(),
            backend: match self.kind {
                BackendKind::Pattern => "pattern",
                BackendKind::Process => "process",
            }
            .to_string(),
            phase: shared.phase.as_str().to_string(),
            width,
            height,
            frames: shared.frames,
            uptime_s: shared.started.elapsed().as_secs(),
            inputs: shared.inputs,
        }
    }

    /// Freezes the guest. Idempotent: pausing a paused machine is not an error.
    pub fn pause(&self) -> Result<()> {
        match self.phase() {
            Phase::Paused => return Ok(()),
            Phase::Stopped | Phase::Exited => return msg("the machine is not running"),
            Phase::Running => {}
        }
        match self.kind {
            BackendKind::Pattern => {}
            BackendKind::Process => self.signal(libc_signals::STOP)?,
        }
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).phase = Phase::Paused;
        Ok(())
    }

    /// Resumes a frozen guest, with its memory and channels intact.
    pub fn resume(&self) -> Result<()> {
        match self.phase() {
            Phase::Running => return Ok(()),
            Phase::Stopped | Phase::Exited => return msg("the machine is not running"),
            Phase::Paused => {}
        }
        match self.kind {
            BackendKind::Pattern => {}
            BackendKind::Process => self.signal(libc_signals::CONT)?,
        }
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).phase = Phase::Running;
        Ok(())
    }

    /// Stops the machine and every process it started. Safe to call twice.
    pub fn stop(&self) -> Result<()> {
        self.stop.store(true, Ordering::Relaxed);
        if self.kind == BackendKind::Process {
            // thaw first: a stopped guest cannot answer a shutdown, and killing a frozen tree is still fine
            let _ = self.signal(libc_signals::CONT);
            #[cfg(unix)]
            if let Some(pid) = self.pid {
                unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
            }
            let mut slot = self.child.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut child) = slot.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).phase = Phase::Stopped;
        Ok(())
    }

    #[cfg(unix)]
    fn signal(&self, signal: i32) -> Result<()> {
        let Some(pid) = self.pid else { return Ok(()) };
        // negative pid = the whole process group, so the engine's children come along
        let rc = unsafe { libc::kill(-(pid as i32), signal) };
        if rc != 0 {
            return msg(format!("cannot signal the engine (pid {pid}): {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    #[cfg(windows)]
    fn signal(&self, _signal: i32) -> Result<()> {
        // see docs/compatibility.md: suspending another process needs thread enumeration, which is not implemented yet
        msg("pausing an external engine is not supported on Windows yet; the built-in pattern backend pauses everywhere")
    }

    /// Sends one input line to the guest. Returns the line that was delivered, for the monitor's reply.
    fn send_input(&self, line: String) -> Result<String> {
        let Some(input) = &self.input else {
            return msg("this machine has no input channel (start it with --input or use the pattern backend)");
        };
        input.send(&line)?;
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).inputs += 1;
        Ok(line)
    }

    /// A key event, as the engine protocol defines it: `key <code> <down|up>`.
    pub fn key(&self, code: i32, down: bool) -> Result<String> {
        self.send_input(format!("key {code} {}", if down { "down" } else { "up" }))
    }

    /// Text input (VNC cut text, console `text`, desktop typing).
    pub fn text(&self, text: &str) -> Result<String> {
        self.send_input(format!("text {text}"))
    }

    /// A pointer event: `mouse <x> <y> <buttons>`.
    pub fn mouse(&self, x: i32, y: i32, buttons: u8) -> Result<String> {
        self.send_input(format!("mouse {x} {y} {buttons}"))
    }

    /// Writes a PPM screenshot of the current frame.
    pub fn screenshot(&self, path: &Path) -> Result<()> {
        self.fb.write_ppm(path)?;
        Ok(())
    }

    /// The diagnostic guest's received input, newest last. Used by tests and by `aemu ctl inputs`.
    pub fn recorded_inputs(&self) -> Vec<String> {
        match &self.input {
            Some(InputSink::Queue(lines)) => lines.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            _ => Vec::new(),
        }
    }
}

/// Signal numbers without pulling the constants through the whole file. Unix only in effect.
#[allow(dead_code)]
mod libc_signals {
    #[cfg(unix)]
    pub const STOP: i32 = libc::SIGSTOP;
    #[cfg(unix)]
    pub const CONT: i32 = libc::SIGCONT;
    #[cfg(windows)]
    pub const STOP: i32 = 19;
    #[cfg(windows)]
    pub const CONT: i32 = 18;
}

/// The diagnostic guest's picture: a colour gradient, a moving block, and a state bar.
/// Paused draws the same tick with a blue tint, so the screen visibly freezes.
fn draw_pattern(frame: &mut Frame, tick: u64, paused: bool) {
    let (w, h) = (frame.width, frame.height);
    for y in 0..h {
        for x in 0..w {
            let r = (x * 255 / w.max(1)) as u8;
            let g = (y * 255 / h.max(1)) as u8;
            let b = ((tick * 4 + x as u64 + y as u64) % 256) as u8;
            frame.set(x, y, if paused { [r / 3, g / 3, b / 2 + 60] } else { [r, g, b] });
        }
    }
    // the moving block: proof that frames advance, and that pause really stops them
    let size = (w.min(h) / 6).max(4);
    let travel = w.saturating_sub(size).max(1);
    let bx = ((tick * 7) % (travel * 2) as u64) as u32;
    let bx = if bx > travel { travel * 2 - bx } else { bx };
    let by = (h / 2).saturating_sub(size / 2);
    for y in by..(by + size).min(h) {
        for x in bx..(bx + size).min(w) {
            frame.set(x, y, if paused { [90, 140, 220] } else { [250, 250, 250] });
        }
    }
    // the state bar at the top
    let bar = if paused { [40, 90, 200] } else { [30, 170, 70] };
    for y in 0..(h / 24).max(2) {
        for x in 0..w {
            frame.set(x, y, bar);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pattern_machine_runs_pauses_and_resumes() {
        let machine = Machine::start_pattern("test", 64, 48, 60);
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(Phase::Running, machine.phase());
        assert!(machine.status().frames > 0, "the diagnostic guest draws frames");
        let running = machine.status().frames;

        machine.pause().unwrap();
        assert_eq!(Phase::Paused, machine.phase());
        let paused_at = machine.status().frames;
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(paused_at, machine.status().frames, "a paused guest draws nothing new");
        machine.pause().unwrap(); // idempotent

        machine.resume().unwrap();
        std::thread::sleep(Duration::from_millis(60));
        assert!(
            machine.status().frames > paused_at,
            "resume carries on where it stopped (started at {running})"
        );

        machine.stop().unwrap();
        assert_eq!(Phase::Stopped, machine.phase());
        assert!(machine.is_finished());
        assert!(machine.pause().is_err(), "a stopped machine cannot be paused");
    }

    #[test]
    fn input_is_recorded_for_the_console_and_vnc() {
        let machine = Machine::start_pattern("input", 32, 32, 30);
        machine.key(103, true).unwrap();
        machine.key(103, false).unwrap();
        machine.text("hello").unwrap();
        machine.mouse(10, 20, 1).unwrap();
        assert_eq!(
            vec!["key 103 down", "key 103 up", "text hello", "mouse 10 20 1"],
            machine.recorded_inputs()
        );
        assert_eq!(4, machine.status().inputs);
        machine.stop().unwrap();
    }

    #[test]
    fn screenshots_are_real_pixels() {
        let machine = Machine::start_pattern("shot", 16, 16, 30);
        std::thread::sleep(Duration::from_millis(40));
        let path = std::env::temp_dir().join(format!("aemu-machine-{}.ppm", std::process::id()));
        machine.screenshot(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.starts_with(b"P6\n16 16\n255\n"));
        assert_eq!(16 * 16 * 3, bytes.len() - "P6\n16 16\n255\n".len());
        std::fs::remove_file(&path).unwrap();
        machine.stop().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_real_process_is_started_paused_resumed_and_stopped() {
        let machine = Machine::start_process("sleepy", "sleep 30", 16, 16, None, None, 30).unwrap();
        assert_eq!(Phase::Running, machine.phase());
        machine.pause().unwrap();
        assert_eq!(Phase::Paused, machine.phase());
        machine.resume().unwrap();
        assert_eq!(Phase::Running, machine.phase());
        machine.stop().unwrap();
        assert_eq!(Phase::Stopped, machine.phase());
        // an unknown engine command is an explained error, not a panic
        assert!(Machine::start_process("nope", "/nonexistent/aemu-engine", 16, 16, None, None, 30).is_err());
    }
}
