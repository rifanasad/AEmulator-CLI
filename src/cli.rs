//! The command line, in one place. Modes are **subcommands**, not a pile of flags:
//! `aemu headless`, `aemu vnc`, `aemu vnc.web`, `aemu desktop`, `aemu console`, `aemu ctl`.

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

/// `aemu` — one binary to inspect, tune, run and control AEmulator machines.
#[derive(Debug, Parser)]
#[command(name = "aemu", version, about = "AEmulator machines from the command line: no guest boot needed to inspect or tune, and headless / VNC / web-VNC / desktop displays with a QEMU-style console when you do run one.", long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Host info: OS, architecture, cores, memory, and the profile this machine suggests
    Info {
        /// Print JSON instead of text (for scripts and agents)
        #[arg(long)]
        json: bool,
    },
    /// List every machine profile in a directory
    List {
        /// Directory of `*.json` image profiles
        dir: PathBuf,
        /// Print a JSON array instead of a table
        #[arg(long)]
        json: bool,
    },
    /// Show one machine: version, skin, size, boot statistics
    Inspect {
        /// Profile path, or a machine id (with --dir)
        image: String,
        /// Directory to look the id up in (default: .)
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Print the whole profile as JSON
        #[arg(long)]
        json: bool,
    },
    /// Search machines: every word must match a label (name, version, API, build, skin, brand, model)
    Search {
        /// Directory of `*.json` image profiles
        dir: PathBuf,
        /// Query, e.g. "miui 4.4" or "api 19"
        query: String,
    },
    /// Print the guest boot properties (time zone, locale, boot animation)
    Props(PropsArgs),
    /// Apply a performance profile (eco, balanced, turbo) to a machine
    Profile {
        /// eco | balanced | turbo
        mode: String,
        /// Profile path, or a machine id (with --dir)
        image: String,
        /// Directory to look the id up in (default: .)
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Write the change atomically; without it the result is only printed
        #[arg(long)]
        write: bool,
    },
    /// Which profile this host should use, including battery and temperature
    Recommend(RecommendArgs),
    /// Fast-boot preparation: no animation, JIT instead of full AOT (nothing is booted here)
    Boot {
        /// Profile path, or a machine id (with --dir)
        image: String,
        /// Directory to look the id up in (default: .)
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Write the changes atomically; without it they are only printed
        #[arg(long)]
        write: bool,
    },
    /// Run a machine with no display at all (monitor socket + optional console)
    Headless(MachineArgs),
    /// Run a machine with a VNC server (RFB 3.8, no password: keep it on loopback)
    Vnc(MachineArgs),
    /// Run a machine with a browser display (WebSocket + noVNC page)
    #[command(name = "vnc.web")]
    VncWeb(MachineArgs),
    /// Run a machine in a real desktop window (X11 / Windows / macOS)
    #[cfg(not(target_os = "android"))]
    Desktop(MachineArgs),
    /// Attach an interactive console to a running session
    Console {
        /// Monitor address of the session, e.g. unix:/tmp/aemu-demo.sock or tcp:127.0.0.1:45777
        #[arg(long)]
        monitor: String,
    },
    /// Send one command to a running session: aemu ctl unix:/tmp/aemu-demo.sock "pause"
    Ctl {
        /// Monitor address of the session
        monitor: String,
        /// The command and its arguments, e.g. "status", "key 103", "screenshot /tmp/a.ppm"
        #[arg(required = true, num_args = 1..)]
        command: Vec<String>,
    },
}

/// `aemu props`
#[derive(Debug, Args)]
pub struct PropsArgs {
    /// Host zone id (default: $TZ, or /etc/timezone, or Etc/GMT)
    #[arg(long)]
    pub zone: Option<String>,
    /// Offset from UTC in minutes, used when the zone is not a region id (default: 0)
    #[arg(long, default_value = "0")]
    pub offset_minutes: i64,
    /// Language, e.g. "in" (default: en)
    #[arg(long, default_value = "en")]
    pub language: String,
    /// Country/region, e.g. "ID" (default: US)
    #[arg(long, default_value = "US")]
    pub country: String,
    /// Script subtag, e.g. "Latn" (7.0+ only)
    #[arg(long, default_value = "")]
    pub script: String,
    /// Guest Android API level (default: 30)
    #[arg(long, default_value = "30")]
    pub api: i32,
    /// Also write debug.sf.nobootanimation=1
    #[arg(long)]
    pub skip_boot_animation: bool,
    /// Print a JSON object instead of key=value lines
    #[arg(long)]
    pub json: bool,
}

/// `aemu recommend`
#[derive(Debug, Args)]
pub struct RecommendArgs {
    /// Host RAM in MiB (default: read from the host)
    #[arg(long)]
    pub mb: Option<u64>,
    /// Host CPU cores (default: read from the host)
    #[arg(long)]
    pub cores: Option<usize>,
    /// Battery percentage, -1 when unknown (default: -1)
    #[arg(long, default_value = "-1")]
    pub battery: i32,
    /// Whether the device is charging (default: true, which never limits the profile)
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub charging: bool,
    /// Thermal status, Android's PowerManager scale: 0 none … 3 severe (default: -1 unknown)
    #[arg(long, default_value = "-1")]
    pub thermal: i32,
    /// Print JSON instead of text
    #[arg(long)]
    pub json: bool,
}

/// Shared by every way of running a machine (`headless`, `vnc`, `vnc.web`, `desktop`).
#[derive(Debug, Args, Clone)]
pub struct MachineArgs {
    /// Machine name shown in the window title and in `status` (default: "guest")
    #[arg(long, default_value = "guest")]
    pub name: String,
    /// Engine command to run, e.g. --exec "/opt/aemu/engine --image /roms/miui". Without it the built-in
    /// diagnostic guest runs, which needs no engine and is the easy way to test a display.
    #[arg(long)]
    pub exec: Option<String>,
    /// Guest size as WxH (default: 360x640)
    #[arg(long, default_value = "360x640")]
    pub size: String,
    /// Maximum frames per second sent to a display (default: 15)
    #[arg(long, default_value = "15")]
    pub fps: u32,
    /// Raw RGBX framebuffer file the engine draws into (process backend)
    #[arg(long)]
    pub fb: Option<PathBuf>,
    /// Input channel (FIFO or file) the engine reads `key`/`text`/`mouse` lines from
    #[arg(long)]
    pub input: Option<PathBuf>,
    /// Monitor address (default: unix:/tmp/aemu-NAME.sock, or tcp:127.0.0.1:45777 elsewhere)
    #[arg(long)]
    pub monitor: Option<String>,
    /// Listen address: vnc default 127.0.0.1:5900, vnc.web default 127.0.0.1:6080
    #[arg(long)]
    pub listen: Option<String>,
    /// Stop automatically after this many seconds (for scripts and CI)
    #[arg(long)]
    pub seconds: Option<u64>,
    /// Also open the interactive console on stdin/stdout
    #[arg(long)]
    pub console: bool,
}
