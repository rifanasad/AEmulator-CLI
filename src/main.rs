//! The `aemu` binary: argument parsing, dispatch, and the session loop.
//!
//! All real work lives in the library (`aemu_cli`), so this file stays a thin shell — and so the tests can drive the
//! machine, the displays and the console without spawning a process.

use aemu_cli::cli::{Cli, Command, MachineArgs, PropsArgs, RecommendArgs};
use aemu_cli::{boot, console, host, image, monitor, output, profile, props, search, vnc, web};
use aemu_cli::{Error, Result};
use clap::Parser;
use std::io::Write;
use std::net::SocketAddr;
use std::time::Duration;

fn main() {
    let cli = Cli::parse();
    if let Err(e) = dispatch(cli.command) {
        eprintln!("aemu: error: {e}");
        std::process::exit(1);
    }
}

fn dispatch(command: Command) -> Result<()> {
    match command {
        Command::Info { json } => {
            let info = host::info();
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!(
                    "{}",
                    output::key_values(&[
                        ("os".into(), info.os),
                        ("arch".into(), info.arch),
                        ("cores".into(), info.cores.to_string()),
                        ("memory".into(), format!("{} MiB", info.memory_mb)),
                        ("recommended".into(), info.recommended_profile),
                    ])
                );
            }
            Ok(())
        }
        Command::List { dir, json } => {
            let docs = image::discover(&dir)?;
            let summaries: Vec<_> = docs.iter().map(|d| d.summary()).collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&summaries)?);
            } else {
                print_machines(&summaries);
            }
            Ok(())
        }
        Command::Search { dir, query } => {
            let docs = image::discover(&dir)?;
            let summaries: Vec<_> = docs.iter().map(|d| d.summary()).collect();
            let hits = search::filter(&summaries, &search::words(&query));
            if hits.is_empty() {
                println!("no machine matches '{query}'");
            } else {
                print_machines(&hits);
            }
            Ok(())
        }
        Command::Inspect {
            image: reference,
            dir,
            json,
        } => {
            let doc = image::resolve(&reference, &dir)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&doc.doc)?);
                return Ok(());
            }
            let s = doc.summary();
            // computed before the fields are moved into the rows (display_version borrows the whole summary)
            let version = s.display_version();
            let device = format!("{} {}", s.brand, s.model);
            let profile = profile::detect(&doc.settings())
                .map(|m| m.id().to_string())
                .unwrap_or_else(|| "custom".into());
            println!(
                "{}",
                output::key_values(&[
                    ("id".into(), s.id),
                    ("name".into(), s.name),
                    ("version".into(), version),
                    ("skin".into(), s.skin),
                    ("device".into(), device),
                    ("size".into(), output::human_bytes(s.size_bytes)),
                    ("profile".into(), profile),
                    ("last boot".into(), format!("{} s", s.last_boot_ms / 1000)),
                    (
                        "boot stages".into(),
                        if s.boot_stages.is_empty() {
                            "(none recorded)".into()
                        } else {
                            s.boot_stages
                        }
                    ),
                    ("file".into(), doc.path.display().to_string()),
                ])
            );
            Ok(())
        }
        Command::Props(args) => print_props(args),
        Command::Profile {
            mode,
            image: reference,
            dir,
            write,
        } => {
            let Some(mode) = profile::Mode::parse(&mode) else {
                return Err(Error::Message(format!("unknown profile '{mode}' (use eco, balanced or turbo)")));
            };
            let mut doc = image::resolve(&reference, &dir)?;
            let before = profile::detect(&doc.settings())
                .map(|m| m.id().to_string())
                .unwrap_or_else(|| "custom".into());
            profile::apply(doc.settings_mut(), mode);
            if write {
                image::save_atomic(&doc)?;
                println!(
                    "{}: {before} -> {} (written to {})",
                    doc.summary().name,
                    mode.id(),
                    doc.path.display()
                );
            } else {
                println!("{}: {before} -> {} (dry run, use --write to save)", doc.summary().name, mode.id());
            }
            println!("{}", serde_json::to_string_pretty(&doc.settings())?);
            Ok(())
        }
        Command::Recommend(args) => recommend(args),
        Command::Boot {
            image: reference,
            dir,
            write,
        } => {
            let mut doc = image::resolve(&reference, &dir)?;
            let changes = boot::plan(&doc.settings());
            if changes.is_empty() {
                println!(
                    "{} is already set up for a fast boot: no animation, JIT, no full AOT",
                    doc.summary().name
                );
                return Ok(());
            }
            for change in &changes {
                println!("{}: {} -> {}\n  {}", change.key, change.before, change.after, change.why);
            }
            if write {
                boot::apply(doc.settings_mut());
                image::save_atomic(&doc)?;
                println!("written to {}", doc.path.display());
            } else {
                println!("dry run, use --write to save (no guest was booted: this only edits the profile)");
            }
            Ok(())
        }
        Command::Headless(args) => run_session(args, SessionMode::Headless),
        Command::Vnc(args) => run_session(args, SessionMode::Vnc),
        Command::VncWeb(args) => run_session(args, SessionMode::Web),
        #[cfg(not(target_os = "android"))]
        Command::Desktop(args) => run_session(args, SessionMode::Desktop),
        Command::Console { monitor: address } => console_client(&address),
        Command::Ctl { monitor: address, command } => {
            let addr = monitor::parse_addr(&address)?;
            let reply = monitor::request(&addr, &command.join(" "))?;
            if !reply.is_empty() {
                println!("{reply}");
            }
            Ok(())
        }
    }
}

fn print_machines(machines: &[image::ImageSummary]) {
    let rows: Vec<Vec<String>> = machines
        .iter()
        .map(|m| {
            vec![
                m.id.clone(),
                m.name.clone(),
                m.display_version(),
                m.skin.clone(),
                output::human_bytes(m.size_bytes),
            ]
        })
        .collect();
    println!("{}", output::table(&["ID", "NAME", "ANDROID", "SKIN", "SIZE"], &rows));
    println!("{} machine(s)", machines.len());
}

fn print_props(args: PropsArgs) -> Result<()> {
    let zone = args
        .zone
        .clone()
        .or_else(|| std::env::var("TZ").ok())
        .or_else(|| std::fs::read_to_string("/etc/timezone").ok().map(|z| z.trim().to_string()));
    let options = props::BootProps {
        zone_id: zone.unwrap_or_else(|| "Etc/GMT".into()),
        offset_ms: args.offset_minutes * 60_000,
        language: args.language,
        country: args.country,
        script: args.script,
        api: args.api,
        skip_boot_animation: args.skip_boot_animation,
    };
    let map = props::boot_properties(&options);
    if args.json {
        println!("{}", serde_json::to_string_pretty(&map)?);
    } else {
        for (key, value) in &map {
            println!("{key}={value}");
        }
    }
    Ok(())
}

fn recommend(args: RecommendArgs) -> Result<()> {
    let mb = args.mb.unwrap_or_else(host::memory_mb);
    let cores = args.cores.unwrap_or_else(host::cores);
    let base = profile::recommend(mb, cores);
    let (mode, reason) = profile::recommend_with_power(base, args.battery, args.charging, args.thermal);
    if args.json {
        println!(
            "{}",
            serde_json::json!({"profile": mode.id(), "reason": format!("{reason:?}"), "base": base.id(), "memoryMb": mb, "cores": cores})
        );
    } else {
        println!("recommended: {} (hardware)", base.id());
        if reason != profile::Reason::None {
            println!(
                "recommended now: {} ({})",
                mode.id(),
                match reason {
                    profile::Reason::Hot => "the device is hot: Eco reduces throttling",
                    profile::Reason::LowBattery => "low battery off charger: Eco saves power",
                    profile::Reason::None => unreachable!(),
                }
            );
        } else {
            println!("recommended now: {}", mode.id());
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionMode {
    Headless,
    Vnc,
    Web,
    #[allow(dead_code)]
    Desktop,
}

fn parse_size(text: &str) -> Result<(u32, u32)> {
    let Some((w, h)) = text.split_once('x') else {
        return Err(Error::Message(format!("size must look like 360x640, got '{text}'")));
    };
    let width: u32 = w.parse().map_err(|_| Error::Message(format!("invalid width in '{text}'")))?;
    let height: u32 = h.parse().map_err(|_| Error::Message(format!("invalid height in '{text}'")))?;
    if width == 0 || height == 0 || width > 4096 || height > 4096 {
        return Err(Error::Message("size must be between 1x1 and 4096x4096".into()));
    }
    Ok((width, height))
}

fn listen(args: &MachineArgs, default: &str) -> Result<SocketAddr> {
    args.listen.as_deref().unwrap_or(default).parse().map_err(|e| {
        Error::Message(format!(
            "invalid listen address '{}': {e}",
            args.listen.as_deref().unwrap_or(default)
        ))
    })
}

/// Starts a machine, its monitor and its displays, then waits for the session to end.
fn run_session(args: MachineArgs, mode: SessionMode) -> Result<()> {
    let (width, height) = parse_size(&args.size)?;
    let machine = match &args.exec {
        Some(command) => {
            println!("engine: {command}");
            aemu_cli::machine::Machine::start_process(&args.name, command, width, height, args.fb.clone(), args.input.clone(), args.fps)?
        }
        None => {
            println!("diagnostic guest (no engine): a moving pattern, with pause/resume/input working");
            aemu_cli::machine::Machine::start_pattern(&args.name, width, height, args.fps)
        }
    };

    let monitor_addr = match &args.monitor {
        Some(text) => monitor::parse_addr(text)?,
        None => monitor::default_addr(&args.name),
    };
    {
        let serving = machine.clone();
        let addr = monitor_addr.clone();
        std::thread::Builder::new()
            .name("aemu-monitor".into())
            .spawn(move || {
                if let Err(e) = monitor::serve(&addr, serving) {
                    eprintln!("aemu: monitor stopped: {e}");
                }
            })
            .map_err(|e| Error::Message(format!("cannot start the monitor: {e}")))?;
    }
    println!("monitor: {monitor_addr}  (control it with: aemu ctl {monitor_addr} status)");

    match mode {
        SessionMode::Vnc => {
            let addr = listen(&args, "127.0.0.1:5900")?;
            let serving = machine.clone();
            let fps = args.fps;
            std::thread::spawn(move || {
                if let Err(e) = vnc::serve(addr, serving, fps) {
                    eprintln!("aemu: vnc stopped: {e}");
                }
            });
            println!("vnc: {addr}  (RFB 3.8, no password: keep it on loopback)");
        }
        SessionMode::Web => {
            let addr = listen(&args, "127.0.0.1:6080")?;
            let serving = machine.clone();
            let fps = args.fps;
            std::thread::spawn(move || {
                if let Err(e) = web::serve(addr, serving, fps) {
                    eprintln!("aemu: web vnc stopped: {e}");
                }
            });
            println!("web vnc: http://{addr}/  (noVNC page; /status for JSON, /ws for the stream)");
        }
        SessionMode::Headless => println!("headless: no display; the monitor and the console still control the guest"),
        SessionMode::Desktop => println!("desktop: opening a window (close it or press Escape to stop)"),
    }

    if let Some(seconds) = args.seconds {
        let machine = machine.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(seconds));
            let _ = machine.stop();
        });
    }

    if args.console {
        let machine = machine.clone();
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            let mut stdout = std::io::stdout();
            let _ = console::repl(&machine, stdin.lock(), &mut stdout, true);
        });
        println!("console: 'help' for commands (it runs on this terminal)");
    }

    #[cfg(not(target_os = "android"))]
    if mode == SessionMode::Desktop {
        aemu_cli::desktop::available()?;
        let presented = aemu_cli::desktop::run(&machine, &format!("aemu · {}", args.name), args.fps)?;
        println!("desktop: {presented} frames presented");
        machine.stop()?;
        return Ok(());
    }

    while !machine.is_finished() {
        std::thread::sleep(Duration::from_millis(100));
    }
    machine.stop()?;
    let status = machine.status();
    println!(
        "session ended: {} ({} frames, {} inputs, {}s)",
        status.phase, status.frames, status.inputs, status.uptime_s
    );
    Ok(())
}

/// `aemu console`: a client for a running session's monitor, one request per line.
fn console_client(address: &str) -> Result<()> {
    let addr = monitor::parse_addr(address)?;
    println!("connected to {addr}. Type 'help' for commands, Ctrl-D to leave.");
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    loop {
        print!("aemu> ");
        stdout.flush()?;
        let mut line = String::new();
        if stdin.read_line(&mut line)? == 0 {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        match monitor::request(&addr, &line) {
            Ok(reply) => {
                if !reply.is_empty() {
                    println!("{reply}");
                }
                if reply.trim() == "stopped" || reply.trim() == "bye" {
                    break;
                }
            }
            Err(e) => {
                eprintln!("aemu: {e}");
                break;
            }
        }
    }
    Ok(())
}
