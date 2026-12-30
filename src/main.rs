//! Thin command-line shell for the from-scratch emulator.

use aemu_cli::binder::BinderBroker;
use aemu_cli::catalog::{Catalog, Rom, DEFAULT_CATALOG_URL};
use aemu_cli::download::{download_to_cache, fetch_catalog, DownloadRequest, UreqClient};
use aemu_cli::emu::console::{ConsoleEvent, ConsoleSession};
use aemu_cli::emu::device::{FrameBuffer, PixelFormat, PropertyStore};
use aemu_cli::emu::elf::Elf;
use aemu_cli::emu::linux::{self, LinuxState, StdHost};
use aemu_cli::emu::machine::Machine;
use aemu_cli::emu::snapshot::{CoreSnapshot, MAX_SNAPSHOT_FILE_BYTES};
use aemu_cli::emu::supervisor::Supervisor;
use aemu_cli::error::bail;
use aemu_cli::firmware::{import_firmware_with_options, ImportOptions, ImportedFirmware};
use aemu_cli::{Error, Result};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

const DEFAULT_MAX_STEPS: u64 = 10_000_000;

fn main() {
    let code = match dispatch(std::env::args().skip(1).collect()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("aemu: {error}");
            1
        }
    };
    std::process::exit(code);
}

fn dispatch(arguments: Vec<String>) -> Result<i32> {
    let Some(command) = arguments.first().map(String::as_str) else {
        return Err(Error::new(usage()));
    };
    match command {
        "info" => {
            if arguments.len() != 1 {
                return Err(Error::new("usage: aemu info"));
            }
            println!("aemu {} — a from-scratch AArch64 emulator in Rust", env!("CARGO_PKG_VERSION"));
            println!("core: sparse memory + ELF64 loader + bounded integer interpreter");
            println!("linux: write/read/openat/close/fstat/brk/mmap/munmap/getpid/exit");
            println!("Android is not running yet; see docs/emu-roadmap.md for the E0–E7 evidence ladder.");
            Ok(0)
        }
        "elf" => {
            if arguments.len() != 2 {
                return Err(Error::new("usage: aemu elf <path>"));
            }
            let bytes = std::fs::read(&arguments[1])?;
            let elf = Elf::parse(&bytes)?;
            println!("type: {}", elf.header.elf_type);
            println!("machine: AArch64");
            println!("entry: {:#x}", elf.header.entry);
            println!("program headers: {}", elf.header.program_count);
            for (index, program) in elf.programs.iter().enumerate() {
                println!(
                    "  [{index}] type={} flags={:#x} offset={:#x} vaddr={:#x} filesz={:#x} memsz={:#x} align={:#x}",
                    program.kind,
                    program.flags,
                    program.offset,
                    program.virtual_address,
                    program.file_size,
                    program.memory_size,
                    program.align
                );
            }
            Ok(0)
        }
        "snapshot" => snapshot_command(&arguments[1..]),
        "exec" => {
            let (max_steps, path_index) = if arguments.get(1).map(String::as_str) == Some("--max-steps") {
                if arguments.len() < 4 {
                    return Err(Error::new("usage: aemu exec [--max-steps N] <path> [guest arguments...]"));
                }
                let parsed = arguments[2]
                    .parse::<u64>()
                    .map_err(|_| Error::new("--max-steps must be a positive integer"))?;
                (parsed, 3)
            } else {
                (DEFAULT_MAX_STEPS, 1)
            };
            if max_steps == 0 || path_index >= arguments.len() {
                return Err(Error::new("usage: aemu exec [--max-steps N] <path> [guest arguments...]"));
            }
            let guest_arguments = &arguments[path_index..];
            let bytes = std::fs::read(&guest_arguments[0])?;
            let (mut machine, initial_brk) = Machine::from_elf_with_args(&bytes, guest_arguments)?;
            let mut state = LinuxState::new(initial_brk);
            let mut host = StdHost::new();
            let exit = linux::run(&mut machine, &mut host, &mut state, max_steps)?;
            eprintln!("aemu: guest exited with code {} after {} instructions", exit.code, exit.steps);
            Ok(exit.code)
        }
        "supervisor" => supervisor_command(&arguments[1..]),
        "console" => console_command(&arguments[1..]),
        "rom" => rom_command(&arguments[1..]),
        "help" | "--help" | "-h" => {
            println!("{}", usage());
            Ok(0)
        }
        _ => Err(Error::new(format!("unknown command '{command}'\n{}", usage()))),
    }
}

fn snapshot_command(arguments: &[String]) -> Result<i32> {
    let Some(action) = arguments.first().map(String::as_str) else {
        return Err(Error::new(snapshot_usage()));
    };
    match action {
        "save" => {
            if arguments.len() != 3 {
                return Err(Error::new(snapshot_usage()));
            }
            let elf_bytes = std::fs::read(&arguments[1])?;
            let argv = vec![arguments[1].clone()];
            let (machine, initial_brk) = Machine::from_elf_with_args(&elf_bytes, &argv)?;
            let state = LinuxState::new(initial_brk);
            let snapshot = CoreSnapshot::new(&machine, &state)?;
            let file_bytes = snapshot.to_bytes()?;
            std::fs::write(&arguments[2], &file_bytes)?;
            eprintln!("aemu: saved a {} byte snapshot to {}", file_bytes.len(), arguments[2]);
            Ok(0)
        }
        "load" => {
            if arguments.len() != 2 {
                return Err(Error::new(snapshot_usage()));
            }
            let path = Path::new(&arguments[1]);
            let metadata = std::fs::metadata(path)?;
            if metadata.len() > MAX_SNAPSHOT_FILE_BYTES as u64 {
                return bail("snapshot file exceeds the 65 MiB size limit");
            }
            let snapshot = CoreSnapshot::from_bytes(&std::fs::read(path)?)?;
            let mut machine = snapshot.machine().clone();
            let mut state = snapshot.state().clone();
            eprintln!(
                "aemu: restored {} guest pages and {} UART output bytes",
                machine.mem.allocated_pages(),
                machine.devices.console.output().len()
            );
            let mut host = StdHost::new();
            let exit = linux::run(&mut machine, &mut host, &mut state, DEFAULT_MAX_STEPS)?;
            eprintln!("aemu: guest exited with code {} after {} instructions", exit.code, exit.steps);
            Ok(exit.code)
        }
        "info" => {
            if arguments.len() != 2 {
                return Err(Error::new(snapshot_usage()));
            }
            let path = Path::new(&arguments[1]);
            let metadata = std::fs::metadata(path)?;
            if metadata.len() > MAX_SNAPSHOT_FILE_BYTES as u64 {
                return bail("snapshot file exceeds the 65 MiB size limit");
            }
            let file_bytes = std::fs::read(path)?;
            let snapshot = CoreSnapshot::from_bytes(&file_bytes)?;
            let machine = snapshot.machine();
            println!("snapshot file: {} bytes", file_bytes.len());
            println!("guest pages: {}", machine.mem.allocated_pages());
            println!(
                "framebuffer: {}x{}",
                machine.devices.framebuffer.width(),
                machine.devices.framebuffer.height()
            );
            println!("console output: {} bytes", machine.devices.console.output().len());
            println!("properties: {}", machine.devices.properties.len());
            println!("input events: {}", machine.devices.input.len());
            println!("ashmem regions: {}", machine.devices.ashmem_regions.len());
            println!("ashmem region 0 size: {}", machine.devices.ashmem_region(0).size());
            Ok(0)
        }
        _ => Err(Error::new(snapshot_usage())),
    }
}

fn console_command(arguments: &[String]) -> Result<i32> {
    let Some(elf_path) = arguments.first() else {
        return Err(Error::new(console_usage()));
    };
    if arguments.len() > 1 {
        return Err(Error::new(console_usage()));
    }
    let bytes = std::fs::read(elf_path)?;
    let (machine, initial_brk) = Machine::from_elf(&bytes)?;
    let mut session = ConsoleSession::new(machine, StdHost::new(), LinuxState::new(initial_brk));
    for line in std::io::stdin().lock().lines() {
        if let Some(code) = run_console_script(&mut session, &line?)? {
            eprintln!("aemu: console guest exited with code {code}");
            return Ok(code);
        }
    }
    eprintln!("aemu: console state is {:?}", session.state());
    Ok(0)
}

fn run_console_script<H: linux::Host>(session: &mut ConsoleSession<H>, input: &str) -> Result<Option<i32>> {
    for command in input.split_whitespace() {
        match command {
            "pause" => session.pause()?,
            "resume" => session.resume()?,
            "stop" => session.stop()?,
            "step" => {
                if let ConsoleEvent::Exited(code) = session.step()? {
                    return Ok(Some(code));
                }
            }
            _ => return Err(Error::new(format!("unknown console command '{command}'\n{}", console_usage()))),
        }
    }
    Ok(None)
}

fn rom_command(arguments: &[String]) -> Result<i32> {
    let Some(command) = arguments.first().map(String::as_str) else {
        return Err(Error::new(rom_usage()));
    };
    let client = UreqClient::new();
    match command {
        "list" => {
            if arguments.len() != 1 {
                return Err(Error::new(rom_usage()));
            }
            let catalog = fetch_catalog(&client, DEFAULT_CATALOG_URL)?;
            print_catalog(&catalog, None);
            Ok(0)
        }
        "search" => {
            if arguments.len() < 2 {
                return Err(Error::new(rom_usage()));
            }
            let catalog = fetch_catalog(&client, DEFAULT_CATALOG_URL)?;
            print_catalog(&catalog, Some(&arguments[1..].join(" ")));
            Ok(0)
        }
        "import" => {
            let Some(source) = arguments.get(1) else {
                return Err(Error::new(rom_usage()));
            };
            let options = parse_import_options(&arguments[2..])?;
            let imported = import_firmware_with_options(
                Path::new(source),
                &options.images_dir,
                ImportOptions {
                    expand_sparse: options.expand_sparse,
                },
            )?;
            print_imported(&imported);
            Ok(0)
        }
        "download" => {
            let options = parse_rom_download_args(&arguments[1..])?;
            let import_after_download = options.import;
            let expand_sparse = options.expand_sparse;
            let images_dir = options.images_dir.clone().unwrap_or_else(|| options.cache_dir.join("images"));
            let mut last_reported = 0u64;
            let downloaded = download_to_cache(&client, &options.request, &options.cache_dir, &mut |event| {
                if event.done != last_reported {
                    match event.total {
                        Some(total) => eprintln!("downloaded {}/{} bytes", event.done, total),
                        None => eprintln!("downloaded {} bytes", event.done),
                    }
                    last_reported = event.done;
                }
            })?;
            println!("{}", downloaded.path.display());
            eprintln!("sha256: {}", downloaded.sha256);
            if import_after_download {
                let imported = import_firmware_with_options(&downloaded.path, &images_dir, ImportOptions { expand_sparse })?;
                print_imported(&imported);
            }
            Ok(0)
        }
        _ => Err(Error::new(rom_usage())),
    }
}

fn print_imported(imported: &ImportedFirmware) {
    println!("{}", imported.root.display());
    eprintln!("rootfs files: {}", imported.files.len());
    for file in &imported.files {
        eprintln!("rootfs {} {} bytes", file.path, file.size);
    }
    for symlink in &imported.symlinks {
        eprintln!("rootfs symlink {} -> {}", symlink.path, symlink.target);
    }
    for partition in &imported.partitions {
        eprintln!(
            "partition {} {} {} bytes",
            partition.name,
            partition.format.as_str(),
            partition.size
        );
    }
    for warning in &imported.warnings {
        eprintln!("import warning: {warning}");
    }
}

fn print_catalog(catalog: &Catalog, query: Option<&str>) {
    for warning in &catalog.warnings {
        eprintln!("catalog warning: {warning}");
    }
    let matches: Vec<&Rom> = match query {
        Some(query) => catalog.search(query),
        None => catalog.roms.iter().collect(),
    };
    for rom in matches {
        let size = rom.file_size_bytes.map(|size| size.to_string()).unwrap_or_else(|| "?".to_string());
        let url = rom.download_url.as_deref().unwrap_or("-");
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            rom.name, rom.device, rom.rom_version, rom.variant, size, url
        );
    }
}

struct RomDownloadOptions {
    request: DownloadRequest,
    cache_dir: PathBuf,
    import: bool,
    images_dir: Option<PathBuf>,
    expand_sparse: bool,
}

fn parse_rom_download_args(arguments: &[String]) -> Result<RomDownloadOptions> {
    let mut url = None;
    let mut sha256 = None;
    let mut file_name = None;
    let mut cache_dir = None;
    let mut import = false;
    let mut images_dir = None;
    let mut expand_sparse = false;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--sha256" => {
                index += 1;
                sha256 = Some(arguments.get(index).ok_or_else(|| Error::new("--sha256 needs a value"))?.clone());
            }
            "--name" => {
                index += 1;
                file_name = Some(arguments.get(index).ok_or_else(|| Error::new("--name needs a value"))?.clone());
            }
            "--cache-dir" => {
                index += 1;
                cache_dir = Some(PathBuf::from(
                    arguments.get(index).ok_or_else(|| Error::new("--cache-dir needs a value"))?,
                ));
            }
            "--import" => import = true,
            "--expand" => expand_sparse = true,
            "--images-dir" => {
                index += 1;
                images_dir = Some(PathBuf::from(
                    arguments.get(index).ok_or_else(|| Error::new("--images-dir needs a value"))?,
                ));
            }
            value if url.is_none() && !value.starts_with('-') => url = Some(value.to_string()),
            _ => return Err(Error::new(rom_usage())),
        }
        index += 1;
    }
    let Some(url) = url else {
        return Err(Error::new(rom_usage()));
    };
    if expand_sparse && !import {
        return Err(Error::new("--expand requires --import when downloading"));
    }
    Ok(RomDownloadOptions {
        request: DownloadRequest { url, file_name, sha256 },
        cache_dir: cache_dir.unwrap_or_else(download_cache_dir),
        import,
        images_dir,
        expand_sparse,
    })
}

struct ImportCliOptions {
    images_dir: PathBuf,
    expand_sparse: bool,
}

fn parse_import_options(arguments: &[String]) -> Result<ImportCliOptions> {
    let mut directory = None;
    let mut expand_sparse = false;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--images-dir" => {
                index += 1;
                directory = Some(PathBuf::from(
                    arguments.get(index).ok_or_else(|| Error::new("--images-dir needs a value"))?,
                ));
            }
            "--expand" => expand_sparse = true,
            _ => return Err(Error::new(rom_usage())),
        }
        index += 1;
    }
    Ok(ImportCliOptions {
        images_dir: directory.unwrap_or_else(default_images_dir),
        expand_sparse,
    })
}

fn default_images_dir() -> PathBuf {
    if let Some(directory) = std::env::var_os("AEMU_IMAGES_DIR") {
        return PathBuf::from(directory);
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local")
        .join("share")
        .join("aemu")
        .join("images")
}

fn download_cache_dir() -> PathBuf {
    if let Some(directory) = std::env::var_os("AEMU_DOWNLOAD_DIR") {
        return PathBuf::from(directory);
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".cache")
        .join("aemu")
        .join("downloads")
}

struct SupervisorOptions {
    trigger: String,
    max_steps: u64,
    framebuffer: Option<(u32, u32)>,
    init_rc: PathBuf,
    root: PathBuf,
}

fn supervisor_usage() -> &'static str {
    "usage: aemu supervisor [--trigger NAME] [--max-steps N] [--fb WIDTHxHEIGHT] <init.rc> <root-dir>"
}

fn supervisor_command(arguments: &[String]) -> Result<i32> {
    let options = parse_supervisor_arguments(arguments)?;
    if !options.root.is_dir() {
        return bail(format!("program root `{}` is not a directory", options.root.display()));
    }
    let text = std::fs::read_to_string(&options.init_rc)
        .map_err(|error| Error::new(format!("cannot read `{}`: {error}", options.init_rc.display())))?;
    let root = &options.root;
    let supervisor = Supervisor::parse_loaded("/init.rc", &text, |target| {
        let path = rooted_literal_path(root, target, "init.rc import")?;
        std::fs::read_to_string(&path).map_err(|error| Error::new(format!("cannot read `{}`: {error}", path.display())))
    })?;
    let programs = load_supervisor_programs(&supervisor, &options.root)?;
    let mut binder = BinderBroker::new();
    let mut properties = PropertyStore::new();
    let mut framebuffer = match options.framebuffer {
        Some((width, height)) => FrameBuffer::new(width, height, PixelFormat::Rgb565)?,
        None => FrameBuffer::default(),
    };
    let report = supervisor.run_trigger_with_framebuffer(
        &options.trigger,
        &programs,
        options.max_steps,
        &mut binder,
        &mut properties,
        &mut framebuffer,
    )?;
    let mut stdout = std::io::stdout().lock();
    for service in report.started() {
        stdout
            .write_all(service.stdout())
            .map_err(|error| Error::new(format!("cannot write `{}` output: {error}", service.name())))?;
        eprintln!(
            "aemu: service {} exited {} after {} instructions",
            service.name(),
            service.exit(),
            service.steps()
        );
    }
    stdout
        .flush()
        .map_err(|error| Error::new(format!("cannot flush guest output: {error}")))?;
    let format = match framebuffer.format() {
        PixelFormat::Rgb565 => "rgb565",
        PixelFormat::Rgbx8888 => "rgbx8888",
    };
    eprintln!(
        "aemu: framebuffer {}x{} {format} fnv1a64={:016x}",
        framebuffer.width(),
        framebuffer.height(),
        framebuffer_fingerprint(&framebuffer)
    );
    if report.started().is_empty() {
        return bail(format!("trigger `{}` started no services", options.trigger));
    }
    if !report.all_succeeded() {
        let failed: Vec<String> = report
            .started()
            .iter()
            .filter(|service| service.exit() != 0)
            .map(|service| format!("`{}` exited {}", service.name(), service.exit()))
            .collect();
        return bail(format!("supervisor services did not all exit zero: {}", failed.join(", ")));
    }
    Ok(0)
}

/// FNV-1a 64-bit fingerprint of the final framebuffer bytes, so one CLI run reports its display state on stderr
/// compactly instead of dumping up to the 64 MiB framebuffer bound.
fn framebuffer_fingerprint(framebuffer: &FrameBuffer) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in framebuffer.bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn parse_supervisor_arguments(arguments: &[String]) -> Result<SupervisorOptions> {
    let mut trigger = "boot".to_string();
    let mut max_steps = DEFAULT_MAX_STEPS;
    let mut framebuffer = None;
    let mut positional = Vec::new();
    let mut index = 0usize;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--trigger" => {
                index += 1;
                let value = arguments.get(index).ok_or_else(|| Error::new("--trigger needs a value"))?;
                if value.is_empty() {
                    return bail("--trigger must not be empty");
                }
                trigger = value.clone();
            }
            "--max-steps" => {
                index += 1;
                let value = arguments.get(index).ok_or_else(|| Error::new("--max-steps needs a value"))?;
                max_steps = value
                    .parse::<u64>()
                    .map_err(|_| Error::new("--max-steps must be a positive integer"))?;
                if max_steps == 0 {
                    return bail("--max-steps must be a positive integer");
                }
            }
            "--fb" => {
                index += 1;
                let value = arguments.get(index).ok_or_else(|| Error::new("--fb needs a value"))?;
                framebuffer = Some(parse_framebuffer_size(value)?);
            }
            value if value.starts_with('-') => return Err(Error::new(supervisor_usage())),
            value => positional.push(value.to_string()),
        }
        index += 1;
    }
    if positional.len() != 2 {
        return Err(Error::new(supervisor_usage()));
    }
    Ok(SupervisorOptions {
        trigger,
        max_steps,
        framebuffer,
        init_rc: PathBuf::from(&positional[0]),
        root: PathBuf::from(&positional[1]),
    })
}

fn parse_framebuffer_size(text: &str) -> Result<(u32, u32)> {
    let Some((width, height)) = text.split_once('x') else {
        return bail("--fb must be WIDTHxHEIGHT, for example 2x1");
    };
    let width = width
        .parse::<u32>()
        .map_err(|_| Error::new("--fb width must be a positive integer"))?;
    let height = height
        .parse::<u32>()
        .map_err(|_| Error::new("--fb height must be a positive integer"))?;
    if width == 0 || height == 0 {
        return bail("--fb dimensions must be nonzero");
    }
    Ok((width, height))
}

fn load_supervisor_programs(supervisor: &Supervisor, root: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut programs = BTreeMap::new();
    for service in supervisor.services() {
        let path = supervisor_program_path(root, service.name(), service.command())?;
        match std::fs::read(&path) {
            Ok(bytes) => {
                programs.insert(service.name().to_string(), bytes);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return bail(format!(
                    "service `{}` program `{}` cannot be read: {error}",
                    service.name(),
                    path.display()
                ));
            }
        }
    }
    Ok(programs)
}

fn supervisor_program_path(root: &Path, service: &str, command: &str) -> Result<PathBuf> {
    rooted_literal_path(root, command, &format!("service `{service}` command"))
}

fn rooted_literal_path(root: &Path, guest_path: &str, what: &str) -> Result<PathBuf> {
    let Some(relative) = guest_path.strip_prefix('/') else {
        return bail(format!("{what} `{guest_path}` must be an absolute path"));
    };
    if !relative
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
    {
        return bail(format!("{what} `{guest_path}` contains characters outside the literal-path subset"));
    }
    if relative
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return bail(format!(
            "{what} `{guest_path}` must be normalized without empty, `.` or `..` segments"
        ));
    }
    let mut path = root.to_path_buf();
    for segment in relative.split('/') {
        path.push(segment);
    }
    Ok(path)
}

fn console_usage() -> &'static str {
    "usage: aemu console <elf-path> [stdin commands: pause resume step stop]"
}

fn snapshot_usage() -> &'static str {
    "usage: aemu snapshot save <elf-path> <file>\n       aemu snapshot load <file>\n       aemu snapshot info <file>"
}

fn rom_usage() -> &'static str {
    "usage: aemu rom list\n       aemu rom search <terms...>\n       aemu rom import <path> [--images-dir DIR] [--expand]\n       aemu rom download <url> [--sha256 HEX] [--name FILE] [--cache-dir DIR] [--import] [--expand] [--images-dir DIR]"
}

fn usage() -> &'static str {
    concat!(
        "usage:\n",
        "  aemu info\n",
        "  aemu elf <path>\n",
        "  aemu exec [--max-steps N] <path> [guest arguments...]\n",
        "  aemu supervisor [--trigger NAME] [--max-steps N] [--fb WIDTHxHEIGHT] <init.rc> <root-dir>\n",
        "  aemu console <elf-path> [stdin commands: pause resume step stop]\n",
        "  aemu snapshot save <elf-path> <file>\n",
        "  aemu snapshot load <file>\n",
        "  aemu snapshot info <file>\n",
        "  aemu rom list\n",
        "  aemu rom search <terms...>\n",
        "  aemu rom import <path> [--images-dir DIR] [--expand]\n",
        "  aemu rom download <url> [--sha256 HEX] [--name FILE] [--cache-dir DIR] [--import] [--expand] [--images-dir DIR]\n\n",
        "exec runs an AArch64 ELF and forwards argv; the guest dynamic linker performs its own relocations."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    use aemu_cli::emu::console::ConsoleState;
    use aemu_cli::emu::memory::{Memory, EXEC, READ, WRITE};

    fn console_test_machine() -> Machine {
        let mut memory = Memory::new();
        memory.map(0x1000, 0x1000, READ | EXEC).unwrap();
        memory.map(0x3000, 0x1000, READ | WRITE).unwrap();
        memory.map(0x8000, 0x1000, READ | WRITE).unwrap();
        // movz x8, #64; movz x0, #1; movz x1, #0x3000; movz x2, #6; svc #0; movz x8, #93; movz x0, #42; svc #0
        let code = [
            0xD2800808u32,
            0xD2800020,
            0xD2860001,
            0xD28000C2,
            0xD4000001,
            0xD2800BA8,
            0xD2800540,
            0xD4000001,
        ];
        let bytes: Vec<u8> = code.into_iter().flat_map(|word| word.to_le_bytes()).collect();
        memory.initialize(0x1000, &bytes).unwrap();
        memory.initialize(0x3000, b"hello\n").unwrap();
        Machine::new(memory, 0x1000, 0x8000)
    }

    #[test]
    fn console_script_controls_guest_progress_and_reports_exit_code() {
        let mut session = ConsoleSession::new(console_test_machine(), linux::MemoryHost::new(), LinuxState::new(0x5000));
        assert!(run_console_script(&mut session, "step step step step pause resume step")
            .unwrap()
            .is_none());
        assert_eq!(b"hello\n", session.host().stdout().as_slice());
        assert_eq!(Some(42), run_console_script(&mut session, "step step step").unwrap());
        assert_eq!(ConsoleState::Stopped, session.state());
    }

    #[test]
    fn console_script_rejects_unknown_commands_without_advancing() {
        let mut session = ConsoleSession::new(console_test_machine(), linux::MemoryHost::new(), LinuxState::new(0x5000));
        assert!(run_console_script(&mut session, "unknown").is_err());
        assert_eq!(0x1000, session.machine().regs.pc);
        assert!(session.host().stdout().is_empty());
    }

    #[test]
    fn snapshot_info_and_load_commands_use_the_bounded_file_format() {
        let directory = std::env::temp_dir().join(format!("aemu-snapshot-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("console.aemusnap");
        let snapshot = CoreSnapshot::new(&console_test_machine(), &LinuxState::new(0x5000)).unwrap();
        std::fs::write(&path, snapshot.to_bytes().unwrap()).unwrap();

        assert_eq!(0, snapshot_command(&strings(&["info", path.to_str().unwrap()])).unwrap());
        assert_eq!(42, snapshot_command(&strings(&["load", path.to_str().unwrap()])).unwrap());
        assert!(snapshot_command(&strings(&["info"])).is_err());
        assert!(snapshot_command(&strings(&["bogus"])).is_err());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn rom_download_arguments_accept_url_hash_name_and_cache() {
        let options = parse_rom_download_args(&strings(&[
            "https://example.com/rom.zip",
            "--sha256",
            "ABCD",
            "--name",
            "custom.zip",
            "--cache-dir",
            "/tmp/aemu-test",
        ]))
        .unwrap();
        assert_eq!("https://example.com/rom.zip", options.request.url);
        assert_eq!(Some("ABCD"), options.request.sha256.as_deref());
        assert_eq!(Some("custom.zip"), options.request.file_name.as_deref());
        assert_eq!(PathBuf::from("/tmp/aemu-test"), options.cache_dir);
    }

    #[test]
    fn rom_download_arguments_accept_import_after_hashing() {
        let options = parse_rom_download_args(&strings(&[
            "https://example.com/rom.zip",
            "--sha256",
            "ABCD",
            "--import",
            "--images-dir",
            "/tmp/aemu-images",
        ]))
        .unwrap();
        assert!(options.import);
        assert_eq!(PathBuf::from("/tmp/aemu-images"), options.images_dir.unwrap());
    }

    #[test]
    fn rom_download_arguments_reject_missing_values_and_unknown_flags() {
        assert!(parse_rom_download_args(&strings(&["https://example.com/rom.zip", "--sha256"])).is_err());
        assert!(parse_rom_download_args(&strings(&["--unknown"])).is_err());
        assert!(parse_rom_download_args(&[]).is_err());
        assert!(parse_rom_download_args(&strings(&["https://example.com/rom.zip", "--images-dir"])).is_err());
    }

    #[test]
    fn import_arguments_accept_a_custom_images_directory_and_reject_unknown_flags() {
        let options = parse_import_options(&strings(&["--images-dir", "/tmp/custom-images", "--expand"])).unwrap();
        assert_eq!(PathBuf::from("/tmp/custom-images"), options.images_dir);
        assert!(options.expand_sparse);
        assert!(parse_import_options(&strings(&["--images-dir"])).is_err());
        assert!(parse_import_options(&strings(&["--unknown"])).is_err());
        assert!(parse_rom_download_args(&strings(&["https://example.com/rom.zip", "--expand"])).is_err());
    }
}
