//! CLI integration tests for `aemu supervisor`: the binary reads the init.rc subset, resolves each declared service
//! program under the root directory, runs the requested trigger with shared binder, property, and framebuffer
//! state, forwards guest stdout, reports the final framebuffer fingerprint, and fails closed on unsafe paths,
//! missing programs, or non-zero exit codes.

use std::path::{Path, PathBuf};

fn temporary_directory(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("aemu-supervisor-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn write_case(name: &str, init_rc: &str, programs: &[(&str, Vec<u8>)]) -> (PathBuf, PathBuf) {
    let directory = temporary_directory(name);
    let init_path = directory.join("init.rc");
    std::fs::write(&init_path, init_rc).unwrap();
    let root = directory.join("root");
    std::fs::create_dir_all(&root).unwrap();
    for (relative, bytes) in programs {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, bytes).unwrap();
    }
    (init_path, root)
}

/// One fixed ET_EXEC guest ELF skeleton: a single RWX PT_LOAD maps file bytes 0..0x3000 onto virtual
/// 0x1000..0x4000, so virtual address V lives at file offset V - 0x1000 and `program` runs at the entry virtual
/// 0x2000 (file offset 0x1000).
fn guest_elf(program: &[u32]) -> Vec<u8> {
    assert!(program.len() <= 0x400);
    let mut bytes = vec![0u8; 0x3000];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    bytes[18..20].copy_from_slice(&183u16.to_le_bytes()); // AArch64
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes()); // ELF version
    bytes[24..32].copy_from_slice(&0x2000u64.to_le_bytes()); // entry
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    bytes[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    bytes[68..72].copy_from_slice(&7u32.to_le_bytes()); // RWX
    bytes[80..88].copy_from_slice(&0x1000u64.to_le_bytes()); // p_vaddr
    bytes[88..96].copy_from_slice(&0x1000u64.to_le_bytes()); // p_paddr
    bytes[96..104].copy_from_slice(&0x3000u64.to_le_bytes()); // p_filesz
    bytes[104..112].copy_from_slice(&0x3000u64.to_le_bytes()); // p_memsz
    bytes[112..120].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
    for (index, word) in program.iter().enumerate() {
        bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// One hand-assembled guest ELF that writes `text` to fd 1 and exits with `code`: `movz x0, #1` (fd 1), `movz x1,
/// #0x3000` (buffer), `movz x2, #len` (count), `movz x8, #64` (write), `svc #0`, `movz x0, #code`, `movz x8, #93`
/// (exit), `svc #0`. `MOVZ xD, #imm16` is `0xD2800000 | Rd | (imm16 << 5)` and `SVC #0` is `0xD4000001`.
fn service_elf(text: &[u8], code: u32) -> Vec<u8> {
    assert!(text.len() <= 0x1000 && code < 0x10000);
    let program: [u32; 8] = [
        0xD2800020,                              // movz x0, #1 ; fd 1
        0xD2860001,                              // movz x1, #0x3000 ; text buffer
        0xD2800002 | ((text.len() as u32) << 5), // movz x2, #len ; write count
        0xD2800808,                              // movz x8, #64 ; write
        0xD4000001,                              // svc #0
        0xD2800000 | (code << 5),                // movz x0, #code ; exit status
        0xD2800BA8,                              // movz x8, #93 ; exit
        0xD4000001,                              // svc #0
    ];
    let mut bytes = guest_elf(&program);
    bytes[0x2000..0x2000 + text.len()].copy_from_slice(text);
    bytes
}

/// One hand-assembled guest ELF that opens `/dev/graphics/fb0` through openat and writes the four launcher-frame
/// bytes `{0xAB, 0xCD, 0xEF, 0x01}` at offset zero before exiting 0. The path lives at virtual 0x3020 and the frame
/// at virtual 0x3040: `movn x0, #99` (AT_FDCWD), `movz x1, #0x3020` (path), `movz x2, #2` (O_RDWR), `movz x3, #0`
/// (mode), `movz x8, #56` (openat), `svc #0`, `movz x1, #0x3040` (frame), `movz x2, #4` (count), `movz x8, #64`
/// (write), `svc #0`, `movz x0, #0` (exit status), `movz x8, #93` (exit), `svc #0`.
fn framebuffer_writer_elf() -> Vec<u8> {
    let program: [u32; 13] = [
        0x92800C60, // movn x0, #99 ; AT_FDCWD (-100)
        0xD2860401, // movz x1, #0x3020 ; path
        0xD2800042, // movz x2, #2 ; O_RDWR
        0xD2800003, // movz x3, #0 ; mode
        0xD2800708, // movz x8, #56 ; openat
        0xD4000001, // svc #0
        0xD2860801, // movz x1, #0x3040 ; frame bytes
        0xD2800082, // movz x2, #4 ; count
        0xD2800808, // movz x8, #64 ; write
        0xD4000001, // svc #0
        0xD2800000, // movz x0, #0 ; exit status
        0xD2800BA8, // movz x8, #93 ; exit
        0xD4000001, // svc #0
    ];
    let mut bytes = guest_elf(&program);
    bytes[0x2020..0x2032].copy_from_slice(b"/dev/graphics/fb0\0");
    bytes[0x2040..0x2044].copy_from_slice(&[0xAB, 0xCD, 0xEF, 0x01]);
    bytes
}

fn run_supervisor(init: &Path, root: &Path, options: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_aemu"))
        .arg("supervisor")
        .args(options)
        .arg(init)
        .arg(root)
        .output()
        .unwrap()
}

#[test]
fn supervisor_runs_the_trigger_and_prints_service_output() {
    let (init, root) = write_case(
        "run",
        "service greeter /system/bin/greeter\n\non boot\n\tstart greeter\n",
        &[("system/bin/greeter", service_elf(b"supervisor ok\n", 0))],
    );
    let output = run_supervisor(&init, &root, &["--trigger", "boot", "--max-steps", "10000", "--fb", "2x1"]);
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(b"supervisor ok\n", output.stdout.as_slice());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("service greeter exited 0"), "stderr: {stderr}");
    assert!(
        stderr.contains("aemu: framebuffer 2x1 rgb565 fnv1a64=4d25767f9dce13f5"),
        "stderr: {stderr}"
    );
}

#[test]
fn supervisor_reports_the_final_framebuffer_bytes_after_services_exit() {
    let (init, root) = write_case(
        "framebuffer",
        "service painter /system/bin/painter\n\non boot\n\tstart painter\n",
        &[("system/bin/painter", framebuffer_writer_elf())],
    );
    let output = run_supervisor(&init, &root, &["--fb", "2x1"]);
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("aemu: framebuffer 2x1 rgb565 fnv1a64=fbd613ec258af0cd"),
        "stderr: {stderr}"
    );
}

#[test]
fn supervisor_fails_closed_when_a_service_exits_nonzero() {
    let (init, root) = write_case(
        "exit",
        "service broken /system/bin/broken\n\non boot\n\tstart broken\n",
        &[("system/bin/broken", service_elf(b"partial\n", 7))],
    );
    let output = run_supervisor(&init, &root, &[]);
    assert_eq!(Some(1), output.status.code());
    assert_eq!(b"partial\n", output.stdout.as_slice(), "the service output is still reported");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("service broken exited 7"), "stderr: {stderr}");
    assert!(stderr.contains("services did not all exit zero"), "stderr: {stderr}");
}

#[test]
fn supervisor_rejects_service_program_paths_outside_the_root() {
    for (name, command, needle) in [
        ("parent", "/system/bin/../outside", "normalized without empty"),
        ("relative", "system/bin/hello", "must be an absolute path"),
    ] {
        let init_rc = format!("service escape {command}\n\non boot\n\tstart escape\n");
        let (init, root) = write_case(name, &init_rc, &[]);
        let output = run_supervisor(&init, &root, &[]);
        assert_eq!(Some(1), output.status.code(), "case {name}");
        assert!(output.stdout.is_empty(), "case {name}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(needle), "case {name}: {stderr}");
    }
}

#[test]
fn supervisor_reports_a_started_service_without_a_program() {
    let (init, root) = write_case("missing", "service ghost /system/bin/ghost\n\non boot\n\tstart ghost\n", &[]);
    let output = run_supervisor(&init, &root, &[]);
    assert_eq!(Some(1), output.status.code());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("service `ghost` has no program to start"), "stderr: {stderr}");
}

#[test]
fn supervisor_resolves_imported_init_rc_under_the_root() {
    let (init, root) = write_case(
        "import",
        "import /system/etc/init/extra.rc\n",
        &[("system/bin/greeter", service_elf(b"import ok\n", 0))],
    );
    let import_path = root.join("system/etc/init/extra.rc");
    std::fs::create_dir_all(import_path.parent().unwrap()).unwrap();
    std::fs::write(&import_path, "service greeter /system/bin/greeter\n\non boot\n\tstart greeter\n").unwrap();
    let output = run_supervisor(&init, &root, &[]);
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(b"import ok\n", output.stdout.as_slice());
}

type ImportCase = (&'static str, &'static str, &'static [(&'static str, &'static str)], &'static str);

#[test]
fn supervisor_fails_closed_on_missing_unsafe_or_cyclic_imports() {
    let cases: [ImportCase; 3] = [
        ("import-missing", "import /system/etc/init/missing.rc\n", &[], "missing.rc"),
        ("import-escape", "import /system/../escape.rc\n", &[], "normalized without empty"),
        (
            "import-cycle",
            "import /a.rc\n",
            &[("a.rc", "import /init.rc\n")],
            "repeats or cycles",
        ),
    ];
    for (name, init_rc, extra_files, needle) in cases {
        let (init, root) = write_case(name, init_rc, &[]);
        for (relative, contents) in extra_files {
            let path = root.join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, contents).unwrap();
        }
        let output = run_supervisor(&init, &root, &[]);
        assert_eq!(Some(1), output.status.code(), "case {name}");
        assert!(output.stdout.is_empty(), "case {name}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(needle), "case {name}: {stderr}");
    }
}
