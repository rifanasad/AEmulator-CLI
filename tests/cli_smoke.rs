//! End-to-end tests of the real binary: no emulator, no guest boot, just the CLI doing file work in milliseconds.
//!
//! The binary is found through Cargo's own `CARGO_BIN_EXE_aemu`, so these tests run the exact artifact CI ships.

use std::path::{Path, PathBuf};
use std::process::Command;

fn aemu() -> Command {
    Command::new(env!("CARGO_BIN_EXE_aemu"))
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("aemu-cli-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_image(dir: &Path, file: &str, id: &str, name: &str, api: i32, skin: &str) {
    let doc = serde_json::json!({
        "id": id, "name": name, "release": "4.4.4", "api": api, "brand": "Xiaomi",
        "model": "MI 2", "skin": skin, "buildId": "KOT49H", "sizeBytes": 2048,
        "settings": {"fbHz": 60, "touchHz": 60, "wifiSsid": "home"}
    });
    std::fs::write(dir.join(file), doc.to_string()).unwrap();
}

fn stdout(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn info_reports_the_host() {
    let text = stdout(aemu().arg("info"));
    assert!(text.contains("cores"), "{text}");
    assert!(text.contains("recommended"), "{text}");
    let json = stdout(aemu().args(["info", "--json"]));
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(parsed["cores"].as_u64().unwrap() >= 1);
}

#[test]
fn list_inspect_and_search_read_profiles() {
    let dir = scratch("library");
    write_image(&dir, "a.json", "abc123", "Xiaomi MI 2", 19, "MIUI 5");
    write_image(&dir, "b.json", "def456", "Nexus 5", 23, "AOSP");

    let list = stdout(aemu().arg("list").arg(&dir));
    assert!(list.contains("abc123") && list.contains("def456"), "{list}");
    assert!(list.contains("2 machine(s)"), "{list}");

    let inspect = stdout(aemu().args(["inspect", "abc123", "--dir"]).arg(&dir));
    assert!(inspect.contains("Android 4.4.4 (API 19) (Build KOT49H)"), "{inspect}");
    assert!(inspect.contains("MIUI 5"), "{inspect}");

    let search = stdout(aemu().arg("search").arg(&dir).arg("miui 4.4"));
    assert!(search.contains("abc123"), "{search}");
    assert!(!search.contains("def456"), "{search}");
    let nothing = stdout(aemu().arg("search").arg(&dir).arg("gingerbread"));
    assert!(nothing.contains("no machine matches"), "{nothing}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn props_cover_fractional_zones_and_old_guests() {
    let out = stdout(aemu().args([
        "props",
        "--zone",
        "Asia/Kolkata",
        "--language",
        "in",
        "--country",
        "ID",
        "--api",
        "30",
    ]));
    assert!(out.contains("persist.sys.timezone=Asia/Kolkata"), "{out}");
    assert!(out.contains("persist.sys.locale=in-ID"), "{out}");

    let fixed = stdout(aemu().args(["props", "--zone", "Etc/GMT-5", "--offset-minutes", "330"]));
    assert!(fixed.contains("persist.sys.timezone=GMT+05:30"), "{fixed}");

    let old = stdout(aemu().args(["props", "--api", "19", "--zone", "Asia/Jakarta"]));
    assert!(old.contains("persist.sys.language=en"), "{old}");
    assert!(old.contains("persist.sys.country=US"), "{old}");
    assert!(!old.contains("persist.sys.locale="), "{old}");

    let json = stdout(aemu().args(["props", "--json", "--skip-boot-animation", "--zone", "Asia/Jakarta"]));
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(Some("1"), parsed["debug.sf.nobootanimation"].as_str());
}

#[test]
fn profile_and_fast_boot_write_atomically_and_keep_unknown_keys() {
    let dir = scratch("write");
    write_image(&dir, "image.json", "abc123", "Xiaomi MI 2", 19, "MIUI 5");
    let path = dir.join("image.json");

    let dry = stdout(aemu().args(["profile", "eco"]).arg(&path));
    assert!(dry.contains("dry run"), "{dry}");
    let untouched: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(Some(60), untouched["settings"]["fbHz"].as_i64().map(|v| v as i32));

    let written = stdout(aemu().args(["profile", "eco", "--write"]).arg(&path));
    assert!(written.contains("written to"), "{written}");
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(Some(30), doc["settings"]["fbHz"].as_i64().map(|v| v as i32));
    assert_eq!(Some(true), doc["settings"]["skipBootAnimation"].as_bool());
    assert_eq!(Some("home"), doc["settings"]["wifiSsid"].as_str(), "unknown settings survive");
    assert_eq!(Some("MIUI 5"), doc["skin"].as_str(), "unrelated profile fields survive");

    let boot = stdout(aemu().args(["boot", "--write"]).arg(&path));
    assert!(boot.contains("JIT") || boot.contains("already"), "{boot}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn recommendation_is_battery_and_heat_aware() {
    let base = stdout(aemu().args(["recommend", "--mb", "12288", "--cores", "8"]));
    assert!(base.contains("turbo"), "{base}");
    let hot = stdout(aemu().args(["recommend", "--mb", "12288", "--cores", "8", "--thermal", "3"]));
    assert!(hot.contains("eco"), "{hot}");
    let battery = stdout(aemu().args([
        "recommend",
        "--mb",
        "12288",
        "--cores",
        "8",
        "--battery",
        "12",
        "--charging",
        "false",
    ]));
    assert!(battery.contains("eco"), "{battery}");
}

#[test]
fn a_headless_session_runs_and_answers_the_monitor() {
    let dir = scratch("session");
    let socket = dir.join("session.sock");
    let monitor = format!("unix:{}", socket.display());
    let child = aemu()
        .args(["headless", "--name", "ci", "--size", "64x48", "--seconds", "8", "--monitor"])
        .arg(&monitor)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let mut status = String::new();
    for _ in 0..100 {
        match aemu().arg("ctl").arg(&monitor).arg("status").output() {
            Ok(out) if out.status.success() => {
                status = String::from_utf8(out.stdout).unwrap();
                break;
            }
            _ => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
    assert!(status.contains("ci [pattern] running 64x48"), "status was {status:?}");
    let paused = stdout(aemu().arg("ctl").arg(&monitor).arg("pause"));
    assert!(paused.contains("paused"), "{paused}");
    let resumed = stdout(aemu().arg("ctl").arg(&monitor).arg("resume"));
    assert!(resumed.contains("running"), "{resumed}");
    let screenshot_path = dir.join("shot.ppm");
    let shot = stdout(
        aemu()
            .arg("ctl")
            .arg(&monitor)
            .arg(format!("screenshot {}", screenshot_path.display())),
    );
    assert!(shot.contains("saved"), "{shot}");
    assert!(screenshot_path.exists());

    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "session failed: {}", String::from_utf8_lossy(&out.stderr));
    let log = String::from_utf8(out.stdout).unwrap();
    assert!(log.contains("session ended: stopped"), "{log}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_invalid_profile_is_an_explained_error() {
    let dir = scratch("errors");
    write_image(&dir, "image.json", "abc123", "Xiaomi MI 2", 19, "MIUI 5");
    let output = aemu().args(["profile", "nonsense"]).arg(dir.join("image.json")).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown profile"));
    std::fs::remove_dir_all(&dir).unwrap();
}
