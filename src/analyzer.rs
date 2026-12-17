//! Bounded read-only firmware analysis for staged rootfs metadata.
//!
//! The analyzer never mutates staging and never decides that Android is bootable. It extracts a small additive
//! profile for `image.json` from already-collision-checked regular files; later boot decisions need explicit E7
//! evidence.

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Property files are configuration text, not guest data: 256 KiB is ample and bounds parser work.
pub const MAX_PROFILE_PROPERTY_FILE_BYTES: usize = 256 * 1024;
/// Android property stores are themselves bounded; keep the analyzer's in-memory map bounded too.
pub const MAX_PROFILE_PROPERTIES: usize = 1024;
const MAX_ANALYZER_WARNINGS: usize = 100;

const PROPERTY_SOURCES: [&str; 4] = ["default.prop", "etc/default.prop", "system/etc/prop.default", "system/build.prop"];

const ELF_PROBES_64: [&str; 6] = [
    "system/bin/app_process64",
    "system/bin/linker64",
    "system/lib64/libc.so",
    "system/lib64/libcutils.so",
    "system/bin/surfaceflinger",
    "system/bin/servicemanager",
];

const ELF_PROBES_32: [&str; 16] = [
    "system/bin/app_process",
    "system/bin/app_process32",
    "system/bin/linker",
    "system/bin/sh",
    "system/bin/servicemanager",
    "system/bin/surfaceflinger",
    "system/bin/toolbox",
    "system/bin/toybox",
    "system/lib/libc.so",
    "system/lib/libcutils.so",
    "system/lib/libdvm.so",
    "system/lib/libart.so",
    "init",
    "sbin/adbd",
    "system/bin/adbd",
    "system/bin/vold",
];

const EM_386: u16 = 3;
const EM_ARM: u16 = 40;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const ELF_HEADER_SIZE: usize = 20;

/// Ordered descriptive boot steps mirroring the E7 supervisor service chain. The E7 supervisor replaces the guest
/// init, so the plan starts at servicemanager rather than probing an init the emulator never runs. Each step lists
/// the staged rootfs paths it needs; presence is checked against the bounded staged regular-file list only, never
/// the host filesystem, and never decides that the image boots. A step is present only when every listed path
/// exists (AND semantics), so the 64-bit `zygote` path reports missing on a 32-bit-only image; that is descriptive
/// metadata, not a boot defect signal.
const BOOT_PLAN_STEPS: [(&str, &[&str]); 4] = [
    ("servicemanager", &["system/bin/servicemanager"]),
    ("surfaceflinger", &["system/bin/surfaceflinger"]),
    ("zygote", &["system/bin/app_process64"]),
    ("system_server", &["system/framework/services.jar"]),
];

/// Base runtime components an image needs before the E7 supervisor can start. Each component accepts any of its
/// staged alternatives (for example 32-bit or 64-bit paths), so presence is descriptive of the staged layout only.
const BOOT_READINESS_COMPONENTS: [(&str, &[&str]); 5] = [
    ("init", &["init", "sbin/init", "system/bin/init"]),
    ("linker", &["system/bin/linker64", "system/bin/linker"]),
    ("libc", &["system/lib64/libc.so", "system/lib/libc.so"]),
    ("zygote", &["system/bin/app_process64", "system/bin/app_process"]),
    (
        "framework",
        &["system/framework/framework.jar", "system/framework/framework-res.apk"],
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestArch {
    Arm,
    X86,
    X86_64,
    Unknown,
}

impl GuestArch {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Arm => "arm",
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareProfile {
    api: u32,
    release: String,
    abi: String,
    arch: GuestArch,
    has_build_prop: bool,
}

impl FirmwareProfile {
    pub const fn api(&self) -> u32 {
        self.api
    }

    pub fn release(&self) -> &str {
        &self.release
    }

    pub fn abi(&self) -> &str {
        &self.abi
    }

    pub const fn arch(&self) -> GuestArch {
        self.arch
    }

    pub const fn has_build_prop(&self) -> bool {
        self.has_build_prop
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "api": self.api,
            "release": self.release,
            "abi": self.abi,
            "arch": self.arch.as_str(),
            "has_build_prop": self.has_build_prop,
        })
    }
}

/// One ordered step of the descriptive boot plan. `required` lists the staged rootfs paths the step needs and
/// `present` records whether every one of them exists in the staged file list. This is descriptive metadata only;
/// it never mutates staging and never decides that the image boots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootStep {
    name: &'static str,
    required: &'static [&'static str],
    present: bool,
}

impl BootStep {
    pub const fn name(&self) -> &'static str {
        self.name
    }

    pub const fn required(&self) -> &'static [&'static str] {
        self.required
    }

    pub const fn present(&self) -> bool {
        self.present
    }
}

/// Descriptive boot plan for the E7 supervisor chain. Computed from the staged file list only; it never sets
/// `bootable` and never reads the host filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootPlan {
    steps: Vec<BootStep>,
}

impl BootPlan {
    fn from_files(available: &HashSet<&str>) -> Self {
        let steps = BOOT_PLAN_STEPS
            .iter()
            .copied()
            .map(|(name, required)| BootStep {
                name,
                required,
                present: required.iter().copied().all(|path| available.contains(path)),
            })
            .collect();
        Self { steps }
    }

    pub fn steps(&self) -> &[BootStep] {
        &self.steps
    }

    /// Names of the steps whose required files are absent from the staged image.
    pub fn missing(&self) -> Vec<&str> {
        self.steps.iter().filter(|step| !step.present).map(|step| step.name).collect()
    }

    /// True only when every boot step's required files are present. This is a completeness flag for the plan, not a
    /// bootability claim; `image.json` keeps `bootable: false` regardless.
    pub fn complete(&self) -> bool {
        self.steps.iter().all(|step| step.present)
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "steps": self.steps.iter().map(|step| serde_json::json!({
                "name": step.name,
                "required": step.required,
                "present": step.present,
            })).collect::<Vec<_>>(),
            "missing": self.missing(),
            "complete": self.complete(),
        })
    }
}

/// One base runtime component of the descriptive boot-readiness report. `present` is true when any staged
/// alternative exists, and `found` names the first matching alternative.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootReadinessComponent {
    name: &'static str,
    alternatives: &'static [&'static str],
    present: bool,
    found: Option<&'static str>,
}

impl BootReadinessComponent {
    pub const fn name(&self) -> &'static str {
        self.name
    }

    pub const fn alternatives(&self) -> &'static [&'static str] {
        self.alternatives
    }

    pub const fn present(&self) -> bool {
        self.present
    }

    pub const fn found(&self) -> Option<&'static str> {
        self.found
    }
}

/// Descriptive boot-readiness report for the staged rootfs. `ready` reports that every base runtime component was
/// found in the bounded staged file list; it never claims that Android boots and never flips `bootable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootReadiness {
    components: Vec<BootReadinessComponent>,
}

impl BootReadiness {
    fn from_files(available: &HashSet<&str>) -> Self {
        let components = BOOT_READINESS_COMPONENTS
            .iter()
            .map(|(name, alternatives)| {
                let found = alternatives.iter().copied().find(|path| available.contains(path));
                BootReadinessComponent {
                    name,
                    alternatives,
                    present: found.is_some(),
                    found,
                }
            })
            .collect();
        Self { components }
    }

    pub fn components(&self) -> &[BootReadinessComponent] {
        &self.components
    }

    /// Names of the base components whose alternatives are absent from the staged image.
    pub fn missing(&self) -> Vec<&'static str> {
        self.components
            .iter()
            .filter(|component| !component.present)
            .map(|component| component.name)
            .collect()
    }

    /// True only when every base component is present. This is a completeness flag, not a bootability claim.
    pub fn ready(&self) -> bool {
        self.components.iter().all(|component| component.present)
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "components": self.components.iter().map(|component| serde_json::json!({
                "name": component.name,
                "required": component.alternatives,
                "present": component.present,
                "found": component.found,
            })).collect::<Vec<_>>(),
            "missing": self.missing(),
            "ready": self.ready(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    profile: FirmwareProfile,
    boot_plan: BootPlan,
    readiness: BootReadiness,
    warnings: Vec<String>,
}

impl Analysis {
    pub const fn profile(&self) -> &FirmwareProfile {
        &self.profile
    }

    pub const fn boot_plan(&self) -> &BootPlan {
        &self.boot_plan
    }

    pub const fn readiness(&self) -> &BootReadiness {
        &self.readiness
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Analyzes only the bounded list of staged regular files. Symlinks are metadata and are deliberately absent from
/// this list, so an ELF probe can never follow a guest link to a host file.
pub fn analyze(root: &Path, file_paths: &[&str]) -> Analysis {
    let mut warnings = Vec::new();
    let mut omitted_warnings = 0usize;
    // The importer supplies normalized relative paths; the public helper also rejects absolute paths so `Path::join`
    // can never replace the staging root.
    let available: HashSet<&str> = file_paths.iter().copied().filter(|path| !path.starts_with('/')).collect();
    let has_build_prop = available.contains("system/build.prop");
    let mut merged = BTreeMap::new();
    for source in PROPERTY_SOURCES {
        if !available.contains(source) {
            continue;
        }
        match read_property_file(root, source, &mut warnings, &mut omitted_warnings) {
            Ok(Some(properties)) => {
                for (name, value) in properties {
                    // Match the reference analyzer: defaults are read first, while non-`ro.*` values from
                    // build.prop still win. This keeps the commonly duplicated Android identity props stable.
                    if name.starts_with("ro.") || !merged.contains_key(&name) {
                        merged.insert(name, value);
                    }
                }
            }
            Ok(None) => {}
            Err(message) => push_warning(&mut warnings, &mut omitted_warnings, message),
        }
    }
    let api = merged.get("ro.build.version.sdk").and_then(|value| value.parse::<u32>().ok());
    let release = merged.get("ro.build.version.release").cloned().unwrap_or_default();
    let abi = merged
        .get("ro.product.cpu.abi")
        .cloned()
        .unwrap_or_else(|| "armeabi-v7a".to_string());
    let arch = detect_arch(root, &available, &abi, &mut warnings, &mut omitted_warnings);
    if merged.contains_key("ro.build.version.sdk") && api.is_none() {
        push_warning(
            &mut warnings,
            &mut omitted_warnings,
            "firmware profile skipped a non-numeric API level".to_string(),
        );
    }
    let profile = FirmwareProfile {
        api: api.unwrap_or(0),
        release,
        abi,
        arch,
        has_build_prop,
    };
    let boot_plan = BootPlan::from_files(&available);
    let readiness = BootReadiness::from_files(&available);
    if omitted_warnings > 0 {
        warnings.push(format!("{omitted_warnings} additional firmware analyzer warnings omitted"));
    }
    Analysis {
        profile,
        boot_plan,
        readiness,
        warnings,
    }
}

fn push_warning(warnings: &mut Vec<String>, omitted: &mut usize, message: String) {
    if warnings.len() < MAX_ANALYZER_WARNINGS {
        warnings.push(message);
    } else {
        *omitted = omitted.saturating_add(1);
    }
}

fn read_property_file(
    root: &Path,
    relative: &str,
    warnings: &mut Vec<String>,
    omitted: &mut usize,
) -> std::result::Result<Option<BTreeMap<String, String>>, String> {
    let file = match File::open(root.join(relative)) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!("firmware profile could not read {relative}: {error}"));
        }
    };
    let mut bytes = Vec::new();
    if let Err(error) = file.take(MAX_PROFILE_PROPERTY_FILE_BYTES as u64 + 1).read_to_end(&mut bytes) {
        return Err(format!("firmware profile could not read {relative}: {error}"));
    }
    if bytes.len() > MAX_PROFILE_PROPERTY_FILE_BYTES {
        return Err(format!(
            "firmware profile skipped {relative} larger than {MAX_PROFILE_PROPERTY_FILE_BYTES} bytes"
        ));
    }
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => {
            push_warning(
                warnings,
                omitted,
                format!("firmware profile skipped non-UTF-8 property file {relative}"),
            );
            return Ok(None);
        }
    };
    Ok(Some(parse_properties(&text, relative, warnings, omitted)))
}

fn parse_properties(text: &str, relative: &str, warnings: &mut Vec<String>, omitted: &mut usize) -> BTreeMap<String, String> {
    let mut properties = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            push_warning(
                warnings,
                omitted,
                format!("firmware profile skipped a malformed line in {relative}"),
            );
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() || value.is_empty() || name.chars().any(char::is_control) || value.chars().any(char::is_control) {
            push_warning(
                warnings,
                omitted,
                format!("firmware profile skipped an invalid property in {relative}"),
            );
            continue;
        }
        if !properties.contains_key(name) && properties.len() >= MAX_PROFILE_PROPERTIES {
            push_warning(
                warnings,
                omitted,
                format!("firmware profile stopped after {MAX_PROFILE_PROPERTIES} properties in {relative}"),
            );
            break;
        }
        properties.entry(name.to_string()).or_insert_with(|| value.to_string());
    }
    properties
}

fn detect_arch(root: &Path, available: &HashSet<&str>, abi: &str, warnings: &mut Vec<String>, omitted: &mut usize) -> GuestArch {
    for probe in ELF_PROBES_64.into_iter().chain(ELF_PROBES_32) {
        if !available.contains(probe) {
            continue;
        }
        let mut header = [0u8; ELF_HEADER_SIZE];
        let mut file = match File::open(root.join(probe)) {
            Ok(file) => file,
            Err(error) => {
                push_warning(
                    warnings,
                    omitted,
                    format!("firmware profile could not read ELF probe {probe}: {error}"),
                );
                continue;
            }
        };
        if let Err(error) = file.read_exact(&mut header) {
            push_warning(
                warnings,
                omitted,
                format!("firmware profile skipped short ELF probe {probe}: {error}"),
            );
            continue;
        }
        if !header.starts_with(&[0x7f, b'E', b'L', b'F']) {
            continue;
        }
        let machine = u16::from_le_bytes([header[18], header[19]]);
        return match (header[4], machine) {
            (1, EM_386) => GuestArch::X86,
            (1, EM_ARM) => GuestArch::Arm,
            (2, EM_X86_64) => GuestArch::X86_64,
            (2, EM_AARCH64) => GuestArch::Arm,
            _ => GuestArch::Unknown,
        };
    }
    if abi.starts_with("x86_64") {
        GuestArch::X86_64
    } else if abi == "x86" {
        GuestArch::X86
    } else {
        GuestArch::Arm
    }
}

#[cfg(test)]
mod tests {
    use super::{analyze, parse_properties, BootPlan, BootReadiness, GuestArch, MAX_PROFILE_PROPERTY_FILE_BYTES};
    use std::fs;
    use std::path::PathBuf;

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("aemu-analyzer-{name}-{}", std::process::id()));
        fs::create_dir_all(root.join("system/bin")).unwrap();
        fs::create_dir_all(root.join("system/lib64")).unwrap();
        root
    }

    fn elf_header(class: u8, machine: u16) -> [u8; 20] {
        let mut header = [0u8; 20];
        header.copy_from_slice(&[0x7f, b'E', b'L', b'F', class, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0]);
        header[18..20].copy_from_slice(&machine.to_le_bytes());
        header
    }

    #[test]
    fn analyzer_extracts_profile_from_bounded_property_sources() {
        let root = temp_root("profile");
        fs::write(
            root.join("system/build.prop"),
            "# firmware\nro.build.version.sdk=25\nro.build.version.release=7.1.2\nro.product.cpu.abi=armeabi-v7a\n",
        )
        .unwrap();
        let elf32_arm = elf_header(1, 40);
        fs::write(root.join("system/bin/linker"), elf32_arm).unwrap();
        let analysis = analyze(&root, &["system/build.prop", "system/bin/linker"]);
        let profile = analysis.profile();
        assert_eq!(25, profile.api());
        assert_eq!("7.1.2", profile.release());
        assert_eq!("armeabi-v7a", profile.abi());
        assert_eq!(GuestArch::Arm, profile.arch());
        assert!(profile.has_build_prop());
        assert!(analysis.warnings().is_empty(), "{:?}", analysis.warnings());
        assert_eq!(
            serde_json::json!({
                "api": 25,
                "release": "7.1.2",
                "abi": "armeabi-v7a",
                "arch": "arm",
                "has_build_prop": true,
            }),
            profile.to_json()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn analyzer_uses_abi_fallback_and_ignores_missing_probes() {
        let root = temp_root("fallback");
        fs::write(
            root.join("system/build.prop"),
            "ro.build.version.sdk=30\nro.build.version.release=11\nro.product.cpu.abi=x86_64\n",
        )
        .unwrap();
        let analysis = analyze(&root, &["system/build.prop"]);
        let profile = analysis.profile();
        assert_eq!(30, profile.api());
        assert_eq!("x86_64", profile.abi());
        assert_eq!(GuestArch::X86_64, profile.arch());
        assert!(analysis.warnings().is_empty(), "{:?}", analysis.warnings());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn analyzer_reports_non_utf8_properties_and_invalid_api_without_failing() {
        let root = temp_root("invalid");
        fs::write(root.join("system/build.prop"), [0xff, 0xfe, b'=', b'1', b'\n']).unwrap();
        let analysis = analyze(&root, &["system/build.prop"]);
        let profile = analysis.profile();
        assert_eq!(0, profile.api());
        assert_eq!("", profile.release());
        assert_eq!("armeabi-v7a", profile.abi());
        assert_eq!(
            1,
            analysis
                .warnings()
                .iter()
                .filter(|warning| warning.contains("non-UTF-8 property file"))
                .count()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn analyzer_prefers_the_64_bit_probe_over_a_32_bit_probe() {
        let root = temp_root("dual-side");
        fs::write(root.join("system/build.prop"), b"ro.product.cpu.abi=armeabi-v7a\n").unwrap();
        fs::write(root.join("system/bin/linker64"), elf_header(2, 62)).unwrap();
        fs::write(root.join("system/bin/linker"), elf_header(1, 40)).unwrap();
        let analysis = analyze(&root, &["system/build.prop", "system/bin/linker64", "system/bin/linker"]);
        assert_eq!(GuestArch::X86_64, analysis.profile().arch());
        assert!(analysis.warnings().is_empty(), "{:?}", analysis.warnings());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn analyzer_reports_unknown_elf_machines_without_faking_arm() {
        let root = temp_root("unknown-machine");
        fs::write(root.join("system/bin/linker64"), elf_header(2, 8)).unwrap();
        let analysis = analyze(&root, &["system/bin/linker64"]);
        assert_eq!(GuestArch::Unknown, analysis.profile().arch());
        assert_eq!("armeabi-v7a", analysis.profile().abi());
        assert!(analysis.warnings().is_empty(), "{:?}", analysis.warnings());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn analyzer_skips_oversized_property_files_with_a_warning() {
        let root = temp_root("oversized-prop");
        let oversized = vec![b'x'; MAX_PROFILE_PROPERTY_FILE_BYTES + 1];
        fs::write(root.join("system/build.prop"), oversized).unwrap();
        let analysis = analyze(&root, &["system/build.prop"]);
        assert!(analysis.profile().has_build_prop());
        assert_eq!(0, analysis.profile().api());
        assert!(analysis
            .warnings()
            .iter()
            .any(|warning| warning.contains("larger than 262144 bytes")));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn boot_plan_marks_every_step_present_when_all_required_files_exist() {
        let available: std::collections::HashSet<&str> = [
            "system/bin/servicemanager",
            "system/bin/surfaceflinger",
            "system/bin/app_process64",
            "system/framework/services.jar",
        ]
        .into_iter()
        .collect();
        let plan = BootPlan::from_files(&available);
        assert!(plan.complete(), "every boot step has its required files");
        assert!(plan.missing().is_empty());
        assert_eq!(4, plan.steps().len());
        assert!(plan.steps().iter().all(|step| step.present()));
        let json = plan.to_json();
        assert_eq!(Some(true), json["complete"].as_bool());
        assert_eq!(4, json["steps"].as_array().map_or(0, Vec::len));
        assert_eq!(serde_json::json!([]), json["missing"]);
    }

    #[test]
    fn boot_plan_reports_missing_steps_in_order_without_claiming_bootability() {
        let available: std::collections::HashSet<&str> = ["system/bin/servicemanager"].into_iter().collect();
        let plan = BootPlan::from_files(&available);
        assert!(!plan.complete());
        assert_eq!(vec!["surfaceflinger", "zygote", "system_server"], plan.missing());
        let json = plan.to_json();
        assert_eq!(Some(false), json["complete"].as_bool());
        assert_eq!(serde_json::json!(["surfaceflinger", "zygote", "system_server"]), json["missing"]);
        assert_eq!(Some(true), json["steps"][0]["present"].as_bool());
        assert_eq!(Some(false), json["steps"][1]["present"].as_bool());
    }

    #[test]
    fn boot_readiness_reports_alternatives_and_missing_components() {
        let available: std::collections::HashSet<&str> = [
            "system/bin/linker",
            "system/lib/libc.so",
            "system/bin/app_process",
            "system/framework/framework.jar",
        ]
        .into_iter()
        .collect();
        let readiness = BootReadiness::from_files(&available);
        assert!(!readiness.ready(), "the init component is still missing");
        assert_eq!(vec!["init"], readiness.missing());
        let components = readiness.components();
        assert_eq!(5, components.len());
        assert!(!components[0].present());
        assert_eq!(None, components[0].found());
        assert!(components[1].present());
        assert_eq!(Some("system/bin/linker"), components[1].found());
        let json = readiness.to_json();
        assert_eq!(Some(false), json["ready"].as_bool());
        assert_eq!(serde_json::json!(["init"]), json["missing"]);
        assert_eq!(Some("system/lib/libc.so"), json["components"][2]["found"].as_str());
    }

    #[test]
    fn property_parser_is_line_bounded_and_deterministic() {
        let mut warnings = Vec::new();
        let mut omitted = 0usize;
        let properties = parse_properties(
            "# comment\n\nexport=ignored\nro.test=one\nro.test=two\nbad-line\nro.control=\u{7}\n",
            "system/build.prop",
            &mut warnings,
            &mut omitted,
        );
        assert_eq!(2, properties.len());
        assert_eq!(Some("one"), properties.get("ro.test").map(String::as_str));
        assert_eq!(Some("ignored"), properties.get("export").map(String::as_str));
        assert_eq!(2, warnings.len());
        assert_eq!(0, omitted);
    }
}
