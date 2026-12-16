//! Bounded updater-script symlink and file-mode analysis for firmware archives.
//!
//! Parsing is deliberately independent of the importer's staging code: it returns typed symlink and mode rules,
//! leaving path collisions, ext4 extraction, and host permission changes to `firmware.rs`.

use crate::error::{Error, Result};
use crate::firmware::{normalize_archive_path, MAX_FIRMWARE_ENTRIES};
use crate::symlink::{self, MAX_SYMLINK_TARGET_BYTES};
use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const MAX_UPDATER_WARNINGS: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeRule {
    pub path: String,
    pub mode: u32,
    pub recursive: bool,
}

#[derive(Debug, Default)]
pub struct ParsedScript {
    pub symlinks: BTreeMap<String, String>,
    pub modes: Vec<ModeRule>,
    pub warnings: Vec<String>,
    omitted_warnings: usize,
}

impl ParsedScript {
    fn push_warning(&mut self, message: String) {
        if self.warnings.len() < MAX_UPDATER_WARNINGS {
            self.warnings.push(message);
        } else {
            self.omitted_warnings = self.omitted_warnings.saturating_add(1);
        }
    }

    fn finish(mut self) -> Self {
        if self.omitted_warnings > 0 {
            self.warnings
                .push(format!("{} additional updater-script warnings omitted", self.omitted_warnings));
        }
        self
    }
}

#[derive(Clone, Copy)]
enum UpdaterKeyword {
    Symlink,
    SetPerm,
    SetPermRecursive,
    SetMetadata,
    SetMetadataRecursive,
}

fn is_updater_identifier(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_updater_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

fn updater_keyword_at(bytes: &[u8], index: usize) -> Option<(UpdaterKeyword, usize)> {
    let candidates = [
        ("set_perm_recursive", UpdaterKeyword::SetPermRecursive),
        ("set_metadata_recursive", UpdaterKeyword::SetMetadataRecursive),
        ("set_perm", UpdaterKeyword::SetPerm),
        ("set_metadata", UpdaterKeyword::SetMetadata),
        ("symlink", UpdaterKeyword::Symlink),
    ];
    for (name, keyword) in candidates {
        if bytes[index..].starts_with(name.as_bytes()) {
            let after = index + name.len();
            if (index == 0 || !is_updater_identifier(bytes[index - 1])) && (after == bytes.len() || !is_updater_identifier(bytes[after])) {
                return Some((keyword, after));
            }
        }
    }
    None
}

fn parse_updater_quoted(bytes: &[u8], cursor: &mut usize) -> Option<String> {
    if bytes.get(*cursor) != Some(&b'"') {
        return None;
    }
    *cursor += 1;
    let mut value = Vec::new();
    loop {
        let byte = *bytes.get(*cursor)?;
        *cursor += 1;
        if byte == b'"' {
            return String::from_utf8(value).ok();
        }
        if byte == b'\\' {
            let escaped = *bytes.get(*cursor)?;
            *cursor += 1;
            value.push(escaped);
        } else {
            value.push(byte);
        }
    }
}

fn parse_updater_bare(bytes: &[u8], cursor: &mut usize) -> Option<String> {
    let start = *cursor;
    while *cursor < bytes.len()
        && !matches!(bytes[*cursor], b',' | b')' | b';')
        && !is_updater_whitespace(bytes[*cursor])
        && bytes[*cursor] != b'#'
    {
        *cursor += 1;
    }
    String::from_utf8(bytes[start..*cursor].to_vec()).ok()
}

fn parse_updater_arguments(bytes: &[u8], cursor: &mut usize, quoted_only: bool) -> Option<Vec<String>> {
    if bytes.get(*cursor) != Some(&b'(') {
        return None;
    }
    *cursor += 1;
    let mut args = Vec::new();
    loop {
        loop {
            while *cursor < bytes.len() && is_updater_whitespace(bytes[*cursor]) {
                *cursor += 1;
            }
            if bytes.get(*cursor) == Some(&b'#') {
                while *cursor < bytes.len() && bytes[*cursor] != b'\n' {
                    *cursor += 1;
                }
            } else {
                break;
            }
        }
        match bytes.get(*cursor) {
            Some(b')') => {
                *cursor += 1;
                break;
            }
            Some(b'"') => {
                let value = parse_updater_quoted(bytes, cursor)?;
                if args.len() > MAX_FIRMWARE_ENTRIES {
                    return None;
                }
                args.push(value);
            }
            Some(b',') => *cursor += 1,
            Some(_) if !quoted_only => {
                let value = parse_updater_bare(bytes, cursor)?;
                if args.len() > MAX_FIRMWARE_ENTRIES {
                    return None;
                }
                args.push(value);
            }
            _ => return None,
        }
    }
    while *cursor < bytes.len() && is_updater_whitespace(bytes[*cursor]) {
        *cursor += 1;
    }
    if bytes.get(*cursor) == Some(&b';') {
        *cursor += 1;
    }
    Some(args)
}

fn skip_updater_statement(bytes: &[u8], cursor: &mut usize) {
    while *cursor < bytes.len() && bytes[*cursor] != b';' {
        *cursor += 1;
    }
    if *cursor < bytes.len() {
        *cursor += 1;
    }
}

fn truncate_warning_text(value: &str) -> String {
    let mut characters = value.chars();
    let fragment: String = characters.by_ref().take(120).collect();
    if characters.next().is_some() {
        format!("{fragment}...")
    } else {
        fragment
    }
}

fn normalize_symlink_path(link: &str) -> Result<String> {
    normalize_archive_path(link.trim_start_matches('/'))
}

fn parse_symlink_arguments(args: &[String], existing: usize, parsed: &mut ParsedScript) -> bool {
    if args.len() < 2 {
        return true;
    }
    let target = &args[0];
    let additional = args.len().saturating_sub(1);
    let existing = existing.saturating_add(parsed.symlinks.len());
    if existing.saturating_add(additional) > MAX_FIRMWARE_ENTRIES {
        parsed.push_warning(format!("updater-script contains more than {MAX_FIRMWARE_ENTRIES} symlinks"));
        return false;
    }
    for link in &args[1..] {
        let normalized_link = match normalize_symlink_path(link) {
            Ok(path) => path,
            Err(error) => {
                parsed.push_warning(format!(
                    "skipped updater-script symlink for an unsafe path ({}): {error}",
                    truncate_warning_text(link)
                ));
                continue;
            }
        };
        if normalized_link == "image.json" || normalized_link.starts_with("partitions/") {
            parsed.push_warning(format!(
                "skipped updater-script symlink for reserved firmware path {normalized_link}"
            ));
            continue;
        }
        let resolved_target = symlink::validate_target_for_link(&normalized_link, target, MAX_SYMLINK_TARGET_BYTES);
        if let Err(error) = resolved_target {
            parsed.push_warning(format!(
                "skipped updater-script symlink ({}) with an unsafe target ({}): {error}",
                truncate_warning_text(&normalized_link),
                truncate_warning_text(target)
            ));
            continue;
        }
        parsed.symlinks.insert(normalized_link, target.clone());
    }
    true
}

fn metadata_parts(args: &[String], recursive: bool) -> Option<(&String, &str)> {
    let key = if recursive { "fmode" } else { "mode" };
    let index = args.iter().position(|argument| argument == key)?;
    if index == 0 || index + 1 >= args.len() {
        return None;
    }
    Some((&args[0], &args[index + 1]))
}

fn parse_octal_mode(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
        return None;
    }
    let mode = u32::from_str_radix(text, 8).ok()?;
    if mode > 0o7777 {
        return None;
    }
    Some(mode)
}

fn add_mode_rules(existing_modes: usize, parsed: &mut ParsedScript, paths: &[String], mode_text: &str, recursive: bool) -> bool {
    let Some(mode) = parse_octal_mode(mode_text) else {
        parsed.push_warning(format!(
            "skipped updater-script mode rule with invalid mode ({})",
            truncate_warning_text(mode_text)
        ));
        return true;
    };
    for path in paths {
        let normalized_path = match normalize_archive_path(path.trim_start_matches('/')) {
            Ok(path) => path,
            Err(error) => {
                parsed.push_warning(format!(
                    "skipped updater-script mode rule for an unsafe path ({}): {error}",
                    truncate_warning_text(path)
                ));
                continue;
            }
        };
        if normalized_path == "image.json" || normalized_path.starts_with("partitions/") {
            parsed.push_warning(format!(
                "skipped updater-script mode rule for reserved firmware path {normalized_path}"
            ));
            continue;
        }
        if existing_modes.saturating_add(parsed.modes.len()) >= MAX_FIRMWARE_ENTRIES {
            parsed.push_warning(format!("updater-script contains more than {MAX_FIRMWARE_ENTRIES} mode rules"));
            return false;
        }
        parsed.modes.push(ModeRule {
            path: normalized_path,
            mode,
            recursive,
        });
    }
    true
}

fn parse_mode_arguments(keyword: UpdaterKeyword, args: &[String], existing_modes: usize, parsed: &mut ParsedScript) -> bool {
    match keyword {
        UpdaterKeyword::SetPerm => {
            if args.len() < 4 {
                return true;
            }
            add_mode_rules(existing_modes, parsed, &args[3..], &args[2], false)
        }
        UpdaterKeyword::SetPermRecursive => {
            if args.len() < 5 {
                return true;
            }
            add_mode_rules(existing_modes, parsed, &args[4..], &args[3], true)
        }
        UpdaterKeyword::SetMetadata | UpdaterKeyword::SetMetadataRecursive => {
            let recursive = matches!(keyword, UpdaterKeyword::SetMetadataRecursive);
            let Some((path, mode)) = metadata_parts(args, recursive) else {
                return true;
            };
            add_mode_rules(existing_modes, parsed, std::slice::from_ref(path), mode, recursive)
        }
        UpdaterKeyword::Symlink => true,
    }
}

/// Map an updater-script partition prefix onto the importer's normalized staging namespace.
///
/// `product/...`, for example, is staged as `system/product/...`, matching `archive_target` so mode rules do not
/// silently miss files only because of partition-layout mapping. `uid`, `gid`, `dmode`, capabilities and SELinux labels
/// remain outside this pass; directory modes are not materialized.
fn mapped_rule_path(path: &str) -> String {
    let (prefix, suffix) = path.split_once('/').unwrap_or((path, ""));
    let mapped = match prefix {
        "product" => "system/product",
        "system_ext" => "system/system_ext",
        _ => prefix,
    };
    if suffix.is_empty() {
        mapped.to_string()
    } else {
        format!("{mapped}/{suffix}")
    }
}

/// Apply updater-script modes to the bounded list of already-staged regular rootfs files.
///
/// The list, rather than a filesystem walk, is the traversal boundary: it is deterministic, already collision-checked,
/// and contains no symlinks because symlinks are metadata-only. A later rule wins by script order. All read bits are
/// enabled, execute bits are enabled for everyone iff the requested mode has any execute bit, existing write bits are
/// retained, and setuid/setgid/sticky bits are deliberately not materialized.
pub fn apply_modes(root: &Path, rules: &[ModeRule], files: &[&str]) -> Result<()> {
    if rules.is_empty() || files.is_empty() {
        return Ok(());
    }
    let exact: HashMap<String, usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| !rule.recursive)
        .map(|(index, rule)| (mapped_rule_path(&rule.path), index))
        .collect();
    let recursive: HashMap<String, usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| rule.recursive)
        .map(|(index, rule)| (mapped_rule_path(&rule.path), index))
        .collect();
    for &file in files {
        let mut selected = exact.get(file).copied();
        let mut prefix = String::new();
        for segment in file.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(segment);
            if let Some(&index) = recursive.get(prefix.as_str()) {
                selected = Some(match selected {
                    Some(existing) if existing > index => existing,
                    _ => index,
                });
            }
        }
        if let Some(index) = selected {
            apply_mode(root, file, &rules[index])?;
        }
    }
    Ok(())
}

fn apply_mode(root: &Path, relative: &str, rule: &ModeRule) -> Result<()> {
    let path = root.join(relative);
    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|error| Error::new(format!("updater-script mode could not inspect {relative}: {error}")))?;
    if !metadata.is_file() {
        return Ok(());
    }
    let permissions = metadata.permissions();
    let mut host_mode = 0o444 | (permissions.mode() & 0o222);
    if rule.mode & 0o111 != 0 {
        host_mode |= 0o111;
    }
    let mut permissions = permissions;
    permissions.set_mode(host_mode);
    std::fs::set_permissions(&path, permissions)
        .map_err(|error| Error::new(format!("updater-script mode could not be applied to {relative}: {error}")))
}

/// Parse all supported updater-script statements into deterministic guest-root symlink and mode rules.
///
/// `existing_symlinks` and `existing_modes` carry budgets from earlier script entries in the same archive.
pub fn parse_script(text: &str, existing_symlinks: usize, existing_modes: usize) -> ParsedScript {
    let mut parsed = ParsedScript::default();
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut inside_string = false;
    while index < bytes.len() {
        if inside_string {
            if bytes[index] == b'\\' {
                index = index.saturating_add(2);
                continue;
            }
            if bytes[index] == b'"' {
                inside_string = false;
            }
            index += 1;
            continue;
        }
        if bytes[index] == b'"' {
            inside_string = true;
            index += 1;
            continue;
        }
        if bytes[index] == b'#' {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        let Some((keyword, after_keyword)) = updater_keyword_at(bytes, index) else {
            index += 1;
            continue;
        };
        let mut cursor = after_keyword;
        while cursor < bytes.len() && is_updater_whitespace(bytes[cursor]) {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b'(' {
            parsed.push_warning("skipped a malformed updater-script statement".to_string());
            index = after_keyword;
            continue;
        }
        let mut statement_cursor = cursor;
        let quoted_only = matches!(keyword, UpdaterKeyword::Symlink);
        match parse_updater_arguments(bytes, &mut statement_cursor, quoted_only) {
            Some(args) => {
                let keep_parsing = match keyword {
                    UpdaterKeyword::Symlink => parse_symlink_arguments(&args, existing_symlinks, &mut parsed),
                    _ => parse_mode_arguments(keyword, &args, existing_modes, &mut parsed),
                };
                if !keep_parsing {
                    break;
                }
            }
            None => {
                parsed.push_warning("skipped a malformed updater-script statement".to_string());
                skip_updater_statement(bytes, &mut statement_cursor);
            }
        }
        index = statement_cursor;
    }
    parsed.finish()
}

#[cfg(test)]
mod tests {
    use super::{apply_modes, parse_script, ModeRule};
    use crate::firmware::MAX_FIRMWARE_ENTRIES;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn script_parser_extracts_symlinks_and_modes() {
        let parsed = parse_script(
            concat!(
                "symlink(\"/system/bin/mksh\", \"system/bin/sh\");\n",
                "set_perm(0, 0, 0755, \"/system/bin/tool\");\n",
                "set_perm_recursive(0, 0, 0755, 0644, \"/system/etc\");\n",
                "set_metadata(\"/system/build.prop\", \"mode\", 0644);\n",
                "set_metadata_recursive(\"/system/etc\", \"fmode\", 0600);\n",
            ),
            0,
            0,
        );
        assert_eq!(parsed.symlinks.get("system/bin/sh").map(String::as_str), Some("/system/bin/mksh"));
        assert_eq!(
            vec![
                ModeRule {
                    path: "system/bin/tool".to_string(),
                    mode: 0o755,
                    recursive: false,
                },
                ModeRule {
                    path: "system/etc".to_string(),
                    mode: 0o644,
                    recursive: true,
                },
                ModeRule {
                    path: "system/build.prop".to_string(),
                    mode: 0o644,
                    recursive: false,
                },
                ModeRule {
                    path: "system/etc".to_string(),
                    mode: 0o600,
                    recursive: true,
                },
            ],
            parsed.modes
        );
        assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
    }

    #[test]
    fn script_parser_rejects_invalid_mode_and_path() {
        let parsed = parse_script(
            concat!(
                "set_perm(0, 0, 0999, \"/system/bin/tool\");\n",
                "set_perm(0, 0, 0755, \"/system/../escape\");\n",
                "set_perm(0, 0, 0755, \"/system/bin/tool\", \"/system/bin/tool2\");\n",
                "set_metadata(\"/system/build.prop\", \"mode\", 0755);\n",
            ),
            0,
            0,
        );
        assert_eq!(3, parsed.modes.len());
        assert_eq!("system/bin/tool", parsed.modes[0].path);
        assert_eq!("system/bin/tool2", parsed.modes[1].path);
        assert_eq!("system/build.prop", parsed.modes[2].path);
        assert_eq!(2, parsed.warnings.len());
        assert!(parsed
            .warnings
            .iter()
            .all(|warning| warning.contains("skipped updater-script mode rule")));
    }

    #[test]
    fn script_parser_ignores_supported_keywords_inside_strings() {
        let parsed = parse_script(
            concat!(
                "ui_print(\"set_perm(0, 0, 0755, \\\"/system/bin/tool\\\")\");\n",
                "set_perm(0, 0, 0755, \"/system/bin/tool\");\n",
            ),
            0,
            0,
        );
        assert_eq!(1, parsed.modes.len());
        assert_eq!("system/bin/tool", parsed.modes[0].path);
        assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
    }

    #[test]
    fn script_parser_accepts_bare_octal_and_rejects_out_of_range_modes() {
        let parsed = parse_script(
            concat!(
                "set_perm(0, 0, 777, \"/system/bin/tool\");\n",
                "set_perm(0, 0, 010000, \"/system/bin/wide\");\n",
                "set_metadata_recursive(\"/system/etc\", \"fmode\", 700);\n",
            ),
            0,
            0,
        );
        assert_eq!(2, parsed.modes.len());
        assert_eq!(0o777, parsed.modes[0].mode);
        assert!(!parsed.modes[0].recursive);
        assert_eq!("system/etc", parsed.modes[1].path);
        assert_eq!(0o700, parsed.modes[1].mode);
        assert!(parsed.modes[1].recursive);
        assert_eq!(1, parsed.warnings.len());
        assert!(parsed.warnings[0].contains("invalid mode (010000)"));
    }

    #[test]
    fn script_parser_enforces_the_rule_budget() {
        let parsed = parse_script("set_perm(0, 0, 0755, \"/system/bin/tool\");\n", 0, MAX_FIRMWARE_ENTRIES);
        assert!(parsed.modes.is_empty());
        assert_eq!(1, parsed.warnings.len());
        assert!(parsed.warnings[0].contains("more than 100000 mode rules"));
    }

    #[test]
    fn modes_report_io_failures_without_following_host_symlinks() {
        let directory = std::env::temp_dir().join(format!("aemu-updater-failure-{}", std::process::id()));
        let root = directory.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("target"), b"data").unwrap();
        let mut permissions = std::fs::metadata(root.join("target")).unwrap().permissions();
        permissions.set_mode(0o100600);
        std::fs::set_permissions(root.join("target"), permissions).unwrap();
        std::os::unix::fs::symlink(root.join("target"), root.join("link")).unwrap();
        let link_rule = vec![ModeRule {
            path: "link".to_string(),
            mode: 0o755,
            recursive: false,
        }];
        apply_modes(&root, &link_rule, &["link"]).unwrap();
        assert!(root.join("link").symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(0o100600, std::fs::metadata(root.join("target")).unwrap().permissions().mode());
        let missing_rule = vec![ModeRule {
            path: "missing".to_string(),
            mode: 0o755,
            recursive: false,
        }];
        let error = apply_modes(&root, &missing_rule, &["missing"]).unwrap_err().to_string();
        assert!(error.contains("could not inspect missing"), "{error}");
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn script_parser_skips_reserved_and_missing_mode_targets() {
        let parsed = parse_script(
            concat!(
                "set_perm(0, 0, 0755, \"image.json\", \"partitions/system.img\", \"/system/bin/tool\");\n",
                "set_metadata_recursive(\"/system/missing\", \"fmode\", 0755);\n",
            ),
            0,
            0,
        );
        assert_eq!(2, parsed.modes.len());
        assert_eq!("system/bin/tool", parsed.modes[0].path);
        assert_eq!("system/missing", parsed.modes[1].path);
        assert_eq!(2, parsed.warnings.len());
        assert!(parsed.warnings.iter().all(|warning| warning.contains("reserved firmware path")));
    }

    #[test]
    fn modes_apply_read_execute_and_preserve_write_without_symlink_following() {
        let directory = std::env::temp_dir().join(format!("aemu-updater-modes-{}", std::process::id()));
        let root = directory.join("root");
        std::fs::create_dir_all(root.join("system/bin")).unwrap();
        std::fs::create_dir_all(root.join("system/etc/sub")).unwrap();
        for relative in ["system/bin/tool", "system/etc/config", "system/etc/sub/nested"] {
            std::fs::write(root.join(relative), b"data").unwrap();
            let mut permissions = std::fs::metadata(root.join(relative)).unwrap().permissions();
            permissions.set_mode(0o100600);
            std::fs::set_permissions(root.join(relative), permissions).unwrap();
        }
        let mut directory_permissions = std::fs::metadata(root.join("system/etc")).unwrap().permissions();
        directory_permissions.set_mode(0o040700);
        std::fs::set_permissions(root.join("system/etc"), directory_permissions).unwrap();
        let rules = vec![
            ModeRule {
                path: "system/bin/tool".to_string(),
                mode: 0o755,
                recursive: false,
            },
            ModeRule {
                path: "system/etc".to_string(),
                mode: 0o644,
                recursive: true,
            },
        ];
        apply_modes(&root, &rules, &["system/bin/tool", "system/etc/config", "system/etc/sub/nested"]).unwrap();
        assert_eq!(
            0o100755,
            std::fs::metadata(root.join("system/bin/tool")).unwrap().permissions().mode()
        );
        for relative in ["system/etc/config", "system/etc/sub/nested"] {
            let mode = std::fs::metadata(root.join(relative)).unwrap().permissions().mode();
            assert_eq!(0o100644, mode, "{relative}");
        }
        assert_eq!(0o040700, std::fs::metadata(root.join("system/etc")).unwrap().permissions().mode());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn modes_map_partition_layout_prefixes_to_staged_paths() {
        let directory = std::env::temp_dir().join(format!("aemu-updater-layout-{}", std::process::id()));
        let root = directory.join("root");
        std::fs::create_dir_all(root.join("system/product/app")).unwrap();
        std::fs::write(root.join("system/product/app/tool"), b"data").unwrap();
        let rules = vec![ModeRule {
            path: "product/app/tool".to_string(),
            mode: 0o755,
            recursive: false,
        }];
        apply_modes(&root, &rules, &["system/product/app/tool"]).unwrap();
        let mode = std::fs::metadata(root.join("system/product/app/tool"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(0o100755, mode);
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn modes_select_the_last_matching_rule_in_script_order() {
        let directory = std::env::temp_dir().join(format!("aemu-updater-order-{}", std::process::id()));
        let root = directory.join("root");
        std::fs::create_dir_all(root.join("system/bin")).unwrap();
        std::fs::write(root.join("system/bin/tool"), b"data").unwrap();
        let mut permissions = std::fs::metadata(root.join("system/bin/tool")).unwrap().permissions();
        permissions.set_mode(0o100600);
        std::fs::set_permissions(root.join("system/bin/tool"), permissions).unwrap();
        let rules = vec![
            ModeRule {
                path: "system/bin/tool".to_string(),
                mode: 0o755,
                recursive: false,
            },
            ModeRule {
                path: "system".to_string(),
                mode: 0o644,
                recursive: true,
            },
        ];
        apply_modes(&root, &rules, &["system/bin/tool"]).unwrap();
        let mode = std::fs::metadata(root.join("system/bin/tool")).unwrap().permissions().mode();
        assert_eq!(0o100644, mode);
        let _ = std::fs::remove_dir_all(directory);
    }
}
