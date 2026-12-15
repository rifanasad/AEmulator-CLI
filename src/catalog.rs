//! ROM catalog parsing and local search, compatible with AEmulator-Plus.
//!
//! Parsing and searching are pure: no HTTP or filesystem access happens here. Both the current JSON endpoint and the
//! legacy `rom.list` format preserve source order and turn damaged records into warnings instead of aborting the rest.

use crate::error::{bail, Result};
use serde_json::{Map, Value};
use url::Url;

pub const DEFAULT_CATALOG_URL: &str = "https://rom-submissions.and-rew-mc7291.workers.dev/api/roms";
pub const MAX_CATALOG_BYTES: usize = 1024 * 1024;
pub const MAX_CATALOG_ROMS: usize = 10_000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rom {
    pub variant: String,
    pub version_category: String,
    pub name: String,
    pub rom_version: String,
    pub device: String,
    pub submitted_by: String,
    pub download_url: Option<String>,
    pub file_size_bytes: Option<u64>,
    pub emulator_version: String,
    pub notes: String,
    pub android: String,
    pub skin: String,
    pub status: Option<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalog {
    pub roms: Vec<Rom>,
    pub warnings: Vec<String>,
}

impl Catalog {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CATALOG_BYTES {
            return bail(format!("ROM catalog exceeds the {MAX_CATALOG_BYTES}-byte limit"));
        }
        match bytes.iter().copied().find(|byte| !byte.is_ascii_whitespace()) {
            Some(b'{') => Self::parse_json(bytes),
            Some(b'<') => bail("ROM catalog returned an HTML page instead of JSON or rom.list"),
            _ => Self::parse_legacy(bytes),
        }
    }

    /// All space/tab-separated terms must match, case-insensitively. An empty query intentionally returns no entries.
    pub fn search(&self, query: &str) -> Vec<&Rom> {
        let terms: Vec<String> = query
            .split(|character| character == ' ' || character == '\t')
            .filter(|term| !term.is_empty())
            .map(str::to_lowercase)
            .collect();
        if terms.is_empty() {
            return Vec::new();
        }
        self.roms
            .iter()
            .filter(|rom| {
                let haystack = rom.haystack();
                terms.iter().all(|term| haystack.contains(term))
            })
            .collect()
    }

    fn parse_json(bytes: &[u8]) -> Result<Self> {
        let root: Value = serde_json::from_slice(bytes).map_err(|error| crate::Error::new(format!("invalid ROM catalog JSON: {error}")))?;
        let entries = root
            .get("roms")
            .and_then(Value::as_array)
            .ok_or_else(|| crate::Error::new("ROM catalog JSON has no roms array"))?;
        let mut catalog = Catalog::default();
        if entries.len() > MAX_CATALOG_ROMS {
            catalog
                .warnings
                .push(format!("ROM catalog was truncated to {MAX_CATALOG_ROMS} entries"));
        }
        for (index, entry) in entries.iter().take(MAX_CATALOG_ROMS).enumerate() {
            let Some(object) = entry.as_object() else {
                catalog.warnings.push(format!("ROM entry {} is not an object", index + 1));
                continue;
            };
            let mut rom = Rom {
                variant: text(object, "variant"),
                version_category: text(object, "version_category"),
                name: text(object, "name"),
                rom_version: text(object, "rom_version"),
                device: text(object, "device"),
                submitted_by: text(object, "submitted_by"),
                download_url: None,
                file_size_bytes: object.get("file_size_bytes").and_then(Value::as_u64),
                emulator_version: text(object, "emulator_version"),
                notes: text(object, "notes"),
                android: String::new(),
                skin: String::new(),
                status: None,
            };
            if rom.name.is_empty() || rom.device.is_empty() {
                catalog
                    .warnings
                    .push(format!("ROM entry {} has no name or device and was skipped", index + 1));
                continue;
            }
            let candidate = text(object, "download_url");
            if !candidate.is_empty() {
                match parse_http_url(&candidate) {
                    Ok(url) => rom.download_url = Some(url.to_string()),
                    Err(error) => catalog.warnings.push(format!("ROM '{}': {error}", rom.name)),
                }
            }
            catalog.roms.push(rom);
        }
        Ok(catalog)
    }

    fn parse_legacy(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes).map_err(|_| crate::Error::new("legacy rom.list is not UTF-8"))?;
        let mut catalog = Catalog::default();
        let mut lines = text.lines();
        let mut section = String::new();
        for index in 0..MAX_CATALOG_ROMS {
            let Some(line) = lines.next() else {
                return Ok(catalog);
            };
            let line = line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') {
                match parse_legacy_section(line) {
                    Some(name) => section = name,
                    None => catalog.warnings.push(format!("legacy section at line {} is malformed", index + 1)),
                }
                continue;
            }
            match parse_legacy_rom(line, &section) {
                Ok(rom) => catalog.roms.push(rom),
                Err(warning) => catalog.warnings.push(format!("legacy ROM at line {}: {warning}", index + 1)),
            }
        }
        if lines.next().is_some() {
            catalog
                .warnings
                .push(format!("legacy rom.list was truncated to {MAX_CATALOG_ROMS} lines"));
        }
        Ok(catalog)
    }
}

impl Rom {
    fn haystack(&self) -> String {
        [
            self.name.as_str(),
            self.rom_version.as_str(),
            self.emulator_version.as_str(),
            self.submitted_by.as_str(),
            self.notes.as_str(),
            self.device.as_str(),
            self.android.as_str(),
            self.skin.as_str(),
            self.variant.as_str(),
            self.version_category.as_str(),
        ]
        .join("\n")
        .to_lowercase()
    }
}

fn text(object: &Map<String, Value>, key: &str) -> String {
    object.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn parse_legacy_section(line: &str) -> Option<String> {
    let end = line.find(']')?;
    if end == 1 {
        return None;
    }
    Some(line[1..end].to_string())
}

fn parse_legacy_rom(line: &str, section: &str) -> std::result::Result<Rom, String> {
    let fields: Vec<&str> = line.splitn(6, ';').collect();
    if fields.len() != 6 || fields[0].is_empty() {
        return Err("expected Device;Android;Skin;Status;Comment;URL".to_string());
    }
    let status = fields[3].parse::<i32>().map_err(|_| "status is not an integer".to_string())?;
    if !(-1..=2).contains(&status) {
        return Err(format!("status {status} is outside -1..2"));
    }
    let device = fields[0].to_string();
    let mut rom = Rom {
        variant: section.to_string(),
        name: device.clone(),
        device,
        rom_version: fields[1].to_string(),
        notes: fields[4].to_string(),
        android: fields[1].to_string(),
        skin: fields[2].to_string(),
        status: Some(status),
        ..Rom::default()
    };
    match parse_http_url(fields[5]) {
        Ok(url) => rom.download_url = Some(url.to_string()),
        Err(error) => return Err(error.0),
    }
    Ok(rom)
}

/// Accept only an absolute HTTP(S) URL with a host and without user-info, matching the catalog's trust boundary.
pub fn parse_http_url(input: &str) -> Result<Url> {
    if input.is_empty() || input.len() > 8192 {
        return bail("download URL is empty or longer than 8192 characters");
    }
    let url = Url::parse(input).map_err(|error| crate::Error::new(format!("invalid download URL: {error}")))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return bail("download URL must use http or https");
    }
    if url.host_str().is_none() {
        return bail("download URL has no host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return bail("download URL must not contain user-info or a password");
    }
    Ok(url)
}
