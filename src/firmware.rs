//! Firmware import primitives: safe archive paths, partition naming, image detection and MD5 validation.
//! Extraction is disk-backed and staged atomically; an image is never marked bootable by these primitives alone.

use crate::error::{bail, Error, Result};
use md5::{Digest, Md5};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_FIRMWARE_FILE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub const MAX_FIRMWARE_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub const MAX_FIRMWARE_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Ext4,
    AndroidSparse,
    BootImage,
    Unknown,
}

impl ImageFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::AndroidSparse => "android-sparse",
            Self::BootImage => "android-boot",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionImage {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub format: ImageFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedFirmware {
    pub root: PathBuf,
    pub partitions: Vec<PartitionImage>,
    pub warnings: Vec<String>,
}

/// Reject absolute paths, backslashes, NULs, drive prefixes and every `..` segment before touching the filesystem.
pub fn normalize_archive_path(name: &str) -> Result<String> {
    if name.is_empty() || name.as_bytes().contains(&0) {
        return bail("archive entry has an empty name or contains NUL");
    }
    if name.starts_with('/') || name.contains('\\') || name.contains(':') {
        return bail(format!("archive entry has an unsafe path: {name}"));
    }
    let mut segments = Vec::new();
    for segment in name.split('/') {
        match segment {
            "" | "." => {}
            ".." => return bail(format!("archive entry escapes the extraction root: {name}")),
            _ => segments.push(segment),
        }
    }
    if segments.is_empty() {
        return bail(format!("archive entry has no usable path: {name}"));
    }
    Ok(segments.join("/"))
}

/// Return the normalized partition path, or `None` for images that are not guest firmware (userdata/blob metadata).
pub fn partition_for_name(name: &str) -> Option<String> {
    let basename = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    let mut name = basename.as_str();
    while let Some((prefix, rest)) = name.split_once('.') {
        if prefix.chars().all(|character| character.is_ascii_digit()) {
            name = rest;
        } else {
            break;
        }
    }
    for suffix in [".md5", ".signed", ".img", ".win", ".ext4"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            name = stripped;
        }
    }
    if let Some(stripped) = name.strip_suffix("_a").or_else(|| name.strip_suffix("_b")) {
        name = stripped;
    }
    match name {
        "userdata" | "cache" | "modem" | "vbmeta" | "dtbo" => None,
        "system" | "factoryfs" => Some("system".to_string()),
        "vendor" => Some("vendor".to_string()),
        "oem" => Some("oem".to_string()),
        "product" => Some("system/product".to_string()),
        "system_ext" => Some("system/system_ext".to_string()),
        "hidden" => Some("preload".to_string()),
        "boot" => Some("boot".to_string()),
        "recovery" => Some("recovery".to_string()),
        "odm" | "cust" | "carrier" => Some(name.to_string()),
        other if other.starts_with("my_") || other.starts_with("mi_") => Some(other.to_string()),
        _ => Some("system".to_string()),
    }
}

pub fn detect_image_format(path: &Path) -> Result<ImageFormat> {
    let mut file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(1084).read_to_end(&mut bytes)?;
    let count = bytes.len();
    if count >= 1082 && bytes[1080] == 0x53 && bytes[1081] == 0xEF {
        return Ok(ImageFormat::Ext4);
    }
    if count >= 8 && bytes[..4] == [0x3A, 0xFF, 0x26, 0xED] {
        return Ok(ImageFormat::AndroidSparse);
    }
    if count >= 8 && &bytes[..8] == b"ANDROID!" {
        return Ok(ImageFormat::BootImage);
    }
    Ok(ImageFormat::Unknown)
}

/// Validate a sidecar (`<md5>  image`) or an Odin trailer and return the archive plus its optional byte limit.
pub fn verify_md5_source(path: &Path) -> Result<(PathBuf, Option<u64>, Option<String>)> {
    if !path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().to_ascii_lowercase().ends_with(".md5"))
    {
        return Ok((path.to_path_buf(), None, None));
    }
    if has_tar_magic(path)? {
        let length = path.metadata()?.len();
        if length >= 32 {
            let mut trailer = [0u8; 32];
            let mut file = std::fs::File::open(path)?;
            std::io::Seek::seek(&mut file, std::io::SeekFrom::End(-32))?;
            file.read_exact(&mut trailer)?;
            if let Ok(expected) = std::str::from_utf8(&trailer) {
                if expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    let prefix = length - 32;
                    let actual = md5_file_prefix(path, prefix)?;
                    if actual.eq_ignore_ascii_case(expected) {
                        return Ok((path.to_path_buf(), Some(prefix), Some("MD5 trailer verified".to_string())));
                    }
                    return bail(format!(
                        "MD5 trailer mismatch in {}: computed {actual}, expected {expected}",
                        path.display()
                    ));
                }
            }
        }
        return Ok((
            path.to_path_buf(),
            None,
            Some("no valid MD5 trailer; treating the file as TAR".to_string()),
        ));
    }

    let mut sidecar_file = std::fs::File::open(path)?;
    let mut sidecar_bytes = Vec::new();
    sidecar_file.take(4097).read_to_end(&mut sidecar_bytes)?;
    if sidecar_bytes.len() > 4096 {
        return bail(format!("MD5 sidecar {} exceeds 4096 bytes", path.display()));
    }
    let sidecar = String::from_utf8(sidecar_bytes).map_err(|_| Error::new("MD5 sidecar is not UTF-8"))?;
    let mut fields = sidecar.split_whitespace();
    let expected = fields.next().unwrap_or("");
    if expected.len() != 32 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return bail(format!("{} is neither TAR nor a valid MD5 sidecar", path.display()));
    }
    let sidecar_name = path.file_name().unwrap().to_string_lossy();
    let sibling = path.with_file_name(&sidecar_name[..sidecar_name.len() - 4]);
    let archive = if sibling.exists() {
        sibling
    } else if let Some(name) = fields.next() {
        path.parent().unwrap_or_else(|| Path::new(".")).join(name)
    } else {
        return bail(format!("MD5 sidecar {} does not name an archive", path.display()));
    };
    if !archive.is_file() {
        return bail(format!("MD5 sidecar archive {} does not exist", archive.display()));
    }
    let actual = md5_file_prefix(&archive, archive.metadata()?.len())?;
    if !actual.eq_ignore_ascii_case(expected) {
        return bail(format!(
            "MD5 mismatch for {}: computed {actual}, expected {expected}",
            archive.display()
        ));
    }
    Ok((archive, None, Some("MD5 sidecar verified".to_string())))
}

fn has_tar_magic(path: &Path) -> Result<bool> {
    let mut file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(262).read_to_end(&mut bytes)?;
    Ok(bytes.len() >= 262 && &bytes[257..262] == b"ustar")
}

pub fn md5_file_prefix(path: &Path, limit: u64) -> Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Md5::new();
    let mut remaining = limit;
    let mut buffer = [0u8; 1024 * 1024];
    while remaining > 0 {
        let wanted = remaining.min(buffer.len() as u64) as usize;
        let count = file.read(&mut buffer[..wanted])?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        remaining -= count as u64;
    }
    Ok(hex_digest(hasher.finalize().as_slice()))
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 15) as usize] as char);
    }
    output
}

/// Import one raw IMG into a staged normalized layout. Other archive formats share this staging contract later.
pub fn import_img(source: &Path, images_dir: &Path) -> Result<ImportedFirmware> {
    let metadata = source.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_FIRMWARE_FILE_BYTES {
        return bail(format!(
            "raw IMG {} is empty, not a file, or exceeds the size limit",
            source.display()
        ));
    }
    let (staging, final_root) = staging_directory(images_dir)?;
    let result = import_img_to_staging(source, &staging);
    match result {
        Ok((partitions, warnings)) => {
            let outcome = (|| {
                write_image_json(&staging, &partitions, &warnings)?;
                std::fs::rename(&staging, &final_root)?;
                Ok(ImportedFirmware {
                    root: final_root,
                    partitions,
                    warnings,
                })
            })();
            if outcome.is_err() {
                let _ = std::fs::remove_dir_all(&staging);
            }
            outcome
        }
        Err(error) => {
            let _ = std::fs::remove_dir_all(&staging);
            Err(error)
        }
    }
}

fn import_img_to_staging(source: &Path, staging: &Path) -> Result<(Vec<PartitionImage>, Vec<String>)> {
    let source_name = source
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("system.img"))
        .to_string_lossy();
    let Some(partition) = partition_for_name(&source_name) else {
        return Ok((Vec::new(), vec![format!("{} is not guest firmware and was skipped", source_name)]));
    };
    let relative = format!("partitions/{partition}.img");
    let destination = staging.join(&relative);
    std::fs::create_dir_all(destination.parent().unwrap())?;
    let bytes = copy_bounded(source, &destination)?;
    let format = detect_image_format(&destination)?;
    let mut warnings = Vec::new();
    if format == ImageFormat::Unknown {
        warnings.push("image format is not ext4, Android sparse, or Android boot; stored without a bootability claim".to_string());
    }
    Ok((
        vec![PartitionImage {
            name: partition,
            path: relative,
            size: bytes,
            format,
        }],
        warnings,
    ))
}

fn copy_bounded(source: &Path, destination: &Path) -> Result<u64> {
    let mut input = std::fs::File::open(source)?;
    let mut output = std::fs::File::create(destination)?;
    let mut total = 0u64;
    let mut buffer = [0u8; 1024 * 1024];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            return Ok(total);
        }
        if total + count as u64 > MAX_FIRMWARE_FILE_BYTES {
            return bail("firmware file exceeds the 16-GiB limit");
        }
        output.write_all(&buffer[..count])?;
        total += count as u64;
    }
}

fn staging_directory(images_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(images_dir)?;
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let final_root = images_dir.join(format!("import-{nonce}-{}", std::process::id()));
    let staging = images_dir.join(format!(".import-{nonce}-{}.partial", std::process::id()));
    if staging.exists() || final_root.exists() {
        return bail("import staging directory already exists");
    }
    std::fs::create_dir(&staging)?;
    Ok((staging, final_root))
}

fn write_image_json(staging: &Path, partitions: &[PartitionImage], warnings: &[String]) -> Result<()> {
    let partitions: Vec<serde_json::Value> = partitions
        .iter()
        .map(|partition| {
            serde_json::json!({
                "name": partition.name,
                "path": partition.path,
                "size": partition.size,
                "format": partition.format.as_str(),
            })
        })
        .collect();
    let document = serde_json::json!({
        "schema": 1,
        "bootable": false,
        "partitions": partitions,
        "warnings": warnings,
    });
    std::fs::write(
        staging.join("image.json"),
        serde_json::to_vec_pretty(&document).map_err(|error| Error::new(error.to_string()))?,
    )?;
    Ok(())
}
