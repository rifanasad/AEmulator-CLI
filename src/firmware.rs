//! Firmware import primitives: safe archive paths, partition naming, image detection and MD5 validation.
//! Extraction is disk-backed and staged atomically; an image is never marked bootable by these primitives alone.

use crate::error::{bail, Error, Result};
use crate::ext4::{extract_ext4_image, Ext4ExtractLimits};
use md5::{Digest, Md5};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_FIRMWARE_FILE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub const MAX_FIRMWARE_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub const MAX_FIRMWARE_ENTRIES: usize = 100_000;
pub const MAX_FIRMWARE_WARNINGS: usize = 100;
pub const MAX_FIRMWARE_LINK_BYTES: u64 = 4096;
pub const MAX_FIRMWARE_UPDATER_SCRIPT_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_FIRMWARE_UPDATER_SCRIPT_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

const UPDATER_SCRIPT_PATH: &str = "META-INF/com/google/android/updater-script";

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
pub struct ImportedFile {
    pub path: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedSymlink {
    pub path: String,
    pub target: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportOptions {
    pub expand_sparse: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedFirmware {
    pub root: PathBuf,
    pub files: Vec<ImportedFile>,
    pub symlinks: Vec<ImportedSymlink>,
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

fn validate_symlink_target(target: &str) -> Result<()> {
    let target_len = u64::try_from(target.len()).unwrap_or(u64::MAX);
    if target.is_empty() || target_len > MAX_FIRMWARE_LINK_BYTES {
        return bail("firmware symlink target is empty or exceeds 4096 bytes");
    }
    if target.as_bytes().contains(&0) || target.contains('\\') || target.bytes().any(|byte| byte < 0x20) {
        return bail("firmware symlink target contains an unsafe control character");
    }
    Ok(())
}

fn normalize_symlink_path(link: &str) -> Result<String> {
    normalize_archive_path(link.trim_start_matches('/'))
}

fn resolve_symlink_target(link: &str, target: &str) -> Result<String> {
    let parent = link.rsplit_once('/').map_or("", |(parent, _)| parent);
    let base: Cow<'_, str> = if let Some(stripped) = target.strip_prefix('/') {
        Cow::Borrowed(stripped)
    } else if parent.is_empty() {
        Cow::Borrowed(target)
    } else {
        Cow::Owned(format!("{parent}/{target}"))
    };
    let mut resolved: Vec<&str> = Vec::new();
    for segment in base.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if resolved.pop().is_none() {
                    return bail("firmware symlink target escapes the guest root");
                }
            }
            segment => resolved.push(segment),
        }
    }
    if resolved.is_empty() {
        return bail("firmware symlink target has no usable path");
    }
    Ok(resolved.join("/"))
}

fn validate_archive_symlink(link: &str, target: &str) -> Result<()> {
    let link = normalize_symlink_path(link)?;
    validate_symlink_target(target)?;
    resolve_symlink_target(&link, target)?;
    Ok(())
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
    let file = std::fs::File::open(path)?;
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

pub const ANDROID_SPARSE_MAGIC: u32 = 0xED26_FF3A;

fn u16_from_le(bytes: [u8; 2]) -> u16 {
    u16::from_le_bytes(bytes)
}

fn u32_from_le(bytes: [u8; 4]) -> u32 {
    u32::from_le_bytes(bytes)
}
const ANDROID_SPARSE_HEADER_SIZE: u64 = 28;
const ANDROID_SPARSE_CHUNK_HEADER_SIZE: u16 = 12;
const ANDROID_SPARSE_RAW: u16 = 0xCAC1;
const ANDROID_SPARSE_FILL: u16 = 0xCAC2;
const ANDROID_SPARSE_DONT_CARE: u16 = 0xCAC3;
const ANDROID_SPARSE_CRC32: u16 = 0xCAC4;
const ANDROID_SPARSE_MAX_BLOCK_SIZE: u32 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AndroidSparseSummary {
    pub block_size: u32,
    pub total_blocks: u32,
    pub total_chunks: u32,
    pub expanded_bytes: u64,
}

/// Validate an Android sparse image structure and the fact that every declared chunk fits inside the file, without
/// producing the expanded image. Expansion is deliberately separate so a multi-gigabyte ROM cannot exhaust disk here.
pub fn validate_android_sparse(path: &Path) -> Result<AndroidSparseSummary> {
    let file_length = path.metadata()?.len();
    if file_length < ANDROID_SPARSE_HEADER_SIZE {
        return bail("Android sparse image is shorter than its fixed header");
    }
    let mut file = std::fs::File::open(path)?;
    let mut header = [0u8; ANDROID_SPARSE_HEADER_SIZE as usize];
    file.read_exact(&mut header)?;
    let magic = u32_from_le(header[0..4].try_into().expect("four-byte magic"));
    let major = u16_from_le(header[4..6].try_into().expect("two-byte major"));
    let header_size = u32::from(u16_from_le(header[8..10].try_into().expect("two-byte header size")));
    let chunk_header_size = u32::from(u16_from_le(header[10..12].try_into().expect("two-byte chunk header size")));
    let block_size = u32_from_le(header[12..16].try_into().expect("four-byte block size"));
    let total_blocks = u32_from_le(header[16..20].try_into().expect("four-byte block count"));
    let total_chunks = u32_from_le(header[20..24].try_into().expect("four-byte chunk count"));
    if magic != ANDROID_SPARSE_MAGIC || major != 1 {
        return bail("Android sparse magic or major version is unsupported");
    }
    if total_blocks == 0 {
        return bail("Android sparse image contains no blocks");
    }
    if u64::from(header_size) < ANDROID_SPARSE_HEADER_SIZE || chunk_header_size < ANDROID_SPARSE_CHUNK_HEADER_SIZE as u32 {
        return bail("Android sparse header sizes are too small");
    }
    if u64::from(header_size) > file_length {
        return bail("Android sparse header exceeds the file");
    }
    if block_size == 0 || block_size % 4 != 0 || block_size > ANDROID_SPARSE_MAX_BLOCK_SIZE {
        return bail("Android sparse block size is zero, unaligned, or too large");
    }
    let expanded = (total_blocks as u128) * (block_size as u128);
    if expanded > MAX_FIRMWARE_FILE_BYTES as u128 {
        return bail("Android sparse image expands beyond the firmware size limit");
    }
    if u64::from(total_chunks) > file_length / u64::from(chunk_header_size) {
        return bail("Android sparse chunk count exceeds what the file can hold");
    }

    let mut cursor = u64::from(header_size);
    let mut declared_blocks = 0u64;
    for index in 0..total_chunks {
        let chunk_header_end = cursor
            .checked_add(u64::from(chunk_header_size))
            .ok_or_else(|| Error::new("Android sparse chunk header offset wraps around"))?;
        if chunk_header_end > file_length {
            return bail(format!("Android sparse chunk {index} header extends beyond the file"));
        }
        file.seek(std::io::SeekFrom::Start(cursor))?;
        let mut chunk_header = [0u8; ANDROID_SPARSE_CHUNK_HEADER_SIZE as usize];
        file.read_exact(&mut chunk_header)?;
        cursor = chunk_header_end;
        let chunk_type = u16_from_le(chunk_header[0..2].try_into().expect("two-byte chunk type"));
        let chunk_blocks = u32_from_le(chunk_header[4..8].try_into().expect("four-byte chunk block count"));
        let total_chunk_bytes = u32_from_le(chunk_header[8..12].try_into().expect("four-byte chunk byte count"));
        if total_chunk_bytes < chunk_header_size || u64::from(total_chunk_bytes) % 4 != 0 {
            return bail(format!("Android sparse chunk {index} has an invalid total size"));
        }
        let data_bytes = u64::from(total_chunk_bytes - chunk_header_size);
        let advances_blocks = match chunk_type {
            ANDROID_SPARSE_RAW => {
                let expected = u64::from(chunk_blocks) * u64::from(block_size);
                if data_bytes != expected {
                    return bail(format!("Android sparse chunk {index} RAW size does not match its block count"));
                }
                true
            }
            ANDROID_SPARSE_FILL => {
                if data_bytes != 4 {
                    return bail(format!("Android sparse chunk {index} FILL payload must be exactly four bytes"));
                }
                true
            }
            ANDROID_SPARSE_DONT_CARE => {
                if data_bytes != 0 {
                    return bail(format!("Android sparse chunk {index} DONT_CARE must carry no payload"));
                }
                true
            }
            ANDROID_SPARSE_CRC32 => {
                // CRC32 chunks carry a checksum in four bytes; they do not expand into output blocks.
                if data_bytes != 4 {
                    return bail(format!("Android sparse chunk {index} CRC32 payload must be exactly four bytes"));
                }
                false
            }
            _ => return bail(format!("Android sparse chunk type {chunk_type:#x} is unsupported")),
        };
        if advances_blocks {
            declared_blocks += u64::from(chunk_blocks);
            if declared_blocks > u64::from(total_blocks) {
                return bail("Android sparse chunk block counts exceed the image total");
            }
        }
        let data_end = cursor
            .checked_add(data_bytes)
            .ok_or_else(|| Error::new("Android sparse data offset wraps around"))?;
        if data_end > file_length {
            return bail(format!("Android sparse chunk {index} data extends beyond the file"));
        }
        cursor = data_end;
    }
    if declared_blocks != u64::from(total_blocks) {
        return bail("Android sparse chunk blocks do not sum to the image total");
    }
    Ok(AndroidSparseSummary {
        block_size,
        total_blocks,
        total_chunks,
        expanded_bytes: expanded as u64,
    })
}

/// Expand a structurally valid Android sparse image into a dense raw image. CRC32 chunks are skipped, FILL and
/// DONT_CARE chunks are materialized, and the destination is removed if any declared chunk is truncated or wrong.
pub fn expand_android_sparse(source: &Path, destination: &Path) -> Result<AndroidSparseSummary> {
    if source == destination {
        return bail("Android sparse destination must differ from its source");
    }
    let summary = match validate_android_sparse(source) {
        Ok(summary) => summary,
        Err(error) => {
            let _ = std::fs::remove_file(destination);
            return Err(error);
        }
    };
    let file_length = source.metadata()?.len();
    let mut file = std::fs::File::open(source)?;
    let mut header = [0u8; ANDROID_SPARSE_HEADER_SIZE as usize];
    file.read_exact(&mut header)?;
    let header_size = u64::from(u32::from(u16_from_le(header[8..10].try_into().expect("two-byte header size"))));
    let chunk_header_size = u32::from(u16_from_le(header[10..12].try_into().expect("two-byte chunk header size")));
    let known_chunk_header_size = ANDROID_SPARSE_CHUNK_HEADER_SIZE as u32;

    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut output = std::fs::File::create(destination)?;
    let mut written = 0u64;
    let result = (|| {
        let mut cursor = header_size;
        for index in 0..summary.total_chunks {
            let chunk_header_end = cursor
                .checked_add(u64::from(chunk_header_size))
                .ok_or_else(|| Error::new("Android sparse chunk header offset wraps around"))?;
            if chunk_header_end > file_length {
                return bail(format!("Android sparse chunk {index} header extends beyond the file"));
            }
            file.seek(io::SeekFrom::Start(cursor))?;
            let mut chunk_header = [0u8; ANDROID_SPARSE_CHUNK_HEADER_SIZE as usize];
            file.read_exact(&mut chunk_header)?;
            if chunk_header_size > known_chunk_header_size {
                skip_bytes(&file, u64::from(chunk_header_size - known_chunk_header_size))?;
            }
            cursor = chunk_header_end;
            let chunk_type = u16_from_le(chunk_header[0..2].try_into().expect("two-byte chunk type"));
            let chunk_blocks = u32_from_le(chunk_header[4..8].try_into().expect("four-byte chunk block count"));
            let total_chunk_bytes = u32_from_le(chunk_header[8..12].try_into().expect("four-byte chunk byte count"));
            let chunk_output_bytes = u64::from(chunk_blocks) * u64::from(summary.block_size);
            let data_end = cursor
                .checked_add(u64::from(total_chunk_bytes - chunk_header_size))
                .ok_or_else(|| Error::new("Android sparse data offset wraps around"))?;
            if data_end > file_length {
                return bail(format!("Android sparse chunk {index} data extends beyond the file"));
            }
            match chunk_type {
                ANDROID_SPARSE_RAW => {
                    let mut chunk_reader = (&file).take(u64::from(total_chunk_bytes - chunk_header_size));
                    copy_exact(&mut chunk_reader, &mut output, chunk_output_bytes)?;
                    if chunk_reader.limit() != 0 {
                        return bail(format!("Android sparse chunk {index} RAW data is truncated"));
                    }
                    written += chunk_output_bytes;
                }
                ANDROID_SPARSE_FILL => {
                    let mut fill = [0u8; 4];
                    file.read_exact(&mut fill)?;
                    write_pattern(&mut output, &fill, chunk_output_bytes)?;
                    skip_bytes(&file, u64::from(total_chunk_bytes - chunk_header_size - 4))?;
                    written += chunk_output_bytes;
                }
                ANDROID_SPARSE_DONT_CARE => {
                    write_pattern(&mut output, &[0u8; 1], chunk_output_bytes)?;
                    written += chunk_output_bytes;
                }
                ANDROID_SPARSE_CRC32 => skip_bytes(&file, u64::from(total_chunk_bytes - chunk_header_size))?,
                _ => return bail(format!("Android sparse chunk type {chunk_type:#x} is unsupported")),
            }
            cursor = data_end;
        }
        if written != summary.expanded_bytes {
            return bail("Android sparse expansion produced the wrong byte count");
        }
        output.sync_all()?;
        Ok(())
    })();
    drop(output);
    if result.is_err() {
        let _ = std::fs::remove_file(destination);
    }
    result.map(|()| summary)
}

fn copy_exact(source: &mut impl Read, destination: &mut impl Write, length: u64) -> Result<()> {
    let mut remaining = length;
    let mut buffer = [0u8; 1024 * 1024];
    while remaining > 0 {
        let wanted = remaining.min(buffer.len() as u64) as usize;
        let count = source.read(&mut buffer[..wanted])?;
        if count == 0 {
            return bail("Android sparse RAW chunk ended early");
        }
        destination.write_all(&buffer[..count])?;
        remaining -= count as u64;
    }
    Ok(())
}

fn write_pattern(output: &mut impl Write, pattern: &[u8], length: u64) -> Result<()> {
    let mut unit = vec![0u8; 64 * 1024];
    if pattern.is_empty() {
        return bail("Android sparse FILL pattern is empty");
    }
    for chunk in unit.chunks_exact_mut(pattern.len()) {
        chunk.copy_from_slice(pattern);
    }
    let mut remaining = length;
    while remaining > 0 {
        let wanted = remaining.min(unit.len() as u64) as usize;
        output.write_all(&unit[..wanted])?;
        remaining -= wanted as u64;
    }
    Ok(())
}

fn skip_bytes(source: impl Read, length: u64) -> Result<()> {
    if length == 0 {
        return Ok(());
    }
    let mut reader = source.take(length);
    io::copy(&mut reader, &mut io::sink())?;
    if reader.limit() != 0 {
        return bail("Android sparse data is truncated while skipping a chunk");
    }
    Ok(())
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

    let sidecar_file = std::fs::File::open(path)?;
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
    let file = std::fs::File::open(path)?;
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
    import_img_with_options(source, images_dir, ImportOptions::default())
}

pub fn import_img_with_options(source: &Path, images_dir: &Path, options: ImportOptions) -> Result<ImportedFirmware> {
    let metadata = source.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_FIRMWARE_FILE_BYTES {
        return bail(format!(
            "raw IMG {} is empty, not a file, or exceeds the size limit",
            source.display()
        ));
    }
    let (staging, final_root) = staging_directory(images_dir)?;
    let result = import_img_to_staging(source, &staging, options.expand_sparse);
    finish_staging(&staging, &final_root, result)
}

fn import_img_to_staging(source: &Path, staging: &Path, expand_sparse: bool) -> Result<StagedImport> {
    let source_name = source
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("system.img"))
        .to_string_lossy();
    let Some(partition_name) = partition_for_name(&source_name) else {
        let mut staged = StagedImport::empty();
        staged.push_warning(format!("{} is not guest firmware and was skipped", source_name));
        return Ok(staged);
    };
    let relative = format!("partitions/{partition_name}.img");
    let destination = staging.join(&relative);
    std::fs::create_dir_all(destination.parent().unwrap())?;
    let bytes = copy_bounded(source, &destination)?;
    let mut staged_bytes = bytes;
    let format = detect_image_format(&destination)?;
    let sparse_summary = if format == ImageFormat::AndroidSparse {
        Some(validate_android_sparse(&destination)?)
    } else {
        None
    };
    let (bytes, format) = if expand_sparse && format == ImageFormat::AndroidSparse {
        let projected = sparse_summary.map_or(0, |summary| summary.expanded_bytes);
        let peak = staged_bytes
            .checked_add(projected)
            .ok_or_else(|| Error::new("firmware staged byte count overflows"))?;
        if projected > MAX_FIRMWARE_TOTAL_BYTES || peak > MAX_FIRMWARE_TOTAL_BYTES {
            return bail("expanded firmware partition exceeds the 16-GiB limit");
        }
        let expanded = destination.with_extension("expanded.img");
        expand_android_sparse(&destination, &expanded)?;
        std::fs::remove_file(&destination)?;
        std::fs::rename(&expanded, &destination)?;
        let size = destination.metadata()?.len();
        if size > MAX_FIRMWARE_TOTAL_BYTES {
            return bail("expanded firmware partition exceeds the 16-GiB limit");
        }
        staged_bytes = size;
        (size, detect_image_format(&destination)?)
    } else {
        (bytes, format)
    };
    let mut staged = StagedImport::empty();
    if format == ImageFormat::Unknown {
        staged.push_warning("image format is not ext4, Android sparse, or Android boot; stored without a bootability claim".to_string());
    }
    let partition = PartitionImage {
        name: partition_name,
        path: relative,
        size: bytes,
        format,
    };
    staged.partitions.push(partition.clone());
    let mut remaining_entries = MAX_FIRMWARE_ENTRIES;
    let mut reserved_paths = HashSet::new();
    if partition.format == ImageFormat::Ext4 {
        extract_partition_rootfs(
            staging,
            &partition,
            &mut staged_bytes,
            &mut remaining_entries,
            &mut reserved_paths,
            &mut staged,
        )?;
    }
    staged.files.sort_by(|left, right| left.path.cmp(&right.path));
    staged.symlinks.sort_by(|left, right| left.path.cmp(&right.path));
    validate_staged_firmware(&mut staged)?;
    Ok(staged)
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

fn write_image_json(
    staging: &Path,
    files: &[ImportedFile],
    symlinks: &[ImportedSymlink],
    partitions: &[PartitionImage],
    warnings: &[String],
) -> Result<()> {
    let files: Vec<serde_json::Value> = files
        .iter()
        .map(|file| serde_json::json!({ "path": file.path, "size": file.size }))
        .collect();
    let symlinks: Vec<serde_json::Value> = symlinks
        .iter()
        .map(|link| serde_json::json!({ "path": link.path, "target": link.target }))
        .collect();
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
        "rootfs": files,
        "symlinks": symlinks,
        "partitions": partitions,
        "warnings": warnings,
    });
    std::fs::write(
        staging.join("image.json"),
        serde_json::to_vec_pretty(&document).map_err(|error| Error::new(error.to_string()))?,
    )?;
    Ok(())
}

/// Detect and import ZIP, TAR/Odin (including MD5 variants), or a raw IMG into one normalized staging layout.
pub fn import_firmware(source: &Path, images_dir: &Path) -> Result<ImportedFirmware> {
    import_firmware_with_options(source, images_dir, ImportOptions::default())
}

pub fn import_firmware_with_options(source: &Path, images_dir: &Path, options: ImportOptions) -> Result<ImportedFirmware> {
    let (archive, limit, _) = verify_md5_source(source)?;
    if has_zip_magic(&archive)? {
        return import_archive(&archive, images_dir, limit, ArchiveKind::Zip, options.expand_sparse);
    }
    if has_tar_magic(&archive)? || is_tar_name(&archive) {
        return import_archive(&archive, images_dir, limit, ArchiveKind::Tar, options.expand_sparse);
    }
    import_img_with_options(&archive, images_dir, options)
}

#[derive(Clone, Copy)]
enum ArchiveKind {
    Zip,
    Tar,
}

fn import_archive(
    source: &Path,
    images_dir: &Path,
    limit: Option<u64>,
    kind: ArchiveKind,
    expand_sparse: bool,
) -> Result<ImportedFirmware> {
    let (staging, final_root) = staging_directory(images_dir)?;
    let result = match kind {
        ArchiveKind::Zip => import_zip_to_staging(source, &staging, expand_sparse),
        ArchiveKind::Tar => import_tar_to_staging(source, &staging, limit, expand_sparse),
    };
    finish_staging(&staging, &final_root, result)
}

fn finish_staging(staging: &Path, final_root: &Path, result: Result<StagedImport>) -> Result<ImportedFirmware> {
    match result {
        Ok(mut staged) => {
            staged.finish_warnings();
            let outcome = (|| -> Result<()> {
                write_image_json(staging, &staged.files, &staged.symlinks, &staged.partitions, &staged.warnings)?;
                std::fs::rename(staging, final_root)?;
                Ok(())
            })();
            match outcome {
                Ok(()) => Ok(ImportedFirmware {
                    root: final_root.to_path_buf(),
                    files: staged.files,
                    symlinks: staged.symlinks,
                    partitions: staged.partitions,
                    warnings: staged.warnings,
                }),
                Err(error) => {
                    let _ = std::fs::remove_dir_all(staging);
                    Err(error)
                }
            }
        }
        Err(error) => {
            let _ = std::fs::remove_dir_all(staging);
            Err(error)
        }
    }
}

struct StagedImport {
    files: Vec<ImportedFile>,
    symlinks: Vec<ImportedSymlink>,
    script_symlinks: Vec<ImportedSymlink>,
    script_bytes: u64,
    partitions: Vec<PartitionImage>,
    warnings: Vec<String>,
    omitted_warnings: usize,
}

impl StagedImport {
    fn empty() -> Self {
        Self {
            files: Vec::new(),
            symlinks: Vec::new(),
            script_symlinks: Vec::new(),
            script_bytes: 0,
            partitions: Vec::new(),
            warnings: Vec::new(),
            omitted_warnings: 0,
        }
    }

    fn push_warning(&mut self, message: String) {
        if self.warnings.len() < MAX_FIRMWARE_WARNINGS {
            self.warnings.push(message);
        } else {
            self.omitted_warnings = self.omitted_warnings.saturating_add(1);
        }
    }

    fn charge_updater_script(&mut self, declared: u64) -> bool {
        self.script_bytes = self.script_bytes.saturating_add(declared);
        if self.script_bytes > MAX_FIRMWARE_UPDATER_SCRIPT_TOTAL_BYTES {
            self.push_warning(format!(
                "skipped updater-scripts beyond {} total bytes",
                MAX_FIRMWARE_UPDATER_SCRIPT_TOTAL_BYTES
            ));
            return false;
        }
        true
    }

    fn finish_warnings(&mut self) {
        if self.omitted_warnings > 0 {
            self.warnings
                .push(format!("{} additional firmware import warnings omitted", self.omitted_warnings));
        }
    }
}

fn import_zip_to_staging(source: &Path, staging: &Path, expand_sparse: bool) -> Result<StagedImport> {
    let file = std::fs::File::open(source)?;
    let mut archive = zip::ZipArchive::new(file).map_err(|error| Error::new(format!("invalid ZIP firmware: {error}")))?;
    if archive.len() > MAX_FIRMWARE_ENTRIES {
        return bail(format!("ZIP contains more than {MAX_FIRMWARE_ENTRIES} entries"));
    }
    let mut staged = StagedImport::empty();
    let mut staged_bytes = 0u64;
    let mut seen_targets = HashSet::new();
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|error| Error::new(format!("invalid ZIP entry {index}: {error}")))?;
        let raw_name = entry.name().to_string();
        let normalized = normalize_archive_path(&raw_name)?;
        if normalized.eq_ignore_ascii_case(UPDATER_SCRIPT_PATH) {
            let declared = entry.size();
            if declared > MAX_FIRMWARE_UPDATER_SCRIPT_BYTES {
                staged.push_warning(format!(
                    "skipped updater-script larger than {MAX_FIRMWARE_UPDATER_SCRIPT_BYTES} bytes"
                ));
            } else if staged.charge_updater_script(declared) {
                match read_updater_script(&mut entry, declared) {
                    Ok(text) => parse_updater_script(&text, &mut staged),
                    Err(error) => staged.push_warning(format!("skipped updater-script: {error}")),
                }
            }
            continue;
        }
        if entry.unix_mode().is_some_and(|mode| mode & 0o170000 == 0o120000) {
            let declared = entry.size();
            if declared > MAX_FIRMWARE_LINK_BYTES {
                staged.push_warning(format!("skipped oversized symlink target for {normalized}"));
            } else {
                let target = read_archive_entry_bytes(&mut entry, declared)
                    .and_then(|bytes| String::from_utf8(bytes).map_err(|_| Error::new("ZIP symlink target is not valid UTF-8")));
                match target {
                    Ok(target) => {
                        let target = trim_archive_symlink_target(&target);
                        record_archive_symlink(&mut staged, &mut seen_targets, &normalized, target)?;
                    }
                    Err(error) => staged.push_warning(format!("skipped ZIP symlink {normalized}: {error}")),
                }
            }
            continue;
        }
        if entry.is_dir() || raw_name.ends_with('/') {
            continue;
        }
        if !entry.is_file() {
            return bail(format!("ZIP special entry {normalized} is not a regular file"));
        }
        let Some(target) = archive_target(&normalized) else {
            staged.push_warning(format!("skipped non-firmware entry {normalized}"));
            continue;
        };
        if !seen_targets.insert(target.relative.clone()) {
            return bail(format!("duplicate firmware archive target {}", target.relative));
        }
        let declared = entry.size();
        let destination = staging.join(&target.relative);
        let bytes = write_archive_entry(&mut entry, &destination, declared, &mut staged_bytes)?;
        record_staged_entry(staging, target, bytes, expand_sparse, &mut staged_bytes, &mut staged)?;
    }
    finalize_archive_staging(staging, &mut staged_bytes, &mut staged)?;
    Ok(staged)
}

fn import_tar_to_staging(source: &Path, staging: &Path, limit: Option<u64>, expand_sparse: bool) -> Result<StagedImport> {
    let file = std::fs::File::open(source)?;
    let reader: Box<dyn Read> = match limit {
        Some(limit) => Box::new(file.take(limit)),
        None => Box::new(file),
    };
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|error| Error::new(format!("invalid TAR firmware: {error}")))?;
    let mut staged = StagedImport::empty();
    let mut staged_bytes = 0u64;
    let mut seen_targets = HashSet::new();
    for (index, entry) in entries.enumerate() {
        if index >= MAX_FIRMWARE_ENTRIES {
            return bail(format!("TAR contains more than {MAX_FIRMWARE_ENTRIES} entries"));
        }
        let mut entry = entry.map_err(|error| Error::new(format!("invalid TAR entry {index}: {error}")))?;
        let raw_name = entry
            .path()
            .map_err(|error| Error::new(format!("invalid TAR path: {error}")))?
            .to_string_lossy()
            .into_owned();
        let normalized = normalize_archive_path(&raw_name)?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            continue;
        }
        if normalized.eq_ignore_ascii_case(UPDATER_SCRIPT_PATH) {
            let declared = entry.size();
            if declared > MAX_FIRMWARE_UPDATER_SCRIPT_BYTES {
                staged.push_warning(format!(
                    "skipped updater-script larger than {MAX_FIRMWARE_UPDATER_SCRIPT_BYTES} bytes"
                ));
            } else if staged.charge_updater_script(declared) {
                match read_updater_script(&mut entry, declared) {
                    Ok(text) => parse_updater_script(&text, &mut staged),
                    Err(error) => staged.push_warning(format!("skipped updater-script: {error}")),
                }
            }
            continue;
        }
        if entry_type.is_symbolic_link() {
            let target = entry.link_name_bytes().map(|target| target.into_owned());
            let Some(target) = target else {
                staged.push_warning(format!("skipped TAR symlink {normalized} without a target"));
                continue;
            };
            let target = match String::from_utf8(target) {
                Ok(target) => target,
                Err(_) => {
                    staged.push_warning(format!("skipped TAR symlink {normalized}: target is not valid UTF-8"));
                    continue;
                }
            };
            let target = trim_archive_symlink_target(&target);
            if target.len() as u64 > MAX_FIRMWARE_LINK_BYTES {
                staged.push_warning(format!("skipped oversized symlink target for {normalized}"));
                continue;
            }
            record_archive_symlink(&mut staged, &mut seen_targets, &normalized, target)?;
            continue;
        }
        if !entry_type.is_file() {
            return bail(format!("TAR special entry {normalized} is not a regular file"));
        }
        let Some(target) = archive_target(&normalized) else {
            staged.push_warning(format!("skipped non-firmware entry {normalized}"));
            continue;
        };
        if !seen_targets.insert(target.relative.clone()) {
            return bail(format!("duplicate firmware archive target {}", target.relative));
        }
        let declared = entry.size();
        let destination = staging.join(&target.relative);
        let bytes = write_archive_entry(&mut entry, &destination, declared, &mut staged_bytes)?;
        record_staged_entry(staging, target, bytes, expand_sparse, &mut staged_bytes, &mut staged)?;
    }
    finalize_archive_staging(staging, &mut staged_bytes, &mut staged)?;
    Ok(staged)
}

struct ArchiveTarget {
    relative: String,
    partition: Option<String>,
}

fn archive_target(normalized: &str) -> Option<ArchiveTarget> {
    if normalized.starts_with("META-INF/") {
        return None;
    }
    if !normalized.contains('/')
        && [".img", ".win", ".md5"]
            .iter()
            .any(|suffix| normalized.to_ascii_lowercase().ends_with(suffix))
    {
        let partition = partition_for_name(normalized)?;
        return Some(ArchiveTarget {
            relative: format!("partitions/{partition}.img"),
            partition: Some(partition),
        });
    }
    let segments: Vec<&str> = normalized.split('/').collect();
    for (index, segment) in segments.iter().enumerate() {
        let mapped = match *segment {
            "system" => Some("system"),
            "vendor" => Some("vendor"),
            "oem" => Some("oem"),
            "product" => Some("system/product"),
            "system_ext" => Some("system/system_ext"),
            "preload" => Some("preload"),
            "odm" | "cust" | "carrier" => Some(*segment),
            other if other.starts_with("my_") || other.starts_with("mi_") => Some(other),
            _ => None,
        };
        if let Some(mapped) = mapped {
            let suffix = segments[index + 1..].join("/");
            let relative = if suffix.is_empty() {
                mapped.to_string()
            } else {
                format!("{mapped}/{suffix}")
            };
            return Some(ArchiveTarget {
                relative: format!("root/{relative}"),
                partition: None,
            });
        }
    }
    if normalized == "build.prop" || normalized.starts_with("bin/") {
        return Some(ArchiveTarget {
            relative: format!("root/system/{normalized}"),
            partition: None,
        });
    }
    None
}

fn read_archive_entry_bytes<R: Read>(reader: &mut R, declared: u64) -> Result<Vec<u8>> {
    let capacity = usize::try_from(declared).map_err(|_| Error::new("firmware archive entry is too large"))?;
    let mut bytes = Vec::with_capacity(capacity);
    let mut buffer = [0u8; 4096];
    let mut written = 0u64;
    while written < declared {
        let wanted = (declared - written).min(buffer.len() as u64) as usize;
        let count = reader.read(&mut buffer[..wanted])?;
        if count == 0 {
            return bail("archive entry ended before its declared size");
        }
        bytes.extend_from_slice(&buffer[..count]);
        written += count as u64;
    }
    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return bail("archive entry contains more data than its declared size");
    }
    Ok(bytes)
}

fn read_updater_script<R: Read>(reader: &mut R, declared: u64) -> Result<String> {
    if declared > MAX_FIRMWARE_UPDATER_SCRIPT_BYTES {
        return bail(format!("updater-script exceeds {MAX_FIRMWARE_UPDATER_SCRIPT_BYTES} bytes"));
    }
    let bytes = read_archive_entry_bytes(reader, declared)?;
    String::from_utf8(bytes).map_err(|_| Error::new("updater-script is not valid UTF-8"))
}

fn is_updater_identifier(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_updater_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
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

fn parse_updater_symlink_args(bytes: &[u8], cursor: &mut usize) -> Option<Vec<String>> {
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
            Some(b'"') => match parse_updater_quoted(bytes, cursor) {
                Some(value) => {
                    if args.len() >= MAX_FIRMWARE_ENTRIES + 1 {
                        return None;
                    }
                    args.push(value);
                }
                None => return None,
            },
            Some(b',') => *cursor += 1,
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

fn parse_updater_script(text: &str, staged: &mut StagedImport) {
    let bytes = text.as_bytes();
    let mut links: BTreeMap<String, String> = BTreeMap::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'#' {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        if bytes[index] == b's' && bytes[index..].starts_with(b"symlink") {
            let after_keyword = index + "symlink".len();
            let before_is_identifier = index != 0 && is_updater_identifier(bytes[index - 1]);
            let after_is_identifier = after_keyword != bytes.len() && is_updater_identifier(bytes[after_keyword]);
            if !before_is_identifier && !after_is_identifier {
                let mut cursor = after_keyword;
                while cursor < bytes.len() && is_updater_whitespace(bytes[cursor]) {
                    cursor += 1;
                }
                if cursor < bytes.len() && bytes[cursor] == b'(' {
                    let mut statement_cursor = cursor;
                    match parse_updater_symlink_args(bytes, &mut statement_cursor) {
                        Some(args) => {
                            if args.len() >= 2 {
                                let target = &args[0];
                                let additional = args.len().saturating_sub(1);
                                let existing = staged.script_symlinks.len().saturating_add(links.len());
                                if existing.saturating_add(additional) > MAX_FIRMWARE_ENTRIES {
                                    staged.push_warning(format!("updater-script contains more than {MAX_FIRMWARE_ENTRIES} symlinks"));
                                    break;
                                }
                                for link in &args[1..] {
                                    let normalized_link = match normalize_symlink_path(link) {
                                        Ok(path) => path,
                                        Err(error) => {
                                            staged.push_warning(format!(
                                                "skipped updater-script symlink for an unsafe path ({}): {error}",
                                                truncate_warning_text(link)
                                            ));
                                            continue;
                                        }
                                    };
                                    if normalized_link == "image.json" || normalized_link.starts_with("partitions/") {
                                        staged.push_warning(format!(
                                            "skipped updater-script symlink for reserved firmware path {normalized_link}"
                                        ));
                                        continue;
                                    }
                                    let resolved_target =
                                        validate_symlink_target(target).and_then(|()| resolve_symlink_target(&normalized_link, target));
                                    if let Err(error) = resolved_target {
                                        staged.push_warning(format!(
                                            "skipped updater-script symlink ({}) with an unsafe target ({}): {error}",
                                            truncate_warning_text(&normalized_link),
                                            truncate_warning_text(target)
                                        ));
                                        continue;
                                    }
                                    links.insert(normalized_link, target.clone());
                                }
                            }
                            index = statement_cursor;
                            continue;
                        }
                        None => {
                            staged.push_warning("skipped a malformed updater-script symlink statement".to_string());
                            skip_updater_statement(bytes, &mut statement_cursor);
                            index = statement_cursor;
                            continue;
                        }
                    }
                } else {
                    staged.push_warning("skipped a malformed updater-script symlink statement".to_string());
                    index = after_keyword;
                    continue;
                }
            }
        }
        index += 1;
    }
    for (path, target) in links {
        staged.script_symlinks.push(ImportedSymlink { path, target });
    }
}

fn trim_archive_symlink_target(target: &str) -> &str {
    target.trim_matches(|character| matches!(character, '\0' | '\n' | '\r'))
}

fn record_archive_symlink(staged: &mut StagedImport, seen_targets: &mut HashSet<String>, normalized: &str, target: &str) -> Result<()> {
    let Some(mapped) = archive_target(normalized) else {
        staged.push_warning(format!("skipped non-firmware entry {normalized}"));
        return Ok(());
    };
    if mapped.partition.is_some() {
        staged.push_warning(format!("skipped symlink for partition image {normalized}"));
        return Ok(());
    }
    if target.is_empty() {
        staged.push_warning(format!("skipped empty symlink target for {normalized}"));
        return Ok(());
    }
    if !seen_targets.insert(mapped.relative.clone()) {
        return bail(format!("duplicate firmware archive target {}", mapped.relative));
    }
    let link = mapped.relative.trim_start_matches("root/");
    if let Err(error) = validate_archive_symlink(link, target) {
        return Err(Error::new(format!("invalid firmware symlink {link}: {error}")));
    }
    staged.symlinks.push(ImportedSymlink {
        path: link.to_string(),
        target: target.to_string(),
    });
    Ok(())
}

fn write_archive_entry<R: Read>(reader: &mut R, destination: &Path, declared: u64, total: &mut u64) -> Result<u64> {
    if declared > MAX_FIRMWARE_FILE_BYTES || total.saturating_add(declared) > MAX_FIRMWARE_TOTAL_BYTES {
        return bail("firmware entry or archive exceeds the 16-GiB limit");
    }
    std::fs::create_dir_all(
        destination
            .parent()
            .ok_or_else(|| Error::new("firmware destination has no parent"))?,
    )?;
    let mut output = std::fs::File::create(destination)?;
    let mut buffer = [0u8; 1024 * 1024];
    let mut written = 0u64;
    while written < declared {
        let wanted = (declared - written).min(buffer.len() as u64) as usize;
        let count = reader.read(&mut buffer[..wanted])?;
        if count == 0 {
            return bail("archive entry ended before its declared size");
        }
        output.write_all(&buffer[..count])?;
        written += count as u64;
        *total += count as u64;
    }
    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return bail("archive entry contains more data than its declared size");
    }
    Ok(written)
}

fn record_staged_entry(
    staging: &Path,
    target: ArchiveTarget,
    bytes: u64,
    expand_sparse: bool,
    staged_bytes: &mut u64,
    staged: &mut StagedImport,
) -> Result<()> {
    if let Some(partition) = target.partition {
        if staged.partitions.iter().any(|existing| existing.name == partition) {
            return bail(format!("duplicate firmware partition name {partition}"));
        }
        let destination = staging.join(&target.relative);
        let mut format = detect_image_format(&destination)?;
        let mut size = bytes;
        if expand_sparse && format == ImageFormat::AndroidSparse {
            let summary = validate_android_sparse(&destination)?;
            let adjusted = staged_bytes
                .checked_sub(bytes)
                .and_then(|value| value.checked_add(summary.expanded_bytes))
                .ok_or_else(|| Error::new("firmware staged byte count overflows"))?;
            let peak = staged_bytes
                .checked_add(summary.expanded_bytes)
                .ok_or_else(|| Error::new("firmware staged byte count overflows"))?;
            if adjusted > MAX_FIRMWARE_TOTAL_BYTES || peak > MAX_FIRMWARE_TOTAL_BYTES {
                return bail("firmware archive exceeds the 16-GiB staging limit after sparse expansion");
            }
            let expanded = destination.with_extension("expanded.img");
            expand_android_sparse(&destination, &expanded)?;
            std::fs::remove_file(&destination)?;
            std::fs::rename(&expanded, &destination)?;
            size = destination.metadata()?.len();
            format = detect_image_format(&destination)?;
            *staged_bytes = adjusted;
        }
        staged.partitions.push(PartitionImage {
            name: partition,
            path: target.relative,
            size,
            format,
        });
    } else {
        staged.files.push(ImportedFile {
            path: target.relative.trim_start_matches("root/").to_string(),
            size: bytes,
        });
    }
    Ok(())
}

fn extract_partition_rootfs(
    staging: &Path,
    partition: &PartitionImage,
    staged_bytes: &mut u64,
    remaining_entries: &mut usize,
    reserved_paths: &mut HashSet<String>,
    staged: &mut StagedImport,
) -> Result<()> {
    let image = staging.join(&partition.path);
    let extraction = extract_ext4_image(
        &image,
        staging,
        &partition.name,
        Ext4ExtractLimits {
            max_entries: *remaining_entries,
            max_file_bytes: MAX_FIRMWARE_FILE_BYTES,
            max_total_bytes: MAX_FIRMWARE_TOTAL_BYTES,
        },
        staged_bytes,
        reserved_paths,
    )?;
    *remaining_entries = (*remaining_entries).saturating_sub(extraction.entries);
    for warning in extraction.warnings {
        staged.push_warning(warning);
    }
    for file in extraction.files {
        reserved_paths.insert(file.path.clone());
        staged.files.push(ImportedFile {
            path: file.path,
            size: file.size,
        });
    }
    for link in extraction.symlinks {
        reserved_paths.insert(link.path.clone());
        staged.symlinks.push(ImportedSymlink {
            path: link.path,
            target: link.target,
        });
    }
    Ok(())
}

fn finalize_archive_staging(staging: &Path, staged_bytes: &mut u64, staged: &mut StagedImport) -> Result<()> {
    let mut reserved_paths: HashSet<String> = staged
        .files
        .iter()
        .map(|file| file.path.clone())
        .chain(staged.symlinks.iter().map(|link| link.path.clone()))
        .collect();
    let mut script_links: BTreeMap<String, String> = BTreeMap::new();
    for link in std::mem::take(&mut staged.script_symlinks) {
        script_links.insert(link.path, link.target);
    }
    for (path, target) in script_links {
        if reserved_paths.contains(&path) {
            staged.push_warning(format!("kept existing firmware entry {path} over updater-script symlink"));
            continue;
        }
        staged.symlinks.push(ImportedSymlink {
            path: path.clone(),
            target,
        });
        reserved_paths.insert(path);
    }
    let partitions: Vec<PartitionImage> = staged
        .partitions
        .iter()
        .filter(|partition| partition.format == ImageFormat::Ext4)
        .cloned()
        .collect();
    let mut remaining_entries = MAX_FIRMWARE_ENTRIES;
    for partition in &partitions {
        extract_partition_rootfs(
            staging,
            partition,
            staged_bytes,
            &mut remaining_entries,
            &mut reserved_paths,
            staged,
        )?;
    }
    staged.files.sort_by(|left, right| left.path.cmp(&right.path));
    staged.symlinks.sort_by(|left, right| left.path.cmp(&right.path));
    validate_staged_firmware(staged)
}

fn has_system_tree_entry(path: &str) -> bool {
    path.starts_with("system/product/") || path.starts_with("system/system_ext/")
}

fn validate_staged_firmware(staged: &mut StagedImport) -> Result<()> {
    if staged.files.is_empty() && staged.symlinks.is_empty() && staged.partitions.is_empty() {
        return bail("no firmware rootfs or partition images were found");
    }
    let rootfs_entries = staged
        .files
        .len()
        .checked_add(staged.symlinks.len())
        .ok_or_else(|| Error::new("firmware rootfs entry count overflows"))?;
    if rootfs_entries > MAX_FIRMWARE_ENTRIES {
        return bail(format!("firmware rootfs contains more than {MAX_FIRMWARE_ENTRIES} entries"));
    }
    let has_build_prop = staged.files.iter().any(|file| file.path == "system/build.prop")
        || staged.symlinks.iter().any(|link| link.path == "system/build.prop");
    let has_system_tree = staged.files.iter().any(|file| has_system_tree_entry(&file.path))
        || staged.symlinks.iter().any(|link| has_system_tree_entry(&link.path));
    if (!staged.files.is_empty() || !staged.symlinks.is_empty()) && !has_build_prop && !has_system_tree {
        staged.push_warning("staged rootfs has no system/build.prop or system product/system_ext tree".to_string());
    }
    Ok(())
}

fn has_zip_magic(path: &Path) -> Result<bool> {
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(4).read_to_end(&mut bytes)?;
    Ok(bytes == b"PK\x03\x04")
}

fn is_tar_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    [".tar", ".md5", ".win"].iter().any(|suffix| name.ends_with(suffix))
}
