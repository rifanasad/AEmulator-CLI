//! From-scratch read-only ext2/3/4 reader and rootfs extractor for firmware images.
//!
//! Layout and behavior follow the Linux ext4 on-disk format and the importer parity reference
//! AEmulator-Plus `Ext4Reader.kt` / `AbLayout.kt` (GPL-3.0). The reader is dependency-free std Rust.

use crate::error::{bail, Error, Result};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const EXT4_SUPERBLOCK_OFFSET: u64 = 1024;
pub const EXT4_MAGIC: u16 = 0xEF53;
pub const EXT4_ROOT_INODE: u32 = 2;
pub const MAX_EXT4_ENTRIES: usize = 200_000;
pub const MAX_EXT4_LINK_BYTES: u64 = 4096;

const EXT4_SUPERBLOCK_SIZE: usize = 1024;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;
const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;
const EXT4_INCOMPAT_FILETYPE: u32 = 0x0002;
const EXT4_INCOMPAT_RECOVER: u32 = 0x0004;
const EXT4_INCOMPAT_JOURNAL_DEV: u32 = 0x0008;
const EXT4_INCOMPAT_META_BG: u32 = 0x0010;
const EXT4_INCOMPAT_64BIT: u32 = 0x0080;
const EXT4_INCOMPAT_ENCRYPT: u32 = 0x0001_0000;
const EXT4_RO_COMPAT_BIGALLOC: u32 = 0x0000_0200;
const MAX_EXT4_BLOCK_SIZE: u32 = 65_536;
const MAX_EXT4_INODE_SIZE: u32 = 1024;
const MAX_EXT4_DIRECTORY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_EXT4_EXTENT_DEPTH: u16 = 5;
const MAX_EXT4_EXTENT_NODES: usize = 1 << 20;
const MAX_EXT4_EXTENTS: usize = 1_048_576;
const MAX_EXT4_PATH_DEPTH: usize = 128;
const MAX_EXT4_PATH_BYTES: usize = 4096;
const MAX_EXT4_WARNINGS: usize = 100;
const MAX_EXT4_INDIRECT_DEPTH: u32 = 3;

pub struct Ext4Volume {
    file: File,
    file_len: u64,
    block_size: u32,
    block_count: u64,
    inodes_count: u32,
    inodes_per_group: u32,
    blocks_per_group: u32,
    inode_size: u32,
    desc_size: u32,
    first_data_block: u32,
    group_count: u32,
    incompat: u32,
    volume_name: String,
    warnings: Vec<String>,
    inode_tables: HashMap<u32, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ext4Inode {
    pub ino: u32,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub flags: u32,
    pub mtime: u32,
    pub blocks: u32,
    pub block: [u8; 60],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InodeKind {
    File,
    Directory,
    Symlink,
    Other,
}

impl Ext4Inode {
    pub fn kind(&self) -> InodeKind {
        match self.mode & 0xF000 {
            0x8000 => InodeKind::File,
            0x4000 => InodeKind::Directory,
            0xA000 => InodeKind::Symlink,
            _ => InodeKind::Other,
        }
    }

    pub fn is_file(&self) -> bool {
        self.kind() == InodeKind::File
    }

    pub fn is_dir(&self) -> bool {
        self.kind() == InodeKind::Directory
    }

    pub fn is_link(&self) -> bool {
        self.kind() == InodeKind::Symlink
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ext4DirEntry {
    pub ino: u32,
    pub file_type: u8,
    pub name: String,
}

struct RawDirEntry {
    ino: u32,
    file_type: u8,
    raw_name: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ext4ExtractedFile {
    pub path: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ext4ExtractedSymlink {
    pub path: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ext4Extraction {
    pub files: Vec<Ext4ExtractedFile>,
    pub symlinks: Vec<Ext4ExtractedSymlink>,
    pub warnings: Vec<String>,
    pub system_as_root: bool,
    pub entries: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext4ExtractLimits {
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Extent {
    logical: u64,
    physical: u64,
    length: u32,
}

struct ExtentWalkState {
    nodes: usize,
    extents: usize,
    visited: HashSet<u64>,
}

struct Ext4Warnings {
    items: Vec<String>,
    omitted: usize,
}

impl Ext4Warnings {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            omitted: 0,
        }
    }

    fn push(&mut self, message: String) {
        if self.items.len() < MAX_EXT4_WARNINGS {
            self.items.push(message);
        } else {
            self.omitted += 1;
        }
    }

    fn finish(mut self) -> Vec<String> {
        if self.omitted > 0 {
            self.items.push(format!("{} additional ext4 warnings omitted", self.omitted));
        }
        self.items
    }
}

fn le_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    let end = offset.checked_add(2).ok_or_else(|| Error::new("ext4 field offset overflows"))?;
    let slice = bytes.get(offset..end).ok_or_else(|| Error::new("ext4 structure is truncated"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let end = offset.checked_add(4).ok_or_else(|| Error::new("ext4 field offset overflows"))?;
    let slice = bytes.get(offset..end).ok_or_else(|| Error::new("ext4 structure is truncated"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn ceil_div(value: u128, divisor: u128) -> u128 {
    value.div_ceil(divisor)
}

fn legacy_pointer(block: &[u8; 60], index: usize) -> u32 {
    let offset = index * 4;
    u32::from_le_bytes([block[offset], block[offset + 1], block[offset + 2], block[offset + 3]])
}

fn parse_extent_header(bytes: &[u8]) -> Result<(usize, u16)> {
    if bytes.len() < 12 {
        return bail("ext4 extent header is truncated");
    }
    if le_u16(bytes, 0)? != EXT4_EXTENT_MAGIC {
        return bail("ext4 extent header magic is not 0xF30A");
    }
    let entries = usize::from(le_u16(bytes, 2)?);
    let max_entries = usize::from(le_u16(bytes, 4)?);
    let depth = le_u16(bytes, 6)?;
    let capacity = (bytes.len() - 12) / 12;
    if depth > MAX_EXT4_EXTENT_DEPTH {
        return bail("ext4 extent tree depth exceeds 5");
    }
    if entries > capacity || entries > max_entries || max_entries > capacity {
        return bail("ext4 extent header entry counts exceed its block capacity");
    }
    Ok((entries, depth))
}

fn validate_dir_name(raw: &[u8]) -> std::result::Result<String, &'static str> {
    let name = std::str::from_utf8(raw).map_err(|_| "is not valid UTF-8")?;
    if name.is_empty() {
        return Err("is empty");
    }
    if name.contains('\0') || name.contains('/') || name.contains('\\') || name.contains(':') {
        return Err("contains an unsafe path character");
    }
    Ok(name.to_string())
}

fn validate_mount(mount: &str) -> Result<()> {
    if mount.is_empty() {
        return bail("ext4 mount name is empty");
    }
    for part in mount.split('/') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.contains('\0')
            || part.contains('\\')
            || part.contains(':')
        {
            return bail(format!("ext4 mount name has an unsafe path component: {mount}"));
        }
    }
    Ok(())
}

fn is_care_map(relative: &str) -> bool {
    relative.eq_ignore_ascii_case("care_map.pb") || relative.eq_ignore_ascii_case("system/care_map.pb")
}

fn skip_system_as_root_entry(relative: &str, kind: InodeKind) -> bool {
    match kind {
        InodeKind::File => {
            relative == "init" || relative == "sbin/adbd" || relative.starts_with("sbin/ueventd")
        }
        InodeKind::Symlink => relative == "init",
        InodeKind::Directory | InodeKind::Other => false,
    }
}

fn write_zeros(output: &mut impl Write, mut length: u64) -> Result<()> {
    let zeros = [0u8; 64 * 1024];
    while length > 0 {
        let wanted = length.min(zeros.len() as u64) as usize;
        output.write_all(&zeros[..wanted])?;
        length -= wanted as u64;
    }
    Ok(())
}

impl Ext4Volume {
    pub fn open(path: &Path) -> Result<Self> {
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len < EXT4_SUPERBLOCK_OFFSET + EXT4_SUPERBLOCK_SIZE as u64 {
            return bail("ext4 image is shorter than its 1024-byte superblock at offset 1024");
        }
        let mut sb = [0u8; EXT4_SUPERBLOCK_SIZE];
        file.seek(SeekFrom::Start(EXT4_SUPERBLOCK_OFFSET))?;
        file.read_exact(&mut sb)?;
        if le_u16(&sb, 0x38)? != EXT4_MAGIC {
            return bail("not an ext4 filesystem: superblock magic is not 0xEF53");
        }
        let inodes_count = le_u32(&sb, 0x0)?;
        let blocks_lo = u64::from(le_u32(&sb, 0x4)?);
        let first_data_block = le_u32(&sb, 0x14)?;
        let log_block_size = le_u32(&sb, 0x18)?;
        if log_block_size > 6 {
            return bail("ext4 superblock block size exponent is unsupported");
        }
        let block_size = 1024u32 << log_block_size;
        if block_size > MAX_EXT4_BLOCK_SIZE {
            return bail("ext4 superblock block size exceeds 64 KiB");
        }
        let blocks_per_group = le_u32(&sb, 0x20)?;
        let inodes_per_group = le_u32(&sb, 0x28)?;
        let rev_level = le_u32(&sb, 0x4C)?;
        let inode_size = if rev_level == 0 {
            128
        } else {
            u32::from(le_u16(&sb, 0x58)?)
        };
        let incompat = le_u32(&sb, 0x60)?;
        let ro_compat = le_u32(&sb, 0x64)?;
        if inodes_count == 0 || blocks_per_group == 0 || inodes_per_group == 0 {
            return bail("ext4 superblock has a zero inode or group count");
        }
        if !(128..=MAX_EXT4_INODE_SIZE).contains(&inode_size) || inode_size > block_size || inode_size % 4 != 0 {
            return bail("ext4 superblock inode size is unsupported");
        }
        if incompat & EXT4_INCOMPAT_META_BG != 0 {
            return bail("ext4 META_BG block groups are unsupported");
        }
        if incompat & EXT4_INCOMPAT_JOURNAL_DEV != 0 {
            return bail("ext4 journal device images are unsupported");
        }
        if ro_compat & EXT4_RO_COMPAT_BIGALLOC != 0 {
            return bail("ext4 bigalloc clusters are unsupported");
        }
        let is_64bit = incompat & EXT4_INCOMPAT_64BIT != 0;
        let desc_size = if is_64bit {
            let raw_desc_size = le_u16(&sb, 0xFE)?;
            if raw_desc_size == 0 {
                return bail("ext4 64-bit descriptor size is zero");
            }
            u32::from(raw_desc_size)
        } else {
            32
        };
        if !(32..=block_size).contains(&desc_size) || desc_size % 8 != 0 {
            return bail("ext4 superblock descriptor size is unsupported");
        }
        let blocks_hi = if is_64bit { u64::from(le_u32(&sb, 0x150)?) } else { 0 };
        let block_count = blocks_lo | (blocks_hi << 32);
        if block_count == 0 {
            return bail("ext4 superblock declares zero blocks");
        }
        let total_bytes = u128::from(block_count) * u128::from(block_size);
        if total_bytes > u128::from(file_len) {
            return bail("ext4 image is shorter than its declared block count");
        }
        if block_count <= u64::from(first_data_block) + 1 {
            return bail("ext4 filesystem has no group descriptor block");
        }
        let block_groups = ceil_div(
            u128::from(block_count - u64::from(first_data_block)),
            u128::from(blocks_per_group),
        );
        let inode_groups = ceil_div(u128::from(inodes_count), u128::from(inodes_per_group));
        let group_count_wide = block_groups.max(inode_groups);
        if group_count_wide > u128::from(u32::MAX) {
            return bail("ext4 group count overflows");
        }
        let group_count = group_count_wide as u32;
        if group_count == 0 {
            return bail("ext4 filesystem has no block groups");
        }
        let gdt_block = u64::from(first_data_block) + 1;
        let gdt_offset = gdt_block
            .checked_mul(u64::from(block_size))
            .ok_or_else(|| Error::new("ext4 group descriptor offset overflows"))?;
        let gdt_bytes = u128::from(group_count) * u128::from(desc_size);
        if u128::from(gdt_offset) + gdt_bytes > total_bytes {
            return bail("ext4 group descriptor table exceeds the filesystem");
        }
        let mut name_end = 16usize;
        while name_end > 0 && sb[0x78 + name_end - 1] == 0 {
            name_end -= 1;
        }
        let volume_name = String::from_utf8_lossy(&sb[0x78..0x78 + name_end]).into_owned();
        let mut warnings = Vec::new();
        if incompat & EXT4_INCOMPAT_RECOVER != 0 {
            warnings.push("ext4 image needs journal recovery; extracting the on-disk filesystem as-is".to_string());
        }
        if incompat & EXT4_INCOMPAT_ENCRYPT != 0 {
            warnings.push("ext4 image uses per-file encryption; encrypted inodes are skipped".to_string());
        }
        Ok(Self {
            file,
            file_len,
            block_size,
            block_count,
            inodes_count,
            inodes_per_group,
            blocks_per_group,
            inode_size,
            desc_size,
            first_data_block,
            group_count,
            incompat,
            volume_name,
            warnings,
            inode_tables: HashMap::new(),
        })
    }

    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    pub fn block_count(&self) -> u64 {
        self.block_count
    }

    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }

    fn read_exact_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<()> {
        let end = offset.checked_add(buffer.len() as u64).ok_or_else(|| Error::new("ext4 read offset overflows"))?;
        if end > self.file_len {
            return bail("ext4 read extends beyond the image");
        }
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buffer)?;
        Ok(())
    }

    fn group_inode_table(&mut self, group: u32) -> Result<u64> {
        if group >= self.group_count {
            return bail(format!("ext4 block group {group} exceeds the group count"));
        }
        if let Some(table) = self.inode_tables.get(&group) {
            return Ok(*table);
        }
        let gdt_start = (u64::from(self.first_data_block) + 1)
            .checked_mul(u64::from(self.block_size))
            .ok_or_else(|| Error::new("ext4 group descriptor offset overflows"))?;
        let offset_wide = u128::from(gdt_start) + u128::from(group) * u128::from(self.desc_size);
        let offset = u64::try_from(offset_wide).map_err(|_| Error::new("ext4 group descriptor offset overflows"))?;
        let mut descriptor = vec![0u8; self.desc_size as usize];
        self.read_exact_at(offset, &mut descriptor)?;
        let table_lo = u64::from(le_u32(&descriptor, 0x8)?);
        let table_hi = if self.desc_size >= 64 {
            u64::from(le_u32(&descriptor, 0x28)?)
        } else {
            0
        };
        let table = table_lo | (table_hi << 32);
        if table == 0 || table >= self.block_count {
            return bail(format!("ext4 group {group} inode table block {table} is outside the filesystem"));
        }
        let table_blocks = ceil_div(
            u128::from(self.inodes_per_group) * u128::from(self.inode_size),
            u128::from(self.block_size),
        );
        if u128::from(table) + table_blocks > u128::from(self.block_count) {
            return bail(format!("ext4 group {group} inode table extends beyond the filesystem"));
        }
        self.inode_tables.insert(group, table);
        Ok(table)
    }

    pub fn inode(&mut self, ino: u32) -> Result<Ext4Inode> {
        if ino == 0 || ino > self.inodes_count {
            return bail(format!("ext4 inode {ino} is outside the inode table"));
        }
        let index = ino - 1;
        let group = index / self.inodes_per_group;
        let group_index = index % self.inodes_per_group;
        let table = self.group_inode_table(group)?;
        let table_offset = u128::from(table) * u128::from(self.block_size);
        let inode_offset = table_offset + u128::from(group_index) * u128::from(self.inode_size);
        let inode_end = inode_offset + u128::from(self.inode_size);
        let volume_end = u128::from(self.block_count) * u128::from(self.block_size);
        if inode_end > volume_end {
            return bail(format!("ext4 inode {ino} extends beyond the filesystem"));
        }
        let offset = u64::try_from(inode_offset).map_err(|_| Error::new("ext4 inode offset overflows"))?;
        let mut bytes = [0u8; 128];
        self.read_exact_at(offset, &mut bytes)?;
        let mode = le_u16(&bytes, 0)?;
        if mode == 0 {
            return bail(format!("ext4 inode {ino} is unallocated"));
        }
        if le_u16(&bytes, 0x1A)? == 0 {
            return bail(format!("ext4 inode {ino} has zero links"));
        }
        let uid_lo = u32::from(le_u16(&bytes, 0x2)?);
        let uid_hi = u32::from(le_u16(&bytes, 0x78)?);
        let size_lo = u64::from(le_u32(&bytes, 0x4)?);
        let size_hi = u64::from(le_u32(&bytes, 0x6C)?);
        let gid_lo = u32::from(le_u16(&bytes, 0x18)?);
        let gid_hi = u32::from(le_u16(&bytes, 0x7A)?);
        // Only regular files have i_size_high at 0x6C; a directory stores i_dir_acl there instead.
        let size = if mode & 0xF000 == 0x8000 {
            size_lo | (size_hi << 32)
        } else {
            size_lo
        };
        let blocks = le_u32(&bytes, 0x1C)?;
        let mut block = [0u8; 60];
        block.copy_from_slice(&bytes[0x28..0x28 + 60]);
        Ok(Ext4Inode {
            ino,
            mode,
            uid: uid_lo | (uid_hi << 16),
            gid: gid_lo | (gid_hi << 16),
            size,
            flags: le_u32(&bytes, 0x20)?,
            mtime: le_u32(&bytes, 0x10)?,
            blocks,
            block,
        })
    }

    fn list_dir_raw(&mut self, dir: &Ext4Inode) -> Result<Vec<RawDirEntry>> {
        if !dir.is_dir() {
            return bail("ext4 inode is not a directory");
        }
        if dir.flags & EXT4_INLINE_DATA_FL != 0 {
            return bail("ext4 inline directories are unsupported");
        }
        if dir.size == 0 {
            return bail("ext4 directory has no data blocks");
        }
        if dir.size > MAX_EXT4_DIRECTORY_BYTES {
            return bail("ext4 directory exceeds the 64 MiB reader limit");
        }
        let data = self.read_inode_bytes(dir, MAX_EXT4_DIRECTORY_BYTES)?;
        let block_size = self.block_size as usize;
        if data.len() % block_size != 0 {
            return bail("ext4 directory size is not block aligned");
        }
        let filetype = self.incompat & EXT4_INCOMPAT_FILETYPE != 0;
        let mut entries = Vec::new();
        let mut names: HashSet<Vec<u8>> = HashSet::new();
        let mut offset = 0usize;
        while offset < data.len() {
            if data.len() - offset < 8 {
                return bail("ext4 directory entry header is truncated");
            }
            let ino = le_u32(&data, offset)?;
            let rec_len = usize::from(le_u16(&data, offset + 4)?);
            if rec_len < 8 || rec_len % 4 != 0 {
                return bail(format!("ext4 directory entry at {offset} has invalid rec_len {rec_len}"));
            }
            let end = offset
                .checked_add(rec_len)
                .ok_or_else(|| Error::new("ext4 directory record offset overflows"))?;
            if end > data.len() {
                return bail("ext4 directory record extends beyond the directory data");
            }
            if (offset % block_size) + rec_len > block_size {
                return bail("ext4 directory record crosses a filesystem block boundary");
            }
            let name_len = if filetype {
                usize::from(data[offset + 6])
            } else {
                usize::from(le_u16(&data, offset + 6)?)
            };
            let file_type = if filetype { data[offset + 7] } else { 0 };
            if name_len > 255 || name_len > rec_len - 8 {
                return bail("ext4 directory entry name exceeds its record");
            }
            if ino > self.inodes_count {
                return bail(format!("ext4 directory entry references inode {ino} beyond the inode count"));
            }
            let name_start = offset + 8;
            let raw_name = data[name_start..name_start + name_len].to_vec();
            if ino != 0 {
                if raw_name.is_empty() {
                    return bail("ext4 directory entry has an empty name");
                }
                let skip_name = raw_name.as_slice() == b"." || raw_name.as_slice() == b".." || file_type == 0xDE;
                if !skip_name {
                    if !names.insert(raw_name.clone()) {
                        return bail("ext4 directory contains a duplicate entry name");
                    }
                    if entries.len() >= MAX_EXT4_ENTRIES {
                        return bail("ext4 directory contains too many entries");
                    }
                    entries.push(RawDirEntry { ino, file_type, raw_name });
                }
            }
            offset = end;
        }
        Ok(entries)
    }

    pub fn list_dir(&mut self, dir: &Ext4Inode) -> Result<Vec<Ext4DirEntry>> {
        let raw = self.list_dir_raw(dir)?;
        let mut entries = Vec::with_capacity(raw.len());
        for entry in raw {
            let name = validate_dir_name(&entry.raw_name)
                .map_err(|reason| Error::new(format!("ext4 directory entry name {reason}")))?;
            entries.push(Ext4DirEntry {
                ino: entry.ino,
                file_type: entry.file_type,
                name,
            });
        }
        Ok(entries)
    }

    fn lookup(&mut self, path: &str) -> Result<Option<Ext4Inode>> {
        let mut current = self.inode(EXT4_ROOT_INODE)?;
        for part in path.split('/').filter(|part| !part.is_empty()) {
            if !current.is_dir() {
                return Ok(None);
            }
            let entries = self.list_dir_raw(&current)?;
            let Some(entry) = entries.into_iter().find(|entry| entry.raw_name.as_slice() == part.as_bytes()) else {
                return Ok(None);
            };
            current = self.inode(entry.ino)?;
        }
        Ok(Some(current))
    }

    pub fn is_system_as_root(&mut self) -> Result<bool> {
        let init = self.lookup("init")?;
        if !init.is_some_and(|node| node.is_file() || node.is_link()) {
            return Ok(false);
        }
        if !self.lookup("system")?.is_some_and(|node| node.is_dir()) {
            return Ok(false);
        }
        Ok(self.lookup("system/build.prop")?.is_some() || self.lookup("system/framework")?.is_some())
    }

    fn add_legacy_block(
        &mut self,
        pointer: u32,
        logical: &mut u64,
        nblocks: u64,
        extents: &mut Vec<Extent>,
    ) -> Result<()> {
        if *logical >= nblocks {
            return Ok(());
        }
        if pointer != 0 {
            let physical = u64::from(pointer);
            if physical >= self.block_count {
                return bail("ext4 indirect block pointer is outside the filesystem");
            }
            let mut merged = false;
            if let Some(last) = extents.last_mut() {
                if last.logical + u64::from(last.length) == *logical
                    && last.physical + u64::from(last.length) == physical
                {
                    last.length = last
                        .length
                        .checked_add(1)
                        .ok_or_else(|| Error::new("ext4 extent length overflows"))?;
                    merged = true;
                }
            }
            if !merged {
                if extents.len() >= MAX_EXT4_EXTENTS {
                    return bail("ext4 extent count exceeds the reader limit");
                }
                extents.push(Extent {
                    logical: *logical,
                    physical,
                    length: 1,
                });
            }
        }
        *logical = logical.saturating_add(1);
        Ok(())
    }

    fn walk_indirect(
        &mut self,
        block: u32,
        depth: u32,
        logical: &mut u64,
        nblocks: u64,
        extents: &mut Vec<Extent>,
    ) -> Result<()> {
        if depth == 0 || depth > MAX_EXT4_INDIRECT_DEPTH {
            return bail("ext4 indirect block depth is invalid");
        }
        if *logical >= nblocks {
            return Ok(());
        }
        let per_block = u64::from(self.block_size / 4);
        if block == 0 {
            let mut span = 1u64;
            for _ in 0..depth {
                span = span
                    .checked_mul(per_block)
                    .ok_or_else(|| Error::new("ext4 indirect block span overflows"))?;
            }
            *logical = logical.saturating_add(span);
            return Ok(());
        }
        let block_number = u64::from(block);
        if block_number >= self.block_count {
            return bail("ext4 indirect block is outside the filesystem");
        }
        let mut bytes = vec![0u8; self.block_size as usize];
        let offset = block_number
            .checked_mul(u64::from(self.block_size))
            .ok_or_else(|| Error::new("ext4 indirect block offset overflows"))?;
        self.read_exact_at(offset, &mut bytes)?;
        for index in 0..(self.block_size as usize / 4) {
            if *logical >= nblocks {
                break;
            }
            let pointer = le_u32(&bytes, index * 4)?;
            if depth == 1 {
                self.add_legacy_block(pointer, logical, nblocks, extents)?;
            } else {
                self.walk_indirect(pointer, depth - 1, logical, nblocks, extents)?;
            }
        }
        Ok(())
    }

    fn walk_extent_node(
        &mut self,
        bytes: &[u8],
        expected_depth: Option<u16>,
        nblocks: u64,
        state: &mut ExtentWalkState,
        extents: &mut Vec<Extent>,
    ) -> Result<()> {
        state.nodes = state
            .nodes
            .checked_add(1)
            .ok_or_else(|| Error::new("ext4 extent node count overflows"))?;
        if state.nodes > MAX_EXT4_EXTENT_NODES {
            return bail("ext4 extent tree exceeds the node limit");
        }
        let (entries, depth) = parse_extent_header(bytes)?;
        if expected_depth.is_some_and(|expected| depth != expected) {
            return bail("ext4 extent tree depth is inconsistent");
        }
        for index in 0..entries {
            let offset = 12 + index * 12;
            let logical = u64::from(le_u32(bytes, offset)?);
            if depth == 0 {
                let raw_len = le_u16(bytes, offset + 4)?;
                let uninit = raw_len > 32_768;
                let length = u32::from(if uninit { raw_len - 32_768 } else { raw_len });
                if length == 0 {
                    return bail("ext4 extent has zero length");
                }
                let hi = u64::from(le_u16(bytes, offset + 6)?);
                let lo = u64::from(le_u32(bytes, offset + 8)?);
                let physical = lo | (hi << 32);
                let end_logical = logical
                    .checked_add(u64::from(length))
                    .ok_or_else(|| Error::new("ext4 extent logical range overflows"))?;
                if !uninit && end_logical > nblocks {
                    return bail("ext4 extent exceeds the inode block count");
                }
                let end_physical = physical
                    .checked_add(u64::from(length))
                    .ok_or_else(|| Error::new("ext4 extent physical range overflows"))?;
                if physical == 0 || end_physical > self.block_count {
                    return bail("ext4 extent maps blocks outside the filesystem");
                }
                if !uninit {
                    state.extents = state
                        .extents
                        .checked_add(1)
                        .ok_or_else(|| Error::new("ext4 extent count overflows"))?;
                    if state.extents > MAX_EXT4_EXTENTS {
                        return bail("ext4 extent count exceeds the reader limit");
                    }
                    extents.push(Extent { logical, physical, length });
                }
            } else {
                let lo = u64::from(le_u32(bytes, offset + 4)?);
                let hi = u64::from(le_u16(bytes, offset + 8)?);
                let child = lo | (hi << 32);
                if child == 0 || child >= self.block_count {
                    return bail("ext4 extent index block is outside the filesystem");
                }
                if !state.visited.insert(child) {
                    return bail("ext4 extent index block is referenced more than once");
                }
                let child_offset = child
                    .checked_mul(u64::from(self.block_size))
                    .ok_or_else(|| Error::new("ext4 extent index offset overflows"))?;
                let mut child_bytes = vec![0u8; self.block_size as usize];
                self.read_exact_at(child_offset, &mut child_bytes)?;
                self.walk_extent_node(&child_bytes, Some(depth - 1), nblocks, state, extents)?;
            }
        }
        Ok(())
    }

    fn collect_extents(&mut self, inode: &Ext4Inode) -> Result<Vec<Extent>> {
        if inode.flags & EXT4_EXTENTS_FL != 0 && inode.flags & EXT4_INLINE_DATA_FL != 0 {
            return bail("ext4 inode has both extent and inline-data flags");
        }
        let block_size = u64::from(self.block_size);
        let nblocks = inode.size / block_size + u64::from(inode.size % block_size != 0);
        let mut extents = Vec::new();
        if inode.flags & EXT4_EXTENTS_FL != 0 {
            let mut state = ExtentWalkState {
                nodes: 0,
                extents: 0,
                visited: HashSet::new(),
            };
            let root = inode.block;
            self.walk_extent_node(&root, None, nblocks, &mut state, &mut extents)?;
            extents.sort_by_key(|extent| extent.logical);
            let mut merged: Vec<Extent> = Vec::new();
            for extent in extents {
                if let Some(last) = merged.last_mut() {
                    let last_end = last.logical + u64::from(last.length);
                    if last_end > extent.logical {
                        return bail("ext4 extents overlap");
                    }
                    if last_end == extent.logical && last.physical + u64::from(last.length) == extent.physical {
                        last.length = last
                            .length
                            .checked_add(extent.length)
                            .ok_or_else(|| Error::new("ext4 extent length overflows"))?;
                        continue;
                    }
                }
                merged.push(extent);
            }
            return Ok(merged);
        }
        let mut logical = 0u64;
        for index in 0..12 {
            let pointer = legacy_pointer(&inode.block, index);
            self.add_legacy_block(pointer, &mut logical, nblocks, &mut extents)?;
        }
        let single = legacy_pointer(&inode.block, 12);
        let double = legacy_pointer(&inode.block, 13);
        let triple = legacy_pointer(&inode.block, 14);
        self.walk_indirect(single, 1, &mut logical, nblocks, &mut extents)?;
        self.walk_indirect(double, 2, &mut logical, nblocks, &mut extents)?;
        self.walk_indirect(triple, 3, &mut logical, nblocks, &mut extents)?;
        Ok(extents)
    }

    fn read_inode_bytes(&mut self, inode: &Ext4Inode, max_bytes: u64) -> Result<Vec<u8>> {
        if inode.size > max_bytes {
            return bail(format!("ext4 inode {} is larger than the {} byte limit", inode.ino, max_bytes));
        }
        let size = usize::try_from(inode.size).map_err(|_| Error::new("ext4 inode size does not fit memory"))?;
        let mut data = Vec::with_capacity(size);
        self.copy_inode(inode, &mut data, max_bytes)?;
        if data.len() != size {
            return bail("ext4 inode read produced the wrong byte count");
        }
        Ok(data)
    }

    pub fn copy_inode(&mut self, inode: &Ext4Inode, output: &mut impl Write, max_bytes: u64) -> Result<u64> {
        if inode.size > max_bytes {
            return bail(format!("ext4 file size {} exceeds the {} byte limit", inode.size, max_bytes));
        }
        if inode.flags & EXT4_EXTENTS_FL != 0 && inode.flags & EXT4_INLINE_DATA_FL != 0 {
            return bail("ext4 inode has both extent and inline-data flags");
        }
        let block_size = u64::from(self.block_size);
        if inode.flags & EXT4_INLINE_DATA_FL != 0 {
            if inode.size > 60 {
                return bail("ext4 inline data exceeds the 60-byte in-inode area");
            }
            let size = usize::try_from(inode.size).map_err(|_| Error::new("ext4 inline size does not fit memory"))?;
            output.write_all(&inode.block[..size])?;
            return Ok(inode.size);
        }
        let extents = self.collect_extents(inode)?;
        let mut written = 0u64;
        let mut buffer = vec![0u8; 64 * 1024];
        for extent in &extents {
            let start = extent
                .logical
                .checked_mul(block_size)
                .ok_or_else(|| Error::new("ext4 extent file offset overflows"))?;
            if start >= inode.size {
                break;
            }
            if start < written {
                return bail("ext4 extents overlap");
            }
            if start > written {
                write_zeros(output, start - written)?;
                written = start;
            }
            let extent_bytes = u64::from(extent.length)
                .checked_mul(block_size)
                .ok_or_else(|| Error::new("ext4 extent byte length overflows"))?;
            let mut remaining = extent_bytes.min(inode.size - start);
            let mut physical = extent
                .physical
                .checked_mul(block_size)
                .ok_or_else(|| Error::new("ext4 extent physical offset overflows"))?;
            while remaining > 0 {
                let wanted = remaining.min(buffer.len() as u64) as usize;
                self.read_exact_at(physical, &mut buffer[..wanted])?;
                output.write_all(&buffer[..wanted])?;
                physical += wanted as u64;
                remaining -= wanted as u64;
                written += wanted as u64;
            }
        }
        if written < inode.size {
            write_zeros(output, inode.size - written)?;
            written = inode.size;
        }
        if written != inode.size {
            return bail("ext4 copy produced an unexpected byte count");
        }
        Ok(written)
    }

    pub fn link_target(&mut self, inode: &Ext4Inode) -> Result<String> {
        if !inode.is_link() {
            return bail("ext4 inode is not a symbolic link");
        }
        // A short legacy slow symlink still has a data block; i_blocks separates it from an in-inode target.
        let fast = inode.size < 60 && inode.blocks == 0 && inode.flags & EXT4_EXTENTS_FL == 0 && inode.flags & EXT4_INLINE_DATA_FL == 0;
        let bytes = if fast {
            let size = usize::try_from(inode.size).map_err(|_| Error::new("ext4 symlink target does not fit memory"))?;
            inode.block[..size].to_vec()
        } else {
            if inode.size > MAX_EXT4_LINK_BYTES {
                return bail("ext4 symlink target exceeds 4096 bytes");
            }
            let size = usize::try_from(inode.size).map_err(|_| Error::new("ext4 symlink target does not fit memory"))?;
            let mut data = Vec::with_capacity(size);
            self.copy_inode(inode, &mut data, MAX_EXT4_LINK_BYTES)?;
            if data.len() as u64 != inode.size {
                return bail("ext4 symlink target length does not match its inode size");
            }
            data
        };
        let target = String::from_utf8(bytes).map_err(|_| Error::new("ext4 symlink target is not valid UTF-8"))?;
        if target.is_empty() {
            return bail("ext4 symlink target is empty");
        }
        if target.contains('\0') {
            return bail("ext4 symlink target contains NUL");
        }
        Ok(target)
    }
}

fn push_children(
    volume: &mut Ext4Volume,
    directory: &Ext4Inode,
    parent: &str,
    stack: &mut Vec<(String, u32)>,
    warnings: &mut Ext4Warnings,
    max_entries: usize,
    entry_count: &mut usize,
) -> Result<()> {
    let entries = volume.list_dir_raw(directory)?;
    for entry in entries {
        *entry_count = entry_count
            .checked_add(1)
            .ok_or_else(|| Error::new("ext4 entry count overflows"))?;
        if *entry_count > max_entries {
            return bail(format!("ext4 image contains more than {max_entries} entries"));
        }
        let name = match validate_dir_name(&entry.raw_name) {
            Ok(name) => name,
            Err(reason) => {
                let child = volume.inode(entry.ino)?;
                if child.flags & EXT4_ENCRYPT_FL != 0 {
                    warnings.push(format!("skipped encrypted ext4 entry with an unrepresentable name ({reason})"));
                } else if child.is_dir() {
                    return bail(format!("ext4 directory contains an unrepresentable directory name ({reason})"));
                } else {
                    warnings.push(format!("skipped ext4 entry with an unrepresentable name ({reason})"));
                }
                continue;
            }
        };
        let relative = if parent.is_empty() {
            name
        } else {
            format!("{parent}/{name}")
        };
        if relative.split('/').count() > MAX_EXT4_PATH_DEPTH || relative.len() > MAX_EXT4_PATH_BYTES {
            return bail(format!("ext4 path exceeds the supported depth or length: {relative}"));
        }
        stack.push((relative, entry.ino));
    }
    Ok(())
}

/// Extract one ext4 partition into `staging/root` without creating host symlinks.
///
/// Paths returned are relative to the guest root (for example `system/build.prop`). Existing entries in
/// `reserved_paths` win over extracted files and symlinks; a file/directory conflict aborts the import.
pub fn extract_ext4_image(
    image: &Path,
    staging: &Path,
    mount: &str,
    limits: Ext4ExtractLimits,
    staged_bytes: &mut u64,
    reserved_paths: &HashSet<String>,
) -> Result<Ext4Extraction> {
    validate_mount(mount)?;
    let mut volume = Ext4Volume::open(image)?;
    let mut warning_sink = Ext4Warnings::new();
    for warning in &volume.warnings {
        warning_sink.push(warning.clone());
    }
    let system_as_root = mount == "system" && volume.is_system_as_root()?;
    let root = volume.inode(EXT4_ROOT_INODE)?;
    if !root.is_dir() {
        return bail("ext4 root inode 2 is not a directory");
    }
    let rootfs = staging.join("root");
    std::fs::create_dir_all(&rootfs)?;
    let mut files = Vec::new();
    let mut symlinks = Vec::new();
    let mut stack: Vec<(String, u32)> = Vec::new();
    let mut active_dirs: HashSet<u32> = HashSet::new();
    active_dirs.insert(EXT4_ROOT_INODE);
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut entry_count = 0usize;
    push_children(
        &mut volume,
        &root,
        "",
        &mut stack,
        &mut warning_sink,
        limits.max_entries,
        &mut entry_count,
    )?;
    while let Some((relative, ino)) = stack.pop() {
        let inode = volume.inode(ino)?;
        if relative == "lost+found" {
            continue;
        }
        if mount == "system" && is_care_map(&relative) {
            continue;
        }
        let kind = inode.kind();
        if system_as_root && skip_system_as_root_entry(&relative, kind) {
            continue;
        }
        let mapped = if system_as_root {
            relative.clone()
        } else {
            format!("{mount}/{relative}")
        };
        if mapped.len() > MAX_EXT4_PATH_BYTES || mapped.split('/').count() > MAX_EXT4_PATH_DEPTH {
            return bail(format!("ext4 path exceeds {MAX_EXT4_PATH_BYTES} bytes or {MAX_EXT4_PATH_DEPTH} components"));
        }
        if inode.flags & EXT4_ENCRYPT_FL != 0 {
            warning_sink.push(format!("skipped encrypted ext4 entry {mapped}"));
            continue;
        }
        match kind {
            InodeKind::Directory => {
                if reserved_paths.contains(&mapped) {
                    return bail(format!("firmware path collision at {mapped}"));
                }
                if !seen_paths.insert(mapped.clone()) {
                    return bail(format!("duplicate ext4 extraction path {mapped}"));
                }
                if !active_dirs.insert(ino) {
                    return bail(format!("ext4 directory inode {ino} is reachable more than once"));
                }
                let destination = rootfs.join(&mapped);
                match std::fs::symlink_metadata(&destination) {
                    Ok(metadata) => {
                        if !metadata.is_dir() {
                            return bail(format!("firmware path collision at {mapped}"));
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        std::fs::create_dir_all(&destination)?;
                    }
                    Err(error) => return Err(error.into()),
                }
                push_children(
                    &mut volume,
                    &inode,
                    &relative,
                    &mut stack,
                    &mut warning_sink,
                    limits.max_entries,
                    &mut entry_count,
                )?;
            }
            InodeKind::File => {
                if reserved_paths.contains(&mapped) {
                    warning_sink.push(format!("kept existing firmware entry {mapped} over ext4 copy"));
                    continue;
                }
                if !seen_paths.insert(mapped.clone()) {
                    return bail(format!("duplicate ext4 extraction path {mapped}"));
                }
                if inode.size > limits.max_file_bytes {
                    return bail(format!("ext4 file {mapped} exceeds the {} byte limit", limits.max_file_bytes));
                }
                let new_total = staged_bytes
                    .checked_add(inode.size)
                    .ok_or_else(|| Error::new("firmware stage size overflows"))?;
                if new_total > limits.max_total_bytes {
                    return bail("firmware extraction exceeds the 16-GiB staging limit");
                }
                let destination = rootfs.join(&mapped);
                match std::fs::symlink_metadata(&destination) {
                    Ok(_) => return bail(format!("firmware path collision at {mapped}")),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
                let parent = destination
                    .parent()
                    .ok_or_else(|| Error::new("ext4 file destination has no parent directory"))?;
                std::fs::create_dir_all(parent)?;
                let mut output = OpenOptions::new().write(true).create_new(true).open(&destination)?;
                let copied = volume
                    .copy_inode(&inode, &mut output, limits.max_file_bytes)
                    .and_then(|written| {
                        output.flush()?;
                        Ok(written)
                    });
                let written = match copied {
                    Ok(written) if written == inode.size => written,
                    Ok(_) => {
                        let _ = std::fs::remove_file(&destination);
                        return bail(format!("ext4 file {mapped} extracted the wrong byte count"));
                    }
                    Err(error) => {
                        let _ = std::fs::remove_file(&destination);
                        return Err(error);
                    }
                };
                *staged_bytes = new_total;
                files.push(Ext4ExtractedFile {
                    path: mapped,
                    size: written,
                });
            }
            InodeKind::Symlink => {
                if reserved_paths.contains(&mapped) {
                    warning_sink.push(format!("kept existing firmware entry {mapped} over ext4 copy"));
                    continue;
                }
                if !seen_paths.insert(mapped.clone()) {
                    return bail(format!("duplicate ext4 extraction path {mapped}"));
                }
                let destination = rootfs.join(&mapped);
                match std::fs::symlink_metadata(&destination) {
                    Ok(_) => return bail(format!("firmware path collision at {mapped}")),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
                let target = volume.link_target(&inode)?;
                symlinks.push(Ext4ExtractedSymlink { path: mapped, target });
            }
            InodeKind::Other => {
                warning_sink.push(format!("skipped ext4 special entry {mapped}"));
            }
        }
    }
    files.sort_by(|left, right| left.path.cmp(&right.path));
    symlinks.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(Ext4Extraction {
        files,
        symlinks,
        warnings: warning_sink.finish(),
        system_as_root,
        entries: entry_count,
    })
}
