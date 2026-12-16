#![allow(dead_code)]

use aemu_cli::error::Result;
use aemu_cli::ext4::{extract_ext4_image, Ext4ExtractLimits, Ext4Extraction};
use aemu_cli::firmware::{MAX_FIRMWARE_ENTRIES, MAX_FIRMWARE_FILE_BYTES, MAX_FIRMWARE_TOTAL_BYTES};
use std::collections::HashSet;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

pub const EXT4_FILETYPE: u32 = 0x0002;
pub const EXT4_RECOVER: u32 = 0x0004;
pub const EXT4_64BIT: u32 = 0x0080;
pub const EXT4_INCOMPAT_ENCRYPT: u32 = 0x0001_0000;
pub const EXT4_EXTENTS: u32 = 0x0008_0000;
pub const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;
pub const EXT4_INLINE: u32 = 0x1000_0000;

pub fn temp_dir(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("aemu-ext4-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

pub fn put_u16(buffer: &mut [u8], offset: usize, value: u16) {
    buffer[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

pub fn put_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

#[derive(Debug, Clone)]
pub struct InodeSpec {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub flags: u32,
    pub links: u16,
    pub blocks: u32,
    pub block: [u8; 60],
}

impl InodeSpec {
    pub fn new(mode: u16, size: u64) -> Self {
        Self {
            mode,
            uid: 0,
            gid: 0,
            size,
            flags: 0,
            links: 1,
            blocks: 0,
            block: [0u8; 60],
        }
    }

    pub fn file(size: u64) -> Self {
        Self::new(0o100644, size)
    }

    pub fn dir(size: u64) -> Self {
        Self::new(0o040755, size)
    }

    pub fn symlink(size: u64) -> Self {
        Self::new(0o120777, size)
    }

    pub fn special() -> Self {
        Self::new(0o020644, 0)
    }

    pub fn with_flag(mut self, flag: u32) -> Self {
        self.flags |= flag;
        self
    }

    pub fn with_links(mut self, links: u16) -> Self {
        self.links = links;
        self
    }

    pub fn with_blocks(mut self, blocks: u32) -> Self {
        self.blocks = blocks;
        self
    }

    pub fn with_block_bytes(mut self, bytes: &[u8]) -> Self {
        assert!(bytes.len() <= 60);
        self.block[..bytes.len()].copy_from_slice(bytes);
        self
    }

    pub fn to_bytes(&self, inode_size: usize) -> Vec<u8> {
        assert!(inode_size >= 128);
        let mut out = vec![0u8; inode_size];
        put_u16(&mut out, 0x0, self.mode);
        put_u16(&mut out, 0x2, (self.uid & 0xFFFF) as u16);
        put_u32(&mut out, 0x4, self.size as u32);
        put_u32(&mut out, 0x10, 0x5F00_0000);
        put_u16(&mut out, 0x18, (self.gid & 0xFFFF) as u16);
        put_u16(&mut out, 0x1A, self.links);
        put_u32(&mut out, 0x1C, self.blocks);
        put_u32(&mut out, 0x20, self.flags);
        out[0x28..0x28 + 60].copy_from_slice(&self.block);
        put_u32(&mut out, 0x6C, (self.size >> 32) as u32);
        put_u16(&mut out, 0x78, (self.uid >> 16) as u16);
        put_u16(&mut out, 0x7A, (self.gid >> 16) as u16);
        out
    }
}

pub fn extent_header_bytes(depth: u16, entries: u16, max: u16) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
    out[2..4].copy_from_slice(&entries.to_le_bytes());
    out[4..6].copy_from_slice(&max.to_le_bytes());
    out[6..8].copy_from_slice(&depth.to_le_bytes());
    out
}

pub fn extent_leaf_bytes(logical: u32, length: u16, physical: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&logical.to_le_bytes());
    out[4..6].copy_from_slice(&length.to_le_bytes());
    out[6..8].copy_from_slice(&((physical >> 32) as u16).to_le_bytes());
    out[8..12].copy_from_slice(&(physical as u32).to_le_bytes());
    out
}

pub fn extent_index_bytes(logical: u32, child: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&logical.to_le_bytes());
    out[4..8].copy_from_slice(&(child as u32).to_le_bytes());
    out[8..10].copy_from_slice(&((child >> 32) as u16).to_le_bytes());
    out
}

pub fn extent_block(block_size: usize, depth: u16, entries: &[[u8; 12]]) -> Vec<u8> {
    let capacity = (block_size - 12) / 12;
    assert!(entries.len() <= capacity);
    let mut out = vec![0u8; block_size];
    out[..12].copy_from_slice(&extent_header_bytes(depth, entries.len() as u16, capacity as u16));
    for (index, entry) in entries.iter().enumerate() {
        let offset = 12 + index * 12;
        out[offset..offset + 12].copy_from_slice(entry);
    }
    out
}

pub fn extent_root_block(depth: u16, entries: &[[u8; 12]]) -> [u8; 60] {
    assert!(entries.len() <= 4);
    let mut out = [0u8; 60];
    out[..12].copy_from_slice(&extent_header_bytes(depth, entries.len() as u16, 4));
    for (index, entry) in entries.iter().enumerate() {
        let offset = 12 + index * 12;
        out[offset..offset + 12].copy_from_slice(entry);
    }
    out
}

pub fn legacy_block(direct: &[u32; 12], single: u32, double: u32, triple: u32) -> [u8; 60] {
    let mut out = [0u8; 60];
    for (index, pointer) in direct.iter().enumerate() {
        put_u32(&mut out, index * 4, *pointer);
    }
    put_u32(&mut out, 48, single);
    put_u32(&mut out, 52, double);
    put_u32(&mut out, 56, triple);
    out
}

pub fn legacy_pointer_block(block_size: usize, pointers: &[u32]) -> Vec<u8> {
    let mut out = vec![0u8; block_size];
    for (index, pointer) in pointers.iter().enumerate() {
        put_u32(&mut out, index * 4, *pointer);
    }
    out
}

pub fn encode_dirents(block_size: usize, filetype: bool, entries: &[(u32, u8, &[u8])]) -> Vec<u8> {
    assert!(!entries.is_empty());
    let mut out = vec![0u8; block_size];
    let mut offset = 0usize;
    for (index, (ino, file_type, name)) in entries.iter().enumerate() {
        let base = align4(8 + name.len());
        let rec_len = if index + 1 == entries.len() { block_size - offset } else { base };
        assert!(rec_len >= base, "directory block entries do not fit");
        put_u32(&mut out, offset, *ino);
        put_u16(&mut out, offset + 4, rec_len as u16);
        if filetype {
            assert!(name.len() <= 255);
            out[offset + 6] = name.len() as u8;
            out[offset + 7] = *file_type;
        } else {
            put_u16(&mut out, offset + 6, name.len() as u16);
        }
        out[offset + 8..offset + 8 + name.len()].copy_from_slice(name);
        offset += rec_len;
    }
    assert_eq!(block_size, offset);
    out
}

pub fn dir_block_with(block_size: usize, filetype: bool, dir_ino: u32, parent_ino: u32, children: &[(u32, u8, &[u8])]) -> Vec<u8> {
    let mut entries: Vec<(u32, u8, &[u8])> = Vec::with_capacity(children.len() + 2);
    entries.push((dir_ino, 2, b"."));
    entries.push((parent_ino, 2, b".."));
    entries.extend_from_slice(children);
    encode_dirents(block_size, filetype, &entries)
}

pub struct Ext4Builder {
    pub block_size: usize,
    pub first_data_block: u32,
    pub inode_size: usize,
    pub inodes_per_group: u32,
    pub inodes_count: u32,
    pub blocks_per_group: u32,
    pub blocks_total: u32,
    pub desc_size: usize,
    pub incompat: u32,
    pub ro_compat: u32,
    pub rev_level: u32,
    pub inode_table_block: u32,
    pub inode_table_hi: u32,
    pub next_block: u32,
    pub image: Vec<u8>,
}

impl Ext4Builder {
    pub fn new(block_size: usize, inode_size: usize) -> Self {
        assert!(matches!(block_size, 1024 | 4096));
        assert!((128..=1024).contains(&inode_size) && inode_size % 4 == 0);
        let first_data_block = if block_size == 1024 { 1 } else { 0 };
        let inodes_per_group = 64u32;
        let inodes_count = 64u32;
        let inode_table_block = first_data_block + 2;
        let itable_bytes = inodes_per_group as usize * inode_size;
        let itable_blocks = itable_bytes.div_ceil(block_size) as u32;
        let data_blocks = 96u32;
        let blocks_total = inode_table_block + itable_blocks + data_blocks;
        let next_block = inode_table_block + itable_blocks;
        Self {
            block_size,
            first_data_block,
            inode_size,
            inodes_per_group,
            inodes_count,
            blocks_per_group: blocks_total,
            blocks_total,
            desc_size: 32,
            incompat: EXT4_FILETYPE,
            ro_compat: 0,
            rev_level: 1,
            inode_table_block,
            inode_table_hi: 0,
            next_block,
            image: vec![0u8; blocks_total as usize * block_size],
        }
    }

    pub fn enable_64bit(&mut self) {
        self.incompat |= EXT4_64BIT;
        self.desc_size = 64;
        self.rev_level = 1;
    }

    pub fn filetype(&self) -> bool {
        self.incompat & EXT4_FILETYPE != 0
    }

    pub fn alloc_block(&mut self) -> u32 {
        assert!(self.next_block < self.blocks_total, "fixture ran out of data blocks");
        let block = self.next_block;
        self.next_block += 1;
        block
    }

    pub fn put_block(&mut self, data: &[u8]) -> u32 {
        assert!(data.len() <= self.block_size);
        let block = self.alloc_block();
        let offset = block as usize * self.block_size;
        self.image[offset..offset + data.len()].copy_from_slice(data);
        block
    }

    pub fn put_block_at(&mut self, block: u32, data: &[u8]) {
        assert!(block < self.blocks_total);
        assert!(data.len() <= self.block_size);
        let offset = block as usize * self.block_size;
        self.image[offset..offset + data.len()].copy_from_slice(data);
    }

    pub fn write_inode(&mut self, ino: u32, spec: &InodeSpec) {
        let bytes = spec.to_bytes(self.inode_size);
        self.write_raw_inode(ino, &bytes);
    }

    pub fn write_raw_inode(&mut self, ino: u32, bytes: &[u8]) {
        assert!((1..=self.inodes_count).contains(&ino));
        assert!(bytes.len() <= self.inode_size);
        let index = (ino - 1) as usize;
        let offset = self.inode_table_block as usize * self.block_size + index * self.inode_size;
        self.image[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    pub fn write_dir_blocks(&mut self, ino: u32, blocks: &[Vec<u8>]) -> u32 {
        assert!(!blocks.is_empty());
        let first = self.next_block;
        for data in blocks {
            assert_eq!(self.block_size, data.len());
            self.put_block(data);
        }
        let mut spec = InodeSpec::dir((blocks.len() * self.block_size) as u64).with_flag(EXT4_EXTENTS);
        spec.block = extent_root_block(0, &[extent_leaf_bytes(0, blocks.len() as u16, u64::from(first))]);
        self.write_inode(ino, &spec);
        first
    }

    pub fn write_dir_raw(&mut self, ino: u32, parent: u32, children: &[(u32, u8, &[u8])]) -> u32 {
        let data = dir_block_with(self.block_size, self.filetype(), ino, parent, children);
        self.write_dir_blocks(ino, &[data])
    }

    pub fn write_dir(&mut self, ino: u32, parent: u32, children: &[(u32, u8, &str)]) -> u32 {
        let owned: Vec<Vec<u8>> = children.iter().map(|(_, _, name)| name.as_bytes().to_vec()).collect();
        let borrowed: Vec<(u32, u8, &[u8])> = children
            .iter()
            .zip(owned.iter())
            .map(|((entry_ino, file_type, _), name)| (*entry_ino, *file_type, name.as_slice()))
            .collect();
        self.write_dir_raw(ino, parent, &borrowed)
    }

    pub fn write_extent_file(&mut self, ino: u32, data: &[u8]) -> u32 {
        if data.is_empty() {
            let mut spec = InodeSpec::file(0).with_flag(EXT4_EXTENTS);
            spec.block = extent_root_block(0, &[]);
            self.write_inode(ino, &spec);
            return 0;
        }
        let blocks = data.len().div_ceil(self.block_size);
        let first = self.next_block;
        for chunk in data.chunks(self.block_size) {
            self.put_block(chunk);
        }
        let mut spec = InodeSpec::file(data.len() as u64).with_flag(EXT4_EXTENTS);
        spec.block = extent_root_block(0, &[extent_leaf_bytes(0, blocks as u16, u64::from(first))]);
        self.write_inode(ino, &spec);
        first
    }

    pub fn write_symlink(&mut self, ino: u32, target: &[u8]) {
        if target.len() < 60 {
            let spec = InodeSpec::symlink(target.len() as u64).with_block_bytes(target);
            self.write_inode(ino, &spec);
            return;
        }
        assert!(target.len() <= self.block_size);
        let block = self.put_block(target);
        let mut spec = InodeSpec::symlink(target.len() as u64).with_flag(EXT4_EXTENTS);
        spec.block = extent_root_block(0, &[extent_leaf_bytes(0, 1, u64::from(block))]);
        self.write_inode(ino, &spec);
    }

    pub fn finish(mut self) -> Vec<u8> {
        let gdt_offset = (self.first_data_block as usize + 1) * self.block_size;
        let mut descriptor = vec![0u8; self.desc_size];
        put_u32(&mut descriptor, 0x0, self.inode_table_block);
        put_u32(&mut descriptor, 0x4, self.inode_table_block);
        put_u32(&mut descriptor, 0x8, self.inode_table_block);
        if self.desc_size >= 64 {
            put_u32(&mut descriptor, 0x28, self.inode_table_hi);
        }
        self.image[gdt_offset..gdt_offset + self.desc_size].copy_from_slice(&descriptor);

        let mut superblock = vec![0u8; 1024];
        put_u32(&mut superblock, 0x0, self.inodes_count);
        put_u32(&mut superblock, 0x4, self.blocks_total);
        put_u32(&mut superblock, 0x14, self.first_data_block);
        put_u32(&mut superblock, 0x18, if self.block_size == 1024 { 0 } else { 2 });
        put_u32(&mut superblock, 0x20, self.blocks_per_group);
        put_u32(&mut superblock, 0x28, self.inodes_per_group);
        put_u16(&mut superblock, 0x38, 0xEF53);
        put_u32(&mut superblock, 0x4C, self.rev_level);
        put_u16(&mut superblock, 0x58, self.inode_size as u16);
        put_u32(&mut superblock, 0x60, self.incompat);
        put_u32(&mut superblock, 0x64, self.ro_compat);
        put_u16(&mut superblock, 0xFE, self.desc_size as u16);
        put_u32(&mut superblock, 0x150, 0);
        self.image[1024..2048].copy_from_slice(&superblock);
        self.image
    }
}

pub fn minimal_image(block_size: usize) -> Vec<u8> {
    let mut builder = Ext4Builder::new(block_size, 256);
    builder.write_dir(2, 2, &[]);
    builder.finish()
}

pub fn image_with_root_file(name: &str, data: &[u8]) -> Vec<u8> {
    let mut builder = Ext4Builder::new(4096, 256);
    builder.write_extent_file(5, data);
    builder.write_dir(2, 2, &[(5, 1, name)]);
    builder.finish()
}

pub fn default_limits() -> Ext4ExtractLimits {
    Ext4ExtractLimits {
        max_entries: MAX_FIRMWARE_ENTRIES,
        max_file_bytes: MAX_FIRMWARE_FILE_BYTES,
        max_total_bytes: MAX_FIRMWARE_TOTAL_BYTES,
    }
}

pub struct Extracted {
    pub result: Result<Ext4Extraction>,
    pub directory: PathBuf,
    pub staging: PathBuf,
    pub root: PathBuf,
    pub staged_bytes: u64,
}

impl Extracted {
    pub fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }

    pub fn extraction(&self) -> &Ext4Extraction {
        self.result.as_ref().unwrap()
    }

    pub fn error(&self) -> String {
        self.result.as_ref().unwrap_err().to_string()
    }

    pub fn read(&self, relative: &str) -> Vec<u8> {
        std::fs::read(self.root.join(relative)).unwrap()
    }
}

pub fn run_extract_state(
    name: &str,
    image: &[u8],
    mount: &str,
    limits: Ext4ExtractLimits,
    initial_bytes: u64,
    reserved: &HashSet<String>,
) -> Extracted {
    let directory = temp_dir(name);
    let image_path = directory.join("image.img");
    std::fs::write(&image_path, image).unwrap();
    let staging = directory.join("staging");
    std::fs::create_dir_all(staging.join("root")).unwrap();
    let mut staged_bytes = initial_bytes;
    let result = extract_ext4_image(&image_path, &staging, mount, limits, &mut staged_bytes, reserved);
    let root = staging.join("root");
    Extracted {
        result,
        directory,
        staging,
        root,
        staged_bytes,
    }
}

pub fn run_extract(name: &str, image: &[u8], mount: &str, limits: Ext4ExtractLimits) -> Extracted {
    run_extract_state(name, image, mount, limits, 0, &HashSet::new())
}

pub fn zip_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for (name, contents) in entries {
        writer.start_file(name, options).unwrap();
        writer.write_all(contents).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

pub fn zip_archive_with_symlinks(files: &[(&str, &[u8])], links: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for (name, contents) in files {
        writer.start_file(name, options).unwrap();
        writer.write_all(contents).unwrap();
    }
    for (name, target) in links {
        let target = std::str::from_utf8(target).unwrap();
        writer.add_symlink(name, target, options).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

pub fn tar_archive_with_links(files: &[(&str, &[u8])], links: &[(&str, &str)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, contents) in files {
        let mut header = tar::Header::new_gnu();
        header.set_path(name).unwrap();
        header.set_size(contents.len() as u64);
        header.set_cksum();
        builder.append(&header, &contents[..]).unwrap();
    }
    for (name, target) in links {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_cksum();
        builder.append_link(&mut header, name, target).unwrap();
    }
    builder.into_inner().unwrap()
}

pub fn write_image_file(directory: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = directory.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

pub fn assert_images_dir_is_empty(directory: &Path) {
    let images = directory.join("images");
    assert!(!images.exists() || std::fs::read_dir(images).unwrap().next().is_none());
}
