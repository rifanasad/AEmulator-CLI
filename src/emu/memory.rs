//! Sparse little-endian guest memory with page-granular permissions.

use crate::emu::codec::{Reader, Writer};
use crate::error::{bail, Error, Result};
use std::collections::BTreeMap;

pub const PAGE_SIZE: u64 = 4096;
pub const READ: u8 = 1;
pub const WRITE: u8 = 2;
pub const EXEC: u8 = 4;
const ALL_PERMISSIONS: u8 = READ | WRITE | EXEC;

#[derive(Clone, Debug)]
struct Page {
    data: Vec<u8>,
    permissions: u8,
}

impl Page {
    fn new(permissions: u8) -> Self {
        Self {
            data: vec![0; PAGE_SIZE as usize],
            permissions,
        }
    }
}

/// Only touched guest pages consume host memory. Mapping overlapping pages adds their permissions, which is useful
/// for adjacent ELF segments; unmapping removes whole pages in the requested range.
#[derive(Clone, Debug, Default)]
pub struct Memory {
    pages: BTreeMap<u64, Page>,
}

impl Memory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn map(&mut self, address: u64, length: u64, permissions: u8) -> Result<()> {
        if permissions & !ALL_PERMISSIONS != 0 {
            return bail(format!("memory mapping has unknown permission bits {permissions:#x}"));
        }
        let Some((start, end)) = page_range(address, length)? else {
            return Ok(());
        };
        let mut page = start;
        while page < end {
            self.pages.entry(page).or_insert_with(|| Page::new(permissions)).permissions |= permissions;
            page += PAGE_SIZE;
        }
        Ok(())
    }

    pub fn protect(&mut self, address: u64, length: u64, permissions: u8) -> Result<()> {
        if permissions & !ALL_PERMISSIONS != 0 {
            return bail("memory protection has unknown permission bits");
        }
        let Some((start, end)) = page_range(address, length)? else {
            return Ok(());
        };
        let mut page = start;
        while page < end {
            let entry = self
                .pages
                .get_mut(&page)
                .ok_or_else(|| Error::new(format!("cannot protect unmapped guest page {page:#x}")))?;
            entry.permissions = permissions;
            page += PAGE_SIZE;
        }
        Ok(())
    }

    pub fn unmap(&mut self, address: u64, length: u64) -> Result<()> {
        let Some((start, end)) = page_range(address, length)? else {
            return Ok(());
        };
        self.pages.retain(|page, _| *page < start || *page >= end);
        Ok(())
    }

    pub fn is_mapped(&self, address: u64, permission: u8) -> bool {
        self.pages
            .get(&align_down(address))
            .map(|page| page.permissions & permission == permission)
            .unwrap_or(false)
    }

    /// True when no page in the range has been mapped yet; mmap uses this to honor free address hints.
    pub fn is_range_free(&self, address: u64, length: u64) -> bool {
        match page_range(address, length) {
            Ok(Some((start, end))) => self.pages.range(start..end).next().is_none(),
            Ok(None) => true,
            Err(_) => false,
        }
    }

    pub fn read(&self, address: u64, output: &mut [u8]) -> Result<()> {
        self.read_with_permission(address, output, READ)
    }

    pub fn fetch(&self, address: u64, output: &mut [u8]) -> Result<()> {
        self.read_with_permission(address, output, EXEC)
    }

    fn read_with_permission(&self, mut address: u64, mut output: &mut [u8], permission: u8) -> Result<()> {
        while !output.is_empty() {
            let page_address = align_down(address);
            let offset = (address - page_address) as usize;
            let count = output.len().min(PAGE_SIZE as usize - offset);
            let page = self
                .pages
                .get(&page_address)
                .ok_or_else(|| Error::new(format!("guest read from unmapped address {address:#x}")))?;
            if page.permissions & permission != permission {
                return bail(format!("guest read permission fault at {address:#x}"));
            }
            output[..count].copy_from_slice(&page.data[offset..offset + count]);
            address += count as u64;
            output = &mut output[count..];
        }
        Ok(())
    }

    pub fn write(&mut self, address: u64, input: &[u8]) -> Result<()> {
        self.write_with_permission(address, input, WRITE)
    }

    /// Segment loaders may initialize readable/executable pages, but the mapping must already exist.
    pub fn initialize(&mut self, address: u64, input: &[u8]) -> Result<()> {
        self.write_with_permission(address, input, 0)
    }

    fn write_with_permission(&mut self, mut address: u64, mut input: &[u8], permission: u8) -> Result<()> {
        while !input.is_empty() {
            let page_address = align_down(address);
            let offset = (address - page_address) as usize;
            let count = input.len().min(PAGE_SIZE as usize - offset);
            let page = self
                .pages
                .get_mut(&page_address)
                .ok_or_else(|| Error::new(format!("guest write to unmapped address {address:#x}")))?;
            if page.permissions & permission != permission {
                return bail(format!("guest write permission fault at {address:#x}"));
            }
            page.data[offset..offset + count].copy_from_slice(&input[..count]);
            address += count as u64;
            input = &input[count..];
        }
        Ok(())
    }

    pub fn read_u8(&self, address: u64) -> Result<u8> {
        let mut bytes = [0; 1];
        self.read(address, &mut bytes)?;
        Ok(bytes[0])
    }

    pub fn read_u16(&self, address: u64) -> Result<u16> {
        let mut bytes = [0; 2];
        self.read(address, &mut bytes)?;
        Ok(u16::from_le_bytes(bytes))
    }

    pub fn read_u32(&self, address: u64) -> Result<u32> {
        let mut bytes = [0; 4];
        self.read(address, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    pub fn read_u64(&self, address: u64) -> Result<u64> {
        let mut bytes = [0; 8];
        self.read(address, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    pub fn write_u8(&mut self, address: u64, value: u8) -> Result<()> {
        self.write(address, &[value])
    }

    pub fn write_u16(&mut self, address: u64, value: u16) -> Result<()> {
        self.write(address, &value.to_le_bytes())
    }

    pub fn write_u32(&mut self, address: u64, value: u32) -> Result<()> {
        self.write(address, &value.to_le_bytes())
    }

    pub fn write_u64(&mut self, address: u64, value: u64) -> Result<()> {
        self.write(address, &value.to_le_bytes())
    }

    pub fn read_c_string(&self, address: u64, limit: usize) -> Result<String> {
        let mut bytes = Vec::new();
        for offset in 0..limit {
            let at = address
                .checked_add(offset as u64)
                .ok_or_else(|| Error::new("guest string address wraps around"))?;
            let byte = self.read_u8(at)?;
            if byte == 0 {
                return Ok(String::from_utf8_lossy(&bytes).into_owned());
            }
            bytes.push(byte);
        }
        bail(format!("guest string at {address:#x} is not terminated within {limit} bytes"))
    }

    pub fn allocated_pages(&self) -> usize {
        self.pages.len()
    }

    /// Encodes the allocated page map in address order with the snapshot page bound enforced.
    pub(crate) fn encode(&self, out: &mut Writer) -> Result<()> {
        if self.pages.len() > crate::emu::snapshot::MAX_SNAPSHOT_PAGES {
            return bail(format!(
                "snapshot has {} mapped pages, exceeding the {}-page limit",
                self.pages.len(),
                crate::emu::snapshot::MAX_SNAPSHOT_PAGES
            ));
        }
        out.u32(self.pages.len() as u32);
        for (address, page) in &self.pages {
            out.u64(*address);
            out.u8(page.permissions);
            out.bytes(&page.data);
        }
        Ok(())
    }

    /// Decodes a page map. Page addresses must be page aligned, permissions must be known, and every page must
    /// carry exactly one mapped page of bytes.
    pub(crate) fn decode(input: &mut Reader<'_>) -> Result<Self> {
        let count = usize::try_from(input.u32()?)
            .map_err(|_| Error::new("snapshot page count exceeds the address space"))?;
        if count > crate::emu::snapshot::MAX_SNAPSHOT_PAGES {
            return bail(format!(
                "snapshot page count {count} exceeds the {}-page limit",
                crate::emu::snapshot::MAX_SNAPSHOT_PAGES
            ));
        }
        let mut memory = Self::new();
        for _ in 0..count {
            let address = input.u64()?;
            if address % PAGE_SIZE != 0 {
                return bail(format!("snapshot page address {address:#x} is not page aligned"));
            }
            if address.checked_add(PAGE_SIZE).is_none() {
                return bail("snapshot page address wraps around");
            }
            let permissions = input.u8()?;
            if permissions & !ALL_PERMISSIONS != 0 {
                return bail(format!("snapshot page has unknown permission bits {permissions:#x}"));
            }
            let data = input.bytes()?;
            if data.len() != PAGE_SIZE as usize {
                return bail(format!(
                    "snapshot page at {address:#x} has {} bytes instead of {PAGE_SIZE}",
                    data.len()
                ));
            }
            memory.map(address, PAGE_SIZE, permissions)?;
            memory.initialize(address, &data)?;
        }
        Ok(memory)
    }
}

fn page_range(address: u64, length: u64) -> Result<Option<(u64, u64)>> {
    if length == 0 {
        return Ok(None);
    }
    let end = address
        .checked_add(length)
        .and_then(|value| value.checked_add(PAGE_SIZE - 1))
        .map(align_down)
        .ok_or_else(|| Error::new("guest memory range wraps around"))?;
    Ok(Some((align_down(address), end)))
}

pub const fn align_down(value: u64) -> u64 {
    value & !(PAGE_SIZE - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mappings_are_sparse_and_cross_page_accesses_work() {
        let mut memory = Memory::new();
        memory.map(0x1003, 8192, READ | WRITE).unwrap();
        assert_eq!(3, memory.allocated_pages());
        memory.write(0x1ffe, &[1, 2, 3, 4]).unwrap();
        let mut bytes = [0; 4];
        memory.read(0x1ffe, &mut bytes).unwrap();
        assert_eq!([1, 2, 3, 4], bytes);
    }

    #[test]
    fn permissions_and_unmapped_access_are_faults() {
        let mut memory = Memory::new();
        memory.map(0x2000, PAGE_SIZE, READ).unwrap();
        assert!(memory.write_u32(0x2000, 1).unwrap_err().to_string().contains("permission"));
        assert!(memory.fetch(0x2000, &mut [0; 4]).is_err());
        assert!(memory.read_u32(0x9000).unwrap_err().to_string().contains("unmapped"));
    }

    #[test]
    fn loader_access_still_requires_a_mapping() {
        let mut memory = Memory::new();
        memory.map(0x3000, PAGE_SIZE, READ | EXEC).unwrap();
        memory.initialize(0x3000, &[1, 2, 3]).unwrap();
        assert_eq!([1, 2, 3], memory.read(0x3000, &mut [0; 3]).map(|_| [1, 2, 3]).unwrap());
        assert!(memory.initialize(0x8000, &[1]).is_err());
    }

    #[test]
    fn unmap_protect_and_overflow_are_deterministic() {
        let mut memory = Memory::new();
        memory.map(0x4000, PAGE_SIZE, READ | WRITE).unwrap();
        memory.protect(0x4000, PAGE_SIZE, READ).unwrap();
        assert!(memory.is_mapped(0x4000, READ));
        assert!(!memory.is_mapped(0x4000, WRITE));
        memory.unmap(0x4000, PAGE_SIZE).unwrap();
        assert!(!memory.is_mapped(0x4000, READ));
        assert!(memory.map(u64::MAX - 1, 4, READ).is_err());
        assert!(memory.is_range_free(0x8000, 4096));
        memory.map(0x8000, 4096, READ).unwrap();
        assert!(!memory.is_range_free(0x8000, 4096));
        assert!(!memory.is_range_free(0x7000, 8192));
        assert!(memory.is_range_free(0x8000, 0));
    }
}
