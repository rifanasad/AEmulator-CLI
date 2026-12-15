//! Checked ELF64 little-endian parsing for AArch64 guest programs.

use crate::error::{bail, Error, Result};

const ELF_HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const EM_AARCH64: u16 = 183;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub elf_type: u16,
    pub entry: u64,
    pub program_offset: u64,
    pub program_entry_size: u16,
    pub program_count: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramHeader {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub virtual_address: u64,
    pub physical_address: u64,
    pub file_size: u64,
    pub memory_size: u64,
    pub align: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elf {
    pub header: Header,
    pub programs: Vec<ProgramHeader>,
}

impl Elf {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < ELF_HEADER_SIZE {
            return bail("ELF file is shorter than its 64-byte header");
        }
        if &bytes[..4] != b"\x7fELF" {
            return bail("ELF magic is missing");
        }
        if bytes[4] != 2 {
            return bail("ELF guest is not 64-bit");
        }
        if bytes[5] != 1 {
            return bail("ELF guest is not little-endian");
        }
        if bytes[6] != 1 {
            return bail("ELF header has an unsupported version");
        }
        let elf_type = u16_at(bytes, 16)?;
        if elf_type != 2 && elf_type != 3 {
            return bail(format!("ELF type {elf_type} is not an executable or shared object"));
        }
        let machine = u16_at(bytes, 18)?;
        if machine != EM_AARCH64 {
            return bail(format!("ELF machine {machine} is not AArch64"));
        }
        if u32_at(bytes, 20)? != 1 {
            return bail("ELF identification version is unsupported");
        }
        let header_size = u16_at(bytes, 52)? as usize;
        if header_size < ELF_HEADER_SIZE {
            return bail("ELF header size is too small");
        }
        let entry_size = u16_at(bytes, 54)? as usize;
        if entry_size < PROGRAM_HEADER_SIZE {
            return bail("ELF program-header entries are too small");
        }
        let program_offset = u64_at(bytes, 32)?;
        let program_count = u16_at(bytes, 56)?;
        let table_size = entry_size
            .checked_mul(program_count as usize)
            .ok_or_else(|| Error::new("ELF program-header table size wraps around"))?;
        let table_start = usize::try_from(program_offset).map_err(|_| Error::new("ELF program-header offset is too large"))?;
        let table_end = table_start
            .checked_add(table_size)
            .ok_or_else(|| Error::new("ELF program-header table wraps around"))?;
        if table_end > bytes.len() {
            return bail("ELF program-header table extends beyond the file");
        }

        let mut programs = Vec::with_capacity(program_count as usize);
        for index in 0..program_count as usize {
            let at = table_start + index * entry_size;
            let file_size = u64_at(bytes, at + 32)?;
            let memory_size = u64_at(bytes, at + 40)?;
            if file_size > memory_size {
                return bail(format!("ELF segment {index} has more file data than memory space"));
            }
            let offset = u64_at(bytes, at + 8)?;
            let segment_end = offset
                .checked_add(file_size)
                .and_then(|end| usize::try_from(end).ok())
                .ok_or_else(|| Error::new(format!("ELF segment {index} file range wraps around")))?;
            if segment_end > bytes.len() {
                return bail(format!("ELF segment {index} extends beyond the file"));
            }
            programs.push(ProgramHeader {
                kind: u32_at(bytes, at)?,
                flags: u32_at(bytes, at + 4)?,
                offset,
                virtual_address: u64_at(bytes, at + 16)?,
                physical_address: u64_at(bytes, at + 24)?,
                file_size,
                memory_size,
                align: u64_at(bytes, at + 48)?,
            });
        }
        Ok(Elf {
            header: Header {
                elf_type,
                entry: u64_at(bytes, 24)?,
                program_offset,
                program_entry_size: entry_size as u16,
                program_count,
            },
            programs,
        })
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16> {
    let raw = bytes
        .get(at..at + 2)
        .ok_or_else(|| Error::new("ELF field extends beyond the file"))?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    let raw = bytes
        .get(at..at + 4)
        .ok_or_else(|| Error::new("ELF field extends beyond the file"))?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64> {
    let raw = bytes
        .get(at..at + 8)
        .ok_or_else(|| Error::new("ELF field extends beyond the file"))?;
    Ok(u64::from_le_bytes(
        raw.try_into().map_err(|_| Error::new("ELF field has the wrong width"))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        let mut bytes = vec![0; 64 + 56 + 4];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x40_0078u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        let p = 64;
        bytes[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
        bytes[p + 8..p + 16].copy_from_slice(&120u64.to_le_bytes());
        bytes[p + 16..p + 24].copy_from_slice(&0x40_0078u64.to_le_bytes());
        bytes[p + 24..p + 32].copy_from_slice(&0x40_0078u64.to_le_bytes());
        bytes[p + 32..p + 40].copy_from_slice(&4u64.to_le_bytes());
        bytes[p + 40..p + 48].copy_from_slice(&4u64.to_le_bytes());
        bytes[p + 48..p + 56].copy_from_slice(&4u64.to_le_bytes());
        bytes[120..].copy_from_slice(&[0x1f, 0x20, 0x03, 0xd5]);
        bytes
    }

    #[test]
    fn parses_header_and_program_header_from_explicit_bytes() {
        let elf = Elf::parse(&sample()).unwrap();
        assert_eq!(2, elf.header.elf_type);
        assert_eq!(0x40_0078, elf.header.entry);
        assert_eq!(64, elf.header.program_offset);
        assert_eq!(56, elf.header.program_entry_size);
        assert_eq!(1, elf.header.program_count);
        assert_eq!(1, elf.programs.len());
        let program = elf.programs[0];
        assert_eq!(1, program.kind);
        assert_eq!(5, program.flags);
        assert_eq!(120, program.offset);
        assert_eq!(0x40_0078, program.virtual_address);
        assert_eq!(4, program.file_size);
        assert_eq!(4, program.memory_size);
    }

    #[test]
    fn malformed_guest_files_are_rejected_without_panics() {
        assert!(Elf::parse(&[]).is_err());
        let mut wrong_machine = sample();
        wrong_machine[18..20].copy_from_slice(&62u16.to_le_bytes());
        assert!(Elf::parse(&wrong_machine).unwrap_err().to_string().contains("AArch64"));
        let mut truncated_segment = sample();
        truncated_segment[64 + 32..64 + 40].copy_from_slice(&1000u64.to_le_bytes());
        truncated_segment[64 + 40..64 + 48].copy_from_slice(&1000u64.to_le_bytes());
        assert!(Elf::parse(&truncated_segment).is_err());
        let mut oversized_memory = sample();
        oversized_memory[64 + 40..64 + 48].copy_from_slice(&2u64.to_le_bytes());
        assert!(Elf::parse(&oversized_memory).is_err());
    }
}
