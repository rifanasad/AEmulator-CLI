//! Bounded little-endian primitive codec for the snapshot file format.
//!
//! The reader never allocates from an untrusted length without a matching remaining-byte check, and the writer is
//! a plain accumulator, so encoding is deterministic and decoding is fail-closed: truncated, trailing, or oversized
//! payloads are errors instead of clamped guesses.

use crate::error::{bail, Result};

pub(crate) const CODEC_U64_SIZE: usize = 8;
pub(crate) const CODEC_U32_SIZE: usize = 4;

/// A bounded append-only byte writer with fixed little-endian primitives.
#[derive(Debug, Clone, Default)]
pub(crate) struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn boolean(&mut self, value: bool) {
        self.bytes.push(u8::from(value));
    }

    /// Writes a `u32`-length-prefixed byte slice; the caller must bound the length before calling.
    pub(crate) fn bytes(&mut self, value: &[u8]) {
        self.u32(value.len() as u32);
        self.bytes.extend_from_slice(value);
    }
}

/// A fail-closed reader over an immutable byte view. Every fixed primitive consumes exactly its ABI size.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(count)
            .ok_or_else(|| crate::Error::new("snapshot codec position wraps around"))?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| crate::Error::new("snapshot codec input ends before a fixed-size field"))?;
        self.position = end;
        Ok(slice)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(CODEC_U32_SIZE)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(crate) fn i32(&mut self) -> Result<i32> {
        let bytes = self.take(CODEC_U32_SIZE)?;
        Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(CODEC_U64_SIZE)?.try_into().expect("eight bytes"),
        ))
    }

    pub(crate) fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(
            self.take(CODEC_U64_SIZE)?.try_into().expect("eight bytes"),
        ))
    }

    pub(crate) fn boolean(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            value => bail(format!("snapshot codec boolean must be 0 or 1, not {value}")),
        }
    }

    /// Reads a length-prefixed byte slice. A length larger than the remaining input is an error, never a
    /// zero-filled guess.
    pub(crate) fn bytes(&mut self) -> Result<Vec<u8>> {
        let length = usize::try_from(self.u32()?).map_err(|_| crate::Error::new("snapshot codec length exceeds usize"))?;
        if length > self.remaining() {
            return bail(format!(
                "snapshot codec length {length} exceeds the {} remaining bytes",
                self.remaining()
            ));
        }
        Ok(self.take(length)?.to_vec())
    }

    /// Fails when any untrailed bytes remain after the payload, so a wrong-version or padded file is rejected.
    pub(crate) fn finish(&self) -> Result<()> {
        if self.remaining() != 0 {
            return bail(format!("snapshot codec input has {} trailing bytes", self.remaining()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Reader, Writer};

    #[test]
    fn primitives_round_trip_little_endian() {
        let mut writer = Writer::new();
        writer.u8(9);
        writer.u32(0xdead_beef);
        writer.u64(0x0123_4567_89ab_cdef);
        writer.boolean(true);
        writer.bytes(b"payload");
        let mut reader = Reader::new(writer.bytes());
        assert_eq!(9, reader.u8().unwrap());
        assert_eq!(0xdead_beef, reader.u32().unwrap());
        assert_eq!(0x0123_4567_89ab_cdef, reader.u64().unwrap());
        assert!(reader.boolean().unwrap());
        assert_eq!(b"payload", reader.bytes().unwrap().as_slice());
        reader.finish().unwrap();

        let negative = (-5i64).to_le_bytes();
        let mut reader = Reader::new(&negative);
        assert_eq!(-5, reader.i64().unwrap());
    }

    #[test]
    fn codec_rejects_truncated_trailing_and_oversized_slices() {
        let mut reader = Reader::new(&[1, 2]);
        assert!(reader.u32().is_err());

        let mut reader = Reader::new(&[0, 0, 0, 5, 1, 2]);
        assert_eq!(5, reader.u32().unwrap());
        assert!(reader.bytes().is_err(), "a declared length past the remaining bytes must fault");

        let mut writer = Writer::new();
        writer.bytes(b"abc");
        let mut reader = Reader::new(writer.bytes());
        assert_eq!(3, reader.u32().unwrap());
        assert_eq!(b"abc", reader.bytes().unwrap().as_slice());
        reader.finish().unwrap();

        let mut reader = Reader::new(&[1, 2]);
        reader.u8().unwrap();
        assert!(reader.finish().is_err());
    }
}