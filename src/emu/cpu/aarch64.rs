//! AArch64 architectural register state and additional compiler-oriented instruction forms.

pub mod extra;

use crate::emu::codec::{Reader, Writer};
use crate::error::Result;

/// N, Z, C and V occupy bits 31..28 of PSTATE; only those four bits are stored here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Nzcv {
    pub negative: bool,
    pub zero: bool,
    pub carry: bool,
    pub overflow: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Registers {
    x: [u64; 31],
    v: [[u64; 2]; 32],
    pub sp: u64,
    pub pc: u64,
    pub tpidr: u64,
    pub nzcv: Nzcv,
    /// Address reserved by a load-exclusive instruction for the matching store-exclusive. The single-core
    /// cooperative scheduler clears it on every thread switch, which keeps LL/SC loops correct without preemption.
    pub exclusive: Option<u64>,
}

impl Registers {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register 31 reads as XZR in an integer-register context.
    pub fn x(&self, index: u8) -> u64 {
        if index == 31 {
            0
        } else {
            self.x.get(index as usize).copied().unwrap_or(0)
        }
    }

    /// Writes to register 31 are discarded in an integer-register context. Invalid indexes are ignored; the decoder
    /// can only produce five-bit indexes, so this cannot hide malformed guest input.
    pub fn set_x(&mut self, index: u8, value: u64) {
        if index < 31 {
            self.x[index as usize] = value;
        }
    }

    pub fn v(&self, index: u8) -> [u64; 2] {
        self.v.get(index as usize).copied().unwrap_or([0; 2])
    }

    pub fn set_v(&mut self, index: u8, value: [u64; 2]) {
        if index < 32 {
            self.v[index as usize] = value;
        }
    }

    /// Snapshot codec for the architectural register state: 31 integer words, 32 NEON pairs, sp/pc/tpidr, PSTATE
    /// bits, and the optional exclusive address. Register 31 is XZR and is not encoded.
    pub(crate) fn encode(&self, out: &mut Writer) {
        for index in 0..31 {
            out.u64(self.x[index]);
        }
        for vector in &self.v {
            out.u64(vector[0]);
            out.u64(vector[1]);
        }
        out.u64(self.sp);
        out.u64(self.pc);
        out.u64(self.tpidr);
        out.boolean(self.nzcv.negative);
        out.boolean(self.nzcv.zero);
        out.boolean(self.nzcv.carry);
        out.boolean(self.nzcv.overflow);
        out.boolean(self.exclusive.is_some());
        if let Some(address) = self.exclusive {
            out.u64(address);
        }
    }

    pub(crate) fn decode(input: &mut Reader<'_>) -> Result<Self> {
        let mut registers = Self::new();
        for index in 0..31 {
            registers.x[index] = input.u64()?;
        }
        for index in 0..32 {
            let low = input.u64()?;
            let high = input.u64()?;
            registers.v[index] = [low, high];
        }
        registers.sp = input.u64()?;
        registers.pc = input.u64()?;
        registers.tpidr = input.u64()?;
        registers.nzcv = Nzcv {
            negative: input.boolean()?,
            zero: input.boolean()?,
            carry: input.boolean()?,
            overflow: input.boolean()?,
        };
        if input.boolean()? {
            registers.exclusive = Some(input.u64()?);
        } else {
            registers.exclusive = None;
        }
        Ok(registers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_file_has_31_registers_sp_pc_and_xzr() {
        let mut registers = Registers::new();
        registers.set_x(0, 42);
        registers.set_x(30, 0x1234);
        registers.set_x(31, u64::MAX);
        registers.sp = 0x8000;
        registers.pc = 0x40_0000;
        assert_eq!(42, registers.x(0));
        assert_eq!(0x1234, registers.x(30));
        assert_eq!(0, registers.x(31));
        assert_eq!(0x8000, registers.sp);
        assert_eq!(0x40_0000, registers.pc);
    }

    #[test]
    fn nzcv_stores_the_four_arithmetic_flags() {
        let flags = Nzcv {
            negative: true,
            zero: false,
            carry: true,
            overflow: false,
        };
        let mut registers = Registers::new();
        registers.nzcv = flags;
        assert!(registers.nzcv.negative);
        assert!(!registers.nzcv.zero);
        assert!(registers.nzcv.carry);
        assert!(!registers.nzcv.overflow);
    }
}
