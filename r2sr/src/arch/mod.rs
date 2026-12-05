//! Shared decoded instruction structure across ARM64 and ARM32/Thumb decoders.

pub mod arm32;
pub mod arm64;

use crate::binary::elf::Arch;

#[derive(Debug, Clone)]
pub struct DecodedInsn {
    pub va: u64,
    pub len: u8,
    pub raw: [u8; 4],
    pub mnemonic: String,
    pub operands: String,
    pub branch_target: Option<u64>,
    pub is_call: bool,
    pub is_cond_branch: bool,
    pub is_ret: bool,
    pub adrp_reg: Option<(u8, u64)>,
    pub add_imm_pair: Option<(u8, u8, i64)>,
    pub mem_base_imm: Option<(u8, i64)>,
    pub literal_va: Option<u64>,
}

impl DecodedInsn {
    pub fn raw_hex(&self) -> String {
        let mut s = String::with_capacity(self.len as usize * 3);
        for i in 0..self.len as usize {
            if i > 0 {
                s.push(' ');
            }
            use std::fmt::Write;
            let _ = write!(&mut s, "{:02X}", self.raw[i]);
        }
        s
    }

    pub fn fallback(va: u64, bytes: &[u8]) -> Self {
        let len = bytes.len().min(4) as u8;
        let mut raw = [0u8; 4];
        raw[..len as usize].copy_from_slice(&bytes[..len as usize]);
        let word = if len == 4 {
            u32::from_le_bytes(raw)
        } else if len >= 2 {
            u16::from_le_bytes([raw[0], raw[1]]) as u32
        } else {
            raw[0] as u32
        };
        DecodedInsn {
            va,
            len,
            raw,
            mnemonic: if len == 4 { ".inst" } else { ".hword" }.to_string(),
            operands: format!("0x{word:08X}"),
            branch_target: None,
            is_call: false,
            is_cond_branch: false,
            is_ret: false,
            adrp_reg: None,
            add_imm_pair: None,
            mem_base_imm: None,
            literal_va: None,
        }
    }
}

pub fn decode_instruction(arch: Arch, va: u64, bytes: &[u8]) -> DecodedInsn {
    match arch {
        Arch::AArch64 => {
            if bytes.len() < 4 {
                return DecodedInsn::fallback(va, bytes);
            }
            let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            arm64::decode_a64(va, w)
        }
        Arch::Arm32 => {
            if bytes.len() < 4 {
                return DecodedInsn::fallback(va, bytes);
            }
            let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            arm32::decode_a32(va, w)
        }
        _ => DecodedInsn::fallback(va, &bytes[..bytes.len().min(4)]),
    }
}
