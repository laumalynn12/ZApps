//! From-scratch ARMv7 (A32 32-bit fixed-width) instruction decoder.

use crate::arch::DecodedInsn;

const COND_SUFFIX: [&str; 16] = [
    "EQ", "NE", "CS", "CC", "MI", "PL", "VS", "VC",
    "HI", "LS", "GE", "LT", "GT", "LE", "", "NV",
];

fn reg(r: u32) -> &'static str {
    const REGS: [&str; 16] = [
        "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7",
        "R8", "R9", "R10", "R11", "R12", "SP", "LR", "PC",
    ];
    REGS[(r & 15) as usize]
}

fn format_reg_list(mask: u32) -> String {
    let mut parts = Vec::new();
    for r in 0..16 {
        if (mask & (1 << r)) != 0 {
            parts.push(reg(r));
        }
    }
    format!("{{{}}}", parts.join(", "))
}

pub fn decode_a32(va: u64, w: u32) -> DecodedInsn {
    let raw = w.to_le_bytes();
    let cond = (w >> 28) & 0xF;
    let cond_str = COND_SUFFIX[cond as usize];
    let mut out = DecodedInsn {
        va,
        len: 4,
        raw,
        mnemonic: ".inst".to_string(),
        operands: format!("0x{w:08X}"),
        branch_target: None,
        is_call: false,
        is_cond_branch: false,
        is_ret: false,
        adrp_reg: None,
        add_imm_pair: None,
        mem_base_imm: None,
        literal_va: None,
    };

    // BLX imm (cond == 0xF, bits 27..25 = 101)
    if (w & 0xFE00_0000) == 0xFA00_0000 {
        let h = ((w >> 24) & 1) as i64;
        let imm24 = (((w & 0x00FF_FFFF) as i32) << 8) >> 8;
        let offset = (imm24 as i64 * 4) + (h * 2);
        let target = (va as i64 + 8).wrapping_add(offset) as u64;
        out.mnemonic = "BLX".to_string();
        out.operands = format!("0x{target:X}");
        out.branch_target = Some(target);
        out.is_call = true;
        return out;
    }

    // B / BL imm (bits 27..25 = 101)
    if (w & 0x0E00_0000) == 0x0A00_0000 && cond != 0xF {
        let is_call = (w & 0x0100_0000) != 0;
        let imm24 = (((w & 0x00FF_FFFF) as i32) << 8) >> 8;
        let offset = (imm24 as i64) * 4;
        let target = (va as i64 + 8).wrapping_add(offset) as u64;
        out.mnemonic = format!("{}{}", if is_call { "BL" } else { "B" }, cond_str);
        out.operands = format!("0x{target:X}");
        out.branch_target = Some(target);
        out.is_call = is_call;
        out.is_cond_branch = !is_call && cond != 0xE;
        return out;
    }

    // BX Rm / BLX Rm
    if (w & 0x0FFF_FFD0) == 0x012F_FF10 {
        let is_call = (w & 0x20) != 0;
        let rm = w & 0xF;
        out.mnemonic = format!("{}{}", if is_call { "BLX" } else { "BX" }, cond_str);
        out.operands = reg(rm).to_string();
        out.is_call = is_call;
        out.is_ret = !is_call && rm == 14;
        return out;
    }

    // NOP
    if w == 0xE320_F000 {
        out.mnemonic = "NOP".to_string();
        out.operands.clear();
        return out;
    }

    // PUSH / STMDB SP!, {regs} (0x092Dxxxx) & POP / LDMIA SP!, {regs} (0x08BDxxxx)
    if (w & 0x0FFF_0000) == 0x092D_0000 {
        out.mnemonic = format!("PUSH{cond_str}");
        out.operands = format_reg_list(w & 0xFFFF);
        return out;
    }
    if (w & 0x0FFF_0000) == 0x08BD_0000 {
        let mask = w & 0xFFFF;
        out.mnemonic = format!("POP{cond_str}");
        out.operands = format_reg_list(mask);
        out.is_ret = (mask & (1 << 15)) != 0;
        return out;
    }

    // MOVW / MOVT (bits 27..23 = 00110, 22 = 0/1, 21..20 = 00 -> 0x03000000 / 0x03400000)
    if (w & 0x0FB0_0000) == 0x0300_0000 {
        let is_top = (w & 0x0040_0000) != 0;
        let imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF);
        let rd = (w >> 12) & 0xF;
        out.mnemonic = format!("{}{}", if is_top { "MOVT" } else { "MOVW" }, cond_str);
        out.operands = format!("{}, #0x{imm16:X}", reg(rd));
        return out;
    }

    // Data processing immediate / register (bits 27..26 = 00)
    if (w & 0x0C00_0000) == 0x0000_0000 {
        let is_imm = (w & 0x0200_0000) != 0;
        let opc = (w >> 21) & 0xF;
        let rn = (w >> 16) & 0xF;
        let rd = (w >> 12) & 0xF;
        let mnem = match opc {
            0x0 => "AND",
            0x1 => "EOR",
            0x2 => "SUB",
            0x4 => "ADD",
            0xA => "CMP",
            0xC => "ORR",
            0xD => "MOV",
            0xE => "BIC",
            0xF => "MVN",
            _ => "",
        };
        if !mnem.is_empty() {
            out.mnemonic = format!("{mnem}{cond_str}");
            let rhs = if is_imm {
                let imm8 = w & 0xFF;
                let rot = ((w >> 8) & 0xF) * 2;
                let val = imm8.rotate_right(rot);
                if opc == 0x4 && rn == 15 {
                    out.literal_va = Some((va + 8).wrapping_add(val as u64));
                }
                format!("#0x{val:X}")
            } else {
                reg(w & 0xF).to_string()
            };
            out.operands = match opc {
                0xA => format!("{}, {rhs}", reg(rn)),
                0xD | 0xF => format!("{}, {rhs}", reg(rd)),
                _ => format!("{}, {}, {rhs}", reg(rd), reg(rn)),
            };
            return out;
        }
    }

    // LDR / STR immediate (bits 27..26 = 01)
    if (w & 0x0C00_0000) == 0x0400_0000 {
        let is_imm = (w & 0x0200_0000) == 0;
        if is_imm {
            let u = (w & 0x0080_0000) != 0;
            let b = (w & 0x0040_0000) != 0;
            let l = (w & 0x0010_0000) != 0;
            let rn = (w >> 16) & 0xF;
            let rt = (w >> 12) & 0xF;
            let imm12 = (w & 0xFFF) as i64;
            let off = if u { imm12 } else { -imm12 };
            out.mnemonic = format!(
                "{}{}{}",
                if l { "LDR" } else { "STR" },
                if b { "B" } else { "" },
                cond_str
            );
            if l && rn == 15 {
                let target = ((va as i64) + 8 + off) as u64;
                out.operands = format!("{}, [PC, #0x{:X}]", reg(rt), off);
                out.literal_va = Some(target);
            } else {
                out.operands = format!("{}, [{}, #{off}]", reg(rt), reg(rn));
                out.mem_base_imm = Some((rn as u8, off));
            }
            if l && rt == 15 {
                out.is_ret = true;
            }
            return out;
        }
    }

    out
}

pub fn fast_a32_branch_target(va: u64, w: u32) -> Option<(u64, bool)> {
    let cond = (w >> 28) & 0xF;
    if (w & 0xFE00_0000) == 0xFA00_0000 {
        let h = ((w >> 24) & 1) as i64;
        let imm24 = (((w & 0x00FF_FFFF) as i32) << 8) >> 8;
        let target = (va as i64 + 8).wrapping_add(imm24 as i64 * 4 + h * 2) as u64;
        return Some((target, true));
    }
    if (w & 0x0E00_0000) == 0x0A00_0000 && cond != 0xF {
        let is_call = (w & 0x0100_0000) != 0;
        let imm24 = (((w & 0x00FF_FFFF) as i32) << 8) >> 8;
        let target = (va as i64 + 8).wrapping_add(imm24 as i64 * 4) as u64;
        return Some((target, is_call));
    }
    None
}

pub fn is_a32_prologue(w: u32) -> bool {
    // PUSH {..., LR}
    (w & 0x0FFF_4000) == 0x092D_4000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_arm32_push_bl_and_pop_pc() {
        let push = decode_a32(0x1000, 0xE92D_4800); // PUSH {R11, LR}
        assert_eq!(push.mnemonic, "PUSH");
        assert!(is_a32_prologue(0xE92D_4800));

        let pop = decode_a32(0x1004, 0xE8BD_8800); // POP {R11, PC}
        assert_eq!(pop.mnemonic, "POP");
        assert!(pop.is_ret);
    }
}
