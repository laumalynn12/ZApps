//! From-scratch bit-level AArch64 (ARM64) instruction decoder.

use crate::arch::DecodedInsn;

const COND_NAMES: [&str; 16] = [
    "EQ", "NE", "CS", "CC", "MI", "PL", "VS", "VC",
    "HI", "LS", "GE", "LT", "GT", "LE", "AL", "NV",
];

fn xreg(r: u32) -> &'static str {
    const REGS: [&str; 32] = [
        "X0", "X1", "X2", "X3", "X4", "X5", "X6", "X7",
        "X8", "X9", "X10", "X11", "X12", "X13", "X14", "X15",
        "X16", "X17", "X18", "X19", "X20", "X21", "X22", "X23",
        "X24", "X25", "X26", "X27", "X28", "X29", "X30", "XZR",
    ];
    REGS[(r & 31) as usize]
}

fn xreg_sp(r: u32) -> &'static str {
    if (r & 31) == 31 { "SP" } else { xreg(r) }
}

fn wreg(r: u32) -> &'static str {
    const REGS: [&str; 32] = [
        "W0", "W1", "W2", "W3", "W4", "W5", "W6", "W7",
        "W8", "W9", "W10", "W11", "W12", "W13", "W14", "W15",
        "W16", "W17", "W18", "W19", "W20", "W21", "W22", "W23",
        "W24", "W25", "W26", "W27", "W28", "W29", "W30", "WZR",
    ];
    REGS[(r & 31) as usize]
}

fn wreg_sp(r: u32) -> &'static str {
    if (r & 31) == 31 { "WSP" } else { wreg(r) }
}

fn sign_extend(val: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val as i64) << shift) >> shift
}

pub fn decode_a64(va: u64, w: u32) -> DecodedInsn {
    let raw = w.to_le_bytes();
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

    // Unconditional branch / call: B / BL (bits 30..26 = 00101)
    if (w & 0x7C00_0000) == 0x1400_0000 {
        let is_call = (w & 0x8000_0000) != 0;
        let imm26 = sign_extend(w & 0x03FF_FFFF, 26) << 2;
        let target = (va as i64).wrapping_add(imm26) as u64;
        out.mnemonic = if is_call { "BL" } else { "B" }.to_string();
        out.operands = format!("0x{target:X}");
        out.branch_target = Some(target);
        out.is_call = is_call;
        return out;
    }

    // Conditional branch: B.cond (bits 31..24 = 01010100, bit 4 = 0)
    if (w & 0xFF00_0010) == 0x5400_0000 {
        let cond = COND_NAMES[(w & 0xF) as usize];
        let imm19 = sign_extend((w >> 5) & 0x7_FFFF, 19) << 2;
        let target = (va as i64).wrapping_add(imm19) as u64;
        out.mnemonic = format!("B.{cond}");
        out.operands = format!("0x{target:X}");
        out.branch_target = Some(target);
        out.is_cond_branch = true;
        return out;
    }

    // CBZ / CBNZ (bits 30..25 = 011010)
    if (w & 0x7E00_0000) == 0x3400_0000 {
        let sf = (w >> 31) != 0;
        let nz = (w & 0x0100_0000) != 0;
        let rt = w & 0x1F;
        let imm19 = sign_extend((w >> 5) & 0x7_FFFF, 19) << 2;
        let target = (va as i64).wrapping_add(imm19) as u64;
        out.mnemonic = if nz { "CBNZ" } else { "CBZ" }.to_string();
        out.operands = format!("{}, 0x{target:X}", if sf { xreg(rt) } else { wreg(rt) });
        out.branch_target = Some(target);
        out.is_cond_branch = true;
        return out;
    }

    // TBZ / TBNZ (bits 30..25 = 011011)
    if (w & 0x7E00_0000) == 0x3600_0000 {
        let nz = (w & 0x0100_0000) != 0;
        let b5 = (w >> 31) & 1;
        let b40 = (w >> 19) & 0x1F;
        let bit = (b5 << 5) | b40;
        let rt = w & 0x1F;
        let imm14 = sign_extend((w >> 5) & 0x3FFF, 14) << 2;
        let target = (va as i64).wrapping_add(imm14) as u64;
        out.mnemonic = if nz { "TBNZ" } else { "TBZ" }.to_string();
        out.operands = format!(
            "{}, #{bit}, 0x{target:X}",
            if b5 != 0 { xreg(rt) } else { wreg(rt) }
        );
        out.branch_target = Some(target);
        out.is_cond_branch = true;
        return out;
    }

    // Unconditional branch register: BR / BLR / RET
    if (w & 0xFE0F_FC1F) == 0xD600_0000 || w == 0xD65F_03C0 {
        let opc = (w >> 21) & 0xF;
        let rn = (w >> 5) & 0x1F;
        match opc {
            0 => {
                out.mnemonic = "BR".to_string();
                out.operands = xreg(rn).to_string();
                return out;
            }
            1 => {
                out.mnemonic = "BLR".to_string();
                out.operands = xreg(rn).to_string();
                out.is_call = true;
                return out;
            }
            2 => {
                out.mnemonic = "RET".to_string();
                out.operands = if rn == 30 { String::new() } else { xreg(rn).to_string() };
                out.is_ret = true;
                return out;
            }
            _ => {}
        }
    }

    // Hints & NOP / PACIASP / AUTIASP
    if (w & 0xFFFF_F01F) == 0xD503_201F {
        let crm_op2 = (w >> 5) & 0x7F;
        out.mnemonic = match crm_op2 {
            0 => "NOP",
            25 => "PACIASP",
            29 => "AUTIASP",
            27 => "PACIBSP",
            31 => "AUTIBSP",
            _ => "HINT",
        }
        .to_string();
        out.operands = if out.mnemonic == "HINT" {
            format!("#{crm_op2}")
        } else {
            String::new()
        };
        return out;
    }

    // SVC #imm
    if (w & 0xFFE0_001F) == 0xD400_0001 {
        let imm16 = (w >> 5) & 0xFFFF;
        out.mnemonic = "SVC".to_string();
        out.operands = format!("#0x{imm16:X}");
        return out;
    }

    // ADR / ADRP (bits 28..24 = 10000)
    if (w & 0x1F00_0000) == 0x1000_0000 {
        let is_adrp = (w & 0x8000_0000) != 0;
        let immlo = (w >> 29) & 0x3;
        let immhi = (w >> 5) & 0x7_FFFF;
        let imm = sign_extend((immhi << 2) | immlo, 21);
        let rd = (w & 0x1F) as u8;
        if is_adrp {
            let page = ((va & !0xFFF) as i64).wrapping_add(imm << 12) as u64;
            out.mnemonic = "ADRP".to_string();
            out.operands = format!("{}, 0x{page:X}", xreg(rd as u32));
            out.adrp_reg = Some((rd, page));
        } else {
            let target = (va as i64).wrapping_add(imm) as u64;
            out.mnemonic = "ADR".to_string();
            out.operands = format!("{}, 0x{target:X}", xreg(rd as u32));
            out.literal_va = Some(target);
        }
        return out;
    }

    // Add/Sub Immediate (bits 28..23 = 100010)
    if (w & 0x1F80_0000) == 0x1100_0000 {
        let sf = (w >> 31) != 0;
        let sub = (w & 0x4000_0000) != 0;
        let set_flags = (w & 0x2000_0000) != 0;
        let shift12 = ((w >> 22) & 0x3) == 1;
        let imm12 = ((w >> 10) & 0xFFF) as i64;
        let eff = if shift12 { imm12 << 12 } else { imm12 };
        let rn = (w >> 5) & 0x1F;
        let rd = w & 0x1F;
        let r_fn = if sf { xreg_sp } else { wreg_sp };

        if set_flags && rd == 31 {
            out.mnemonic = if sub { "CMP" } else { "CMN" }.to_string();
            out.operands = format!("{}, #0x{eff:X}", r_fn(rn));
        } else if !sub && !set_flags && eff == 0 && (rd == 31 || rn == 31) {
            out.mnemonic = "MOV".to_string();
            out.operands = format!("{}, {}", r_fn(rd), r_fn(rn));
        } else {
            out.mnemonic = match (sub, set_flags) {
                (false, false) => "ADD",
                (false, true) => "ADDS",
                (true, false) => "SUB",
                (true, true) => "SUBS",
            }
            .to_string();
            out.operands = format!("{}, {}, #0x{eff:X}", r_fn(rd), r_fn(rn));
        }
        if sf && !set_flags {
            let signed_eff = if sub { -eff } else { eff };
            out.add_imm_pair = Some((rd as u8, rn as u8, signed_eff));
        }
        return out;
    }

    // Move wide immediate: MOVN / MOVZ / MOVK (bits 28..23 = 100101)
    if (w & 0x1F80_0000) == 0x1280_0000 {
        let sf = (w >> 31) != 0;
        let opc = (w >> 29) & 0x3;
        let hw = ((w >> 21) & 0x3) * 16;
        let imm16 = (w >> 5) & 0xFFFF;
        let rd = w & 0x1F;
        let reg = if sf { xreg(rd) } else { wreg(rd) };
        let mnem = match opc {
            0 => "MOVN",
            2 => if hw == 0 { "MOV" } else { "MOVZ" },
            3 => "MOVK",
            _ => ".inst",
        };
        if mnem != ".inst" {
            out.mnemonic = mnem.to_string();
            out.operands = if hw == 0 || mnem == "MOV" {
                format!("{reg}, #0x{imm16:X}")
            } else {
                format!("{reg}, #0x{imm16:X}, LSL #{hw}")
            };
            return out;
        }
    }

    // Logical immediate: AND / ORR / EOR / ANDS (bits 28..23 = 100100)
    if (w & 0x1F80_0000) == 0x1200_0000 {
        let sf = (w >> 31) != 0;
        let opc = (w >> 29) & 0x3;
        let rn = (w >> 5) & 0x1F;
        let rd = w & 0x1F;
        let r_fn = if sf { xreg } else { wreg };
        let mnem = match opc {
            0 => "AND",
            1 => "ORR",
            2 => "EOR",
            _ => if rd == 31 { "TST" } else { "ANDS" },
        };
        let immr = (w >> 16) & 0x3F;
        let imms = (w >> 10) & 0x3F;
        out.mnemonic = mnem.to_string();
        if mnem == "TST" {
            out.operands = format!("{}, #mask({immr},{imms})", r_fn(rn));
        } else {
            out.operands = format!("{}, {}, #mask({immr},{imms})", r_fn(rd), r_fn(rn));
        }
        return out;
    }

    // Data-processing shifted register: ADD/SUB/ORR/AND/EOR/MOV (bits 28..24 = 01011 or 01010)
    if (w & 0x1F20_0000) == 0x0B00_0000 {
        let sf = (w >> 31) != 0;
        let sub = (w & 0x4000_0000) != 0;
        let set_flags = (w & 0x2000_0000) != 0;
        let rm = (w >> 16) & 0x1F;
        let rn = (w >> 5) & 0x1F;
        let rd = w & 0x1F;
        let imm6 = (w >> 10) & 0x3F;
        let r_fn = if sf { xreg } else { wreg };
        if set_flags && rd == 31 {
            out.mnemonic = if sub { "CMP" } else { "CMN" }.to_string();
            out.operands = format!("{}, {}", r_fn(rn), r_fn(rm));
        } else {
            out.mnemonic = match (sub, set_flags) {
                (false, false) => "ADD",
                (false, true) => "ADDS",
                (true, false) => "SUB",
                (true, true) => "SUBS",
            }
            .to_string();
            out.operands = if imm6 == 0 {
                format!("{}, {}, {}", r_fn(rd), r_fn(rn), r_fn(rm))
            } else {
                format!("{}, {}, {}, LSL #{imm6}", r_fn(rd), r_fn(rn), r_fn(rm))
            };
        }
        return out;
    }
    if (w & 0x1F00_0000) == 0x0A00_0000 {
        let sf = (w >> 31) != 0;
        let opc = (w >> 29) & 0x3;
        let n_bit = (w >> 21) & 1;
        let rm = (w >> 16) & 0x1F;
        let rn = (w >> 5) & 0x1F;
        let rd = w & 0x1F;
        let r_fn = if sf { xreg } else { wreg };
        if opc == 1 && n_bit == 0 && rn == 31 {
            out.mnemonic = "MOV".to_string();
            out.operands = format!("{}, {}", r_fn(rd), r_fn(rm));
            return out;
        }
        out.mnemonic = match (opc, n_bit) {
            (0, 0) => "AND",
            (0, 1) => "BIC",
            (1, 0) => "ORR",
            (1, 1) => "ORN",
            (2, 0) => "EOR",
            (2, 1) => "EON",
            (3, 0) => if rd == 31 { "TST" } else { "ANDS" },
            _ => "BICS",
        }
        .to_string();
        out.operands = if out.mnemonic == "TST" {
            format!("{}, {}", r_fn(rn), r_fn(rm))
        } else {
            format!("{}, {}, {}", r_fn(rd), r_fn(rn), r_fn(rm))
        };
        return out;
    }

    // LDR literal (PC-relative): bits 29..24 = 011000
    if (w & 0x3F00_0000) == 0x1800_0000 {
        let opc = (w >> 30) & 0x3;
        let imm19 = sign_extend((w >> 5) & 0x7_FFFF, 19) << 2;
        let target = (va as i64).wrapping_add(imm19) as u64;
        let rt = w & 0x1F;
        let is_simd = (w & 0x0400_0000) != 0;
        out.mnemonic = if opc == 2 && !is_simd { "LDRSW" } else { "LDR" }.to_string();
        let reg = if is_simd {
            format!("Q{rt}")
        } else if opc == 1 {
            xreg(rt).to_string()
        } else {
            wreg(rt).to_string()
        };
        out.operands = format!("{reg}, 0x{target:X}");
        out.literal_va = Some(target);
        return out;
    }

    // Load/Store Register (unsigned offset): bits 29..24 = 111001
    if (w & 0x3B00_0000) == 0x3900_0000 {
        let size = (w >> 30) & 0x3;
        let is_simd = (w & 0x0400_0000) != 0;
        let opc = (w >> 22) & 0x3;
        let imm12 = ((w >> 10) & 0xFFF) as i64;
        let scale = if is_simd && opc >= 2 { 4 } else { size };
        let offset = imm12 << scale;
        let rn = (w >> 5) & 0x1F;
        let rt = w & 0x1F;

        let mnem = if is_simd {
            if (opc & 1) != 0 { "LDR" } else { "STR" }
        } else {
            match (size, opc) {
                (0, 0) => "STRB",
                (0, 1) => "LDRB",
                (0, 2) => "LDRSB",
                (0, 3) => "LDRSB",
                (1, 0) => "STRH",
                (1, 1) => "LDRH",
                (1, 2) => "LDRSH",
                (1, 3) => "LDRSH",
                (2, 0) | (3, 0) => "STR",
                (2, 1) | (3, 1) => "LDR",
                (2, 2) => "LDRSW",
                _ => "LDR",
            }
        };
        let rt_name = if is_simd {
            let p = match (size, opc >= 2) {
                (_, true) => "Q",
                (3, false) => "D",
                (2, false) => "S",
                (1, false) => "H",
                _ => "B",
            };
            format!("{p}{rt}")
        } else if size == 3 || (opc == 2 && size < 3) {
            xreg(rt).to_string()
        } else {
            wreg(rt).to_string()
        };
        out.mnemonic = mnem.to_string();
        out.operands = if offset == 0 {
            format!("{rt_name}, [{}]", xreg_sp(rn))
        } else {
            format!("{rt_name}, [{}, #0x{offset:X}]", xreg_sp(rn))
        };
        if !is_simd {
            out.mem_base_imm = Some((rn as u8, offset));
        }
        return out;
    }

    // Load/Store Pair: LDP / STP (bits 29..25 = 10100 or 10101)
    if (w & 0x3A00_0000) == 0x2800_0000 {
        let opc = (w >> 30) & 0x3;
        let is_simd = (w & 0x0400_0000) != 0;
        let mode = (w >> 23) & 0x3;
        let is_load = ((w >> 22) & 1) != 0;
        let imm7 = sign_extend((w >> 15) & 0x7F, 7);
        let rt2 = (w >> 10) & 0x1F;
        let rn = (w >> 5) & 0x1F;
        let rt = w & 0x1F;
        let scale = if is_simd { opc + 2 } else if (opc & 2) != 0 { 3 } else { 2 };
        let off = imm7 << scale;
        let r_fn = if is_simd {
            if scale == 4 { "Q" } else if scale == 3 { "D" } else { "S" }
        } else {
            ""
        };
        let fmt_r = |r: u32| -> String {
            if !r_fn.is_empty() {
                format!("{r_fn}{r}")
            } else if (opc & 2) != 0 {
                xreg(r).to_string()
            } else {
                wreg(r).to_string()
            }
        };
        out.mnemonic = if is_load { "LDP" } else { "STP" }.to_string();
        let addr = match mode {
            1 => format!("[{}], #{off}", xreg_sp(rn)),
            3 => format!("[{}, #{off}]!", xreg_sp(rn)),
            _ => {
                if off == 0 {
                    format!("[{}]", xreg_sp(rn))
                } else {
                    format!("[{}, #{off}]", xreg_sp(rn))
                }
            }
        };
        out.operands = format!("{}, {}, {addr}", fmt_r(rt), fmt_r(rt2));
        return out;
    }

    // Data-processing 2-source/3-source common instructions: MADD/MUL, SDIV/UDIV, CSEL
    if (w & 0x1F80_0000) == 0x1B00_0000 && ((w >> 21) & 7) == 0 {
        let sf = (w >> 31) != 0;
        let rm = (w >> 16) & 0x1F;
        let ra = (w >> 10) & 0x1F;
        let rn = (w >> 5) & 0x1F;
        let rd = w & 0x1F;
        let r_fn = if sf { xreg } else { wreg };
        if ra == 31 && ((w >> 15) & 1) == 0 {
            out.mnemonic = "MUL".to_string();
            out.operands = format!("{}, {}, {}", r_fn(rd), r_fn(rn), r_fn(rm));
            return out;
        }
    }

    out
}

/// Fast zero-alloc check for AArch64 function prologues (`PACIASP`, `STP X29, X30, [SP, #...]!`).
pub fn is_a64_prologue(w: u32) -> bool {
    if w == 0xD503_233F || w == 0xD503_237F {
        return true; // PACIASP / PACIBSP
    }
    // STP X29, X30, [SP, #imm]! -> bits: 10 101 0 0 11 0 imm7 11110(X30) 11111(SP) 11101(X29)
    (w & 0xFFC0_7FFF) == 0xA980_7BFD
}

/// Fast zero-alloc check for `BL imm26` call target.
pub fn fast_a64_bl_target(va: u64, w: u32) -> Option<u64> {
    if (w & 0xFC00_0000) == 0x9400_0000 {
        let imm26 = sign_extend(w & 0x03FF_FFFF, 26) << 2;
        return Some((va as i64).wrapping_add(imm26) as u64);
    }
    None
}

/// Fast zero-alloc check for ANY direct branch (`B`, `BL`, `B.cond`, `CBZ/NZ`, `TBZ/NZ`).
pub fn fast_a64_branch_target(va: u64, w: u32) -> Option<(u64, bool)> {
    if (w & 0x7C00_0000) == 0x1400_0000 {
        let is_call = (w & 0x8000_0000) != 0;
        let imm26 = sign_extend(w & 0x03FF_FFFF, 26) << 2;
        return Some(((va as i64).wrapping_add(imm26) as u64, is_call));
    }
    if (w & 0xFF00_0010) == 0x5400_0000 || (w & 0x7E00_0000) == 0x3400_0000 {
        let imm19 = sign_extend((w >> 5) & 0x7_FFFF, 19) << 2;
        return Some(((va as i64).wrapping_add(imm19) as u64, false));
    }
    if (w & 0x7E00_0000) == 0x3600_0000 {
        let imm14 = sign_extend((w >> 5) & 0x3FFF, 14) << 2;
        return Some(((va as i64).wrapping_add(imm14) as u64, false));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a64_prologue_adrp_add_bl_ret() {
        // STP X29, X30, [SP, #-16]! -> 0xA9BF7BFD
        let stp = decode_a64(0x1000, 0xA9BF_7BFD);
        assert_eq!(stp.mnemonic, "STP");
        assert!(is_a64_prologue(0xA9BF_7BFD));

        // ADRP X0, 0x4000 from va=0x1004 (immhi=0, immlo=3 => +3 pages from 0x1000 = 0x4000)
        let adrp_word = 0x9000_0000 | (3 << 29);
        let adrp = decode_a64(0x1004, adrp_word);
        assert_eq!(adrp.mnemonic, "ADRP");
        assert_eq!(adrp.adrp_reg, Some((0, 0x4000)));

        // BL 0x2000 from va=0x1008 -> delta +0xFF8 (>>2 = 0x3FE)
        let bl = decode_a64(0x1008, 0x9400_03FE);
        assert_eq!(bl.mnemonic, "BL");
        assert!(bl.is_call);
        assert_eq!(bl.branch_target, Some(0x2000));

        // RET -> 0xD65F03C0
        let ret = decode_a64(0x100C, 0xD65F_03C0);
        assert_eq!(ret.mnemonic, "RET");
        assert!(ret.is_ret);
    }
}
