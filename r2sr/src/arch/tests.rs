    use super::*;

    #[test]
    fn capstone_decodes_arm64_nop_and_branch() {
        let (mnem, (major, _minor)) = capstone_smoke_arm64_nop().expect("capstone smoke");
        assert_eq!(mnem, "nop");
        assert!(major >= 5);

        let dec = decode_instruction(Arch::AArch64, 0x1004, &0x9400_0003u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "bl");
        assert!(dec.is_call);
        assert!(!dec.is_cond_branch);
        assert_eq!(dec.branch_target, Some(0x1010));
    }

    #[test]
    fn capstone_decodes_x86_64_rip_relative_and_branch() {
        // 0x1000: lea rax, [rip + 0x20] -> 48 8d 05 20 00 00 00 (7 bytes -> 0x1027)
        let lea = [0x48, 0x8D, 0x05, 0x20, 0x00, 0x00, 0x00];
        let dec = decode_instruction_ex(Arch::X86_64, 0x1000, &lea, true, false);
        assert_eq!(dec.mnemonic, "lea");
        assert_eq!(dec.len, 7);
        assert_eq!(dec.literal_va, Some(0x1027));

        // 0x1000: jne 0x1010 -> 75 0e (2 bytes)
        let jne = [0x75, 0x0E];
        let j = decode_instruction_ex(Arch::X86_64, 0x1000, &jne, true, false);
        assert!(j.is_cond_branch);
        assert!(!j.is_call);
        assert_eq!(j.branch_target, Some(0x1010));
    }

    #[test]
    fn capstone_decodes_arm_thumb_blx_and_fallback() {
        // Thumb-2 BLX 0x1010 from 0x1004: F000 E804
        // In Thumb-2, Align(PC=1008,4) + 8 = 0x1010 -> op1=F000 op2=E804 => bytes 00 F0 04 E8
        let blx = [0x00, 0xF0, 0x04, 0xE8];
        let dec = decode_instruction_ex(Arch::Arm, 0x1004, &blx, true, true);
        assert_eq!(dec.mnemonic, "blx");
        assert!(dec.is_call);
        assert!(dec.toggles_thumb);
        assert_eq!(dec.branch_target, Some(0x1010));

        // Unallocated AArch64 opcode (0x00010000) falls back to 4-byte.inst cleanly.
        let bad = decode_instruction_ex(
            Arch::AArch64,
            0x2000,
            &0x0001_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(bad.mnemonic, ".inst");
        assert_eq!(bad.len, 4);
    }

    #[test]
    fn capstone_decodes_big_endian_mips_and_riscv() {
        // MIPS32 BE: jal 0x00401020 -> (0x0C00_0000 | (0x00401020 >> 2) & 0x03FF_FFFF)
        let jal = 0x0C10_0408u32.to_be_bytes();
        let mips = decode_instruction_ex(Arch::Mips32, 0x0040_1000, &jal, false, false);
        assert_eq!(mips.mnemonic, "jal");
        assert!(mips.is_call);
        assert_eq!(mips.branch_target, Some(0x0040_1020));

        // RISC-V64 LE: jal ra, +16 -> 0x0100_00EF
        let rv_jal = 0x0100_00EFu32.to_le_bytes();
        let rv = decode_instruction_ex(Arch::RiscV64, 0x2000, &rv_jal, true, false);
        assert_eq!(rv.mnemonic, "jal");
        assert!(rv.is_call);
        assert_eq!(rv.branch_target, Some(0x2010));

        // RISC-V64 LE conditional branch: beq a0, zero, +8 -> Capstone pseudo "beqz"
        let rv_beq = 0x0005_0463u32.to_le_bytes();
        let rvb = decode_instruction_ex(Arch::RiscV64, 0x2000, &rv_beq, true, false);
        assert_eq!(rvb.mnemonic, "beqz");
        assert!(rvb.is_cond_branch);
        assert_eq!(rvb.branch_target, Some(0x2008));
    }

    #[test]
    fn a64_mem_regs_read_write_and_writeback() {
        // Observed in libUE4.so:
        // 0x331ab78: ldr x8, [x8, x9, lsl #3]
        let dec = decode_instruction(Arch::AArch64, 0x331ab78, &0xf869_7908u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        assert_eq!(dec.a64_regs_read, (1u32 << 8) | (1u32 << 9));
        assert_eq!(dec.a64_regs_written, 1u32 << 8);
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.reg, 8);
        assert_eq!(m.base, 8);
        assert_eq!(m.index, Some(9));
        assert_eq!(m.disp, 0);
        assert!(!m.is_write);
        assert_eq!(m.width_bytes, 8);
        assert!(!m.writeback);
        assert!(!m.pre_index);
        assert_eq!(m.extend, 0);
        assert_eq!(m.shift, 3);
        assert!(!m.is_fp);

        // 0x331ab1c: str x21, [sp, #-48]!  (pre-index writeback of SP)
        let dec = decode_instruction(Arch::AArch64, 0x331ab1c, &0xf81d_0ff5u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "str");
        assert_eq!(dec.a64_regs_read, (1u32 << 21) | (1u32 << 31));
        assert_eq!(dec.a64_regs_written, 1u32 << 31);
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.reg, 21);
        assert_eq!(m.base, 31);
        assert_eq!(m.index, None);
        assert_eq!(m.disp, -48);
        assert!(m.is_write);
        assert!(m.writeback);
        assert!(m.pre_index);

        // 0x331aba4: ldr x21, [sp], #48  (post-index: effective address [sp])
        let dec = decode_instruction(Arch::AArch64, 0x331aba4, &0xf843_07f5u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        assert_eq!(dec.a64_regs_read, 1u32 << 31);
        assert_eq!(dec.a64_regs_written, (1u32 << 21) | (1u32 << 31));
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.reg, 21);
        assert_eq!(m.base, 31);
        assert_eq!(m.disp, 48);
        assert!(m.writeback);
        assert!(!m.pre_index);

        // 0x2e5bbb8: ldp x29, x30, [sp], #272  (post-index pair)
        let dec = decode_instruction(Arch::AArch64, 0x2e5bbb8, &0xa8d1_7bfdu32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldp");
        assert_eq!(
            dec.a64_regs_written,
            (1u32 << 29) | (1u32 << 30) | (1u32 << 31)
        );
        assert_eq!(dec.a64_regs_read, 1u32 << 31);
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.reg, 29);
        assert_eq!(m.reg2, Some(30));
        assert_eq!(m.base, 31);
        assert_eq!(m.disp, 272);
        assert!(m.writeback);
        assert!(!m.pre_index);
        assert_eq!(m.width_bytes, 8);
    }

    #[test]
    fn a64_mem_extend_shift_and_fp_width() {
        // 0x331aacc: ldr w9, [x10, w9, sxtw #2]
        let dec = decode_instruction(Arch::AArch64, 0x331aacc, &0xb869_d949u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.reg, 9);
        assert_eq!(m.base, 10);
        assert_eq!(m.index, Some(9));
        assert_eq!(m.extend, 1); // sxtw
        assert_eq!(m.shift, 2);
        assert_eq!(m.width_bytes, 4);
        assert!(!m.is_fp);

        // 0x331aac4: ldr w8, [x10, x8, lsl #2]  (plain lsl: no extend)
        let dec = decode_instruction(Arch::AArch64, 0x331aac4, &0xb868_7948u32.to_le_bytes());
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.base, 10);
        assert_eq!(m.index, Some(8));
        assert_eq!(m.extend, 0);
        assert_eq!(m.shift, 2);
        assert_eq!(m.width_bytes, 4);

        // 0x334d764: str s0, [sp, #16]  (FP scalar: width 4, not 8)
        let dec = decode_instruction(Arch::AArch64, 0x334d764, &0xbd00_13e0u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "str");
        assert_eq!(dec.a64_regs_read, 1u32 << 31);
        assert_eq!(dec.a64_regs_written, 0);
        let m = dec.mem_op.expect("mem_op");
        assert!(m.is_write);
        assert_eq!(m.width_bytes, 4);
        assert!(m.is_fp);
        assert_eq!(m.fp_reg, Some(0));
        assert_eq!(m.reg, 31); // not a GPR: `reg` keeps its GPR meaning
        assert_eq!(m.base, 31);
        assert_eq!(m.disp, 16);

        // 0x2e6fdd0: ldr q7, [x9, #3984]  (128-bit FP load)
        let dec = decode_instruction(Arch::AArch64, 0x2e6fdd0, &0x3dc3_e527u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 16);
        assert!(m.is_fp);
        assert_eq!(m.fp_reg, Some(7));
        assert_eq!(m.base, 9);
        assert_eq!(m.disp, 3984);

        // Synthetic: ldr q0, [x0]
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0x3dc0_0000u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 16);
        assert!(m.is_fp);
        assert_eq!(m.fp_reg, Some(0));

        // Synthetic: ldrb w0, [x0] — GPR byte load: width 1 even though the
        // destination register is 32-bit wide (mnemonic suffix wins).
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0x3940_0000u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldrb");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 1);
        assert!(!m.is_fp);
        assert_eq!(m.reg, 0);

        // Synthetic: ldr b0, [x0] / ldr h0, [x0] — SIMD&FP narrow loads.
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0x3d40_0000u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 1);
        assert!(m.is_fp);
        assert_eq!(m.fp_reg, Some(0));

        let dec = decode_instruction(Arch::AArch64, 0x1000, &0x7d40_0000u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 2);
        assert!(m.is_fp);
        assert_eq!(m.fp_reg, Some(0));

        // Synthetic: ldp q0, q1, [x0]  (FP pair: reg2 is the FP index)
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0xad40_0400u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldp");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 16);
        assert!(m.is_fp);
        assert_eq!(m.fp_reg, Some(0));
        assert_eq!(m.reg2, Some(1));
    }

    #[test]
    fn a64_adds_subs_cmn_imm_pairs() {
        // adds x0, x1, #3
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0xb100_0c20u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "adds");
        assert_eq!(dec.add_imm_pair, Some((0, 1, 3)));

        // subs x0, x1, #5
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0xf100_1420u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "subs");
        assert_eq!(dec.sub_imm_pair, Some((0, 1, 5)));

        // cmn x2, #7  -> cmp against -7 (ADDS xzr, x2, #7)
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0xb100_1c5fu32.to_le_bytes());
        assert_eq!(dec.mnemonic, "cmn");
        assert_eq!(dec.cmp_imm, Some((2, (-7i64) as u64)));

        // plain cmp still works: cmp x3, #9
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0xf100_247fu32.to_le_bytes());
        assert_eq!(dec.mnemonic, "cmp");
        assert_eq!(dec.cmp_imm, Some((3, 9)));
    }

    #[test]
    fn arm_it_block_condition_preserved() {
        // Thumb: `it eq` (BF08) then `moveq r0, r1` (4608). Streamed, the
        // `it` itself is unconditional and the `mov` keeps cond EQ (0).
        let bytes: [u8; 4] = [0x08, 0xBF, 0x08, 0x46];
        let mut got: Vec<(String, Option<u8>)> = Vec::new();
        scan_instructions(Arch::Arm, true, true, &bytes, 0x1000, |d| {
            got.push((d.mnemonic.clone(), d.cond));
            true
        });
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, "it");
        assert_eq!(got[0].1, None);
        assert_eq!(got[1].0, "moveq");
        assert_eq!(got[1].1, Some(0)); // EQ

        // `ite eq` (BF0A): first insn EQ, second the inverse NE (1).
        let bytes: [u8; 6] = [0x0A, 0xBF, 0x08, 0x46, 0x1A, 0x46];
        let mut got: Vec<(String, Option<u8>)> = Vec::new();
        scan_instructions(Arch::Arm, true, true, &bytes, 0x1000, |d| {
            got.push((d.mnemonic.clone(), d.cond));
            true
        });
        assert_eq!(got.len(), 3);
        assert_eq!(got[1], ("moveq".to_string(), Some(0)));
        assert_eq!(got[2], ("movne".to_string(), Some(1)));

        // The instruction after the block is unconditional again, and a
        // plain Thumb branch keeps the condition from its own encoding.
        let bytes: [u8; 6] = [0x08, 0xBF, 0x08, 0x46, 0x08, 0x46];
        let mut conds: Vec<Option<u8>> = Vec::new();
        scan_instructions(Arch::Arm, true, true, &bytes, 0x1000, |d| {
            conds.push(d.cond);
            true
        });
        assert_eq!(conds, vec![None, Some(0), None]);

        // A lone `moveq` decoded on its own has no IT context: each
        // `decode_instruction_ex` call starts with a fresh IT state (and
        // Capstone's `d.cc()` does not reflect IT blocks in this build),
        // so it reports no condition — IT blocks are only tracked across
        // `scan_instructions`.
        let mov = decode_instruction_ex(Arch::Arm, 0x1002, &[0x08, 0x46], true, true);
        assert_eq!(mov.mnemonic, "mov");
        assert_eq!(mov.cond, None);

        // A32 conditions come from the encoding itself: `moveq r0, r1`.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0x01A0_0001u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "moveq");
        assert_eq!(dec.cond, Some(0));
        assert!(!dec.is_cond_branch);
        // `b.eq +8` is a conditional branch; plain `b +8` is not.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0x0A00_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "beq");
        assert_eq!(dec.cond, Some(0));
        assert!(dec.is_cond_branch);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xEA00_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.cond, None);
        assert!(!dec.is_cond_branch);
    }

    #[test]
    fn arm_thumb_mode_toggle_branches() {
        // `bx Rm` (any register) can switch mode.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE12F_FF1Eu32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "bx");
        assert!(dec.toggles_thumb);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE12F_FF12u32.to_le_bytes(),
            true,
            false,
        );
        assert!(dec.toggles_thumb);
        // `blx Rm` (register form — no immediate target).
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE12F_FF32u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "blx");
        assert!(dec.toggles_thumb);
        assert!(dec.is_indirect_branch);
        assert_eq!(dec.indirect_reg, Some(2));
        // `pop {r4, pc}` (A32) and Thumb `pop {r3, pc}` (0xBD08).
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE8BD_8010u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "pop");
        assert!(dec.toggles_thumb);
        let dec = decode_instruction_ex(Arch::Arm, 0x1000, &[0x08, 0xBD], true, true);
        assert_eq!(dec.mnemonic, "pop");
        assert!(dec.toggles_thumb);
        // `ldm r0, {r1, pc}` also returns through PC.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE890_8002u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "ldm");
        assert!(dec.toggles_thumb);
        // `ldr pc, [r0]` and `mov pc, r0` write PC.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE590_F000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "ldr");
        assert!(dec.toggles_thumb);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE1A0_F000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "mov");
        assert!(dec.toggles_thumb);
        // Direct immediate branches stay in the same mode (and still list
        // PC in `regs_write`, which is why the rule is not "writes PC").
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xEA00_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert!(!dec.toggles_thumb);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xEB00_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert!(!dec.toggles_thumb);
    }

    #[test]
    fn arm_add_pc_imm_form() {
        // `add r1, pc, #8` -> arm_add_pc, NOT add_imm_pair.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE28F_1008u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "add");
        assert_eq!(dec.arm_add_pc, Some((1, 1)));
        assert_eq!(dec.add_imm_pair, None);
        // Plain `add r1, r2, #8` stays an add-immediate pair.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE282_1008u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.add_imm_pair, Some((1, 2, 8)));
        assert_eq!(dec.arm_add_pc, None);
        // `add r1, pc, r2` (register form) is still arm_add_pc.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE08F_1002u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.arm_add_pc, Some((1, 2)));
    }

    #[test]
    fn arm_mem_op_widths_and_writeback() {
        // `ldrb`/`strb` = 1, `ldrh`/`strh` = 2 (was hardcoded 4).
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE5D1_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "ldrb");
        assert_eq!(dec.mem_op.expect("mem_op").width_bytes, 1);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE1D1_00B0u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "ldrh");
        assert_eq!(dec.mem_op.expect("mem_op").width_bytes, 2);
        // `ldrd`/`strd` = 8 with the second register in `reg2`.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE1C2_00D0u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "ldrd");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 8);
        assert_eq!(m.reg, 0);
        assert_eq!(m.reg2, Some(1));
        assert_eq!(m.base, 2);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE1C2_00F8u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "strd");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 8);
        assert_eq!(m.reg2, Some(1));
        assert_eq!(m.disp, 8);
        assert!(m.is_write);
        // Writeback: pre-index keeps the Mem displacement, post-index
        // reports the trailing immediate as the writeback amount.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE5B1_0004u32.to_le_bytes(),
            true,
            false,
        );
        let m = dec.mem_op.expect("mem_op");
        assert!(m.writeback);
        assert!(m.pre_index);
        assert_eq!(m.disp, 4);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE491_0004u32.to_le_bytes(),
            true,
            false,
        );
        let m = dec.mem_op.expect("mem_op");
        assert!(m.writeback);
        assert!(!m.pre_index);
        assert_eq!(m.disp, 4);
        // `ldm`/`stm` (no Mem operand in Capstone): 4 bytes per register,
        // first two listed registers in reg/reg2.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE890_0006u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "ldm");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.reg, m.reg2, m.base, m.width_bytes), (1, Some(2), 0, 4));
        assert!(!m.is_write);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE880_0006u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "stm");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.reg, m.reg2, m.base, m.width_bytes), (1, Some(2), 0, 4));
        assert!(m.is_write);
        // `push`/`pop` are deliberately left without mem_op (stack
        // addressing, not `[base]`).
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE92D_4010u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "push");
        assert_eq!(dec.mem_op, None);
    }

    #[test]
    fn x86_mem_indirect_and_cmp() {
        // `call qword ptr [rax]`: indirect via the Mem base (was None).
        let dec = decode_instruction_ex(Arch::X86_64, 0x1000, &[0xFF, 0x10], true, false);
        assert_eq!(dec.mnemonic, "call");
        assert!(dec.is_call);
        assert!(dec.is_indirect_branch);
        assert_eq!(dec.indirect_reg, Some(0));
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.reg, m.base, m.width_bytes), (31, 0, 8));
        assert!(!m.is_write);
        // `cmp dword ptr [rbp-0x10], 5`: cmp_imm rooted at rbp (was None).
        let dec =
            decode_instruction_ex(Arch::X86_64, 0x1000, &[0x83, 0x7D, 0xF0, 0x05], true, false);
        assert_eq!(dec.mnemonic, "cmp");
        assert_eq!(dec.cmp_imm, Some((5, 5)));
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.base, m.disp, m.width_bytes), (5, -16, 4));
        assert!(!m.is_write);
        // Scaled index: `mov rax, [rbx+rcx*4+0x10]`.
        let dec = decode_instruction_ex(
            Arch::X86_64,
            0x1000,
            &[0x48, 0x8B, 0x44, 0x8B, 0x10],
            true,
            false,
        );
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.reg, 0);
        assert_eq!(m.base, 3);
        assert_eq!(m.index, Some(1));
        assert_eq!(m.shift, 2); // scale 4
        assert_eq!(m.disp, 0x10);
        assert_eq!(m.width_bytes, 8);
        assert_eq!(dec.x86_regs_read, (1u32 << 3) | (1u32 << 1));
        assert_eq!(dec.x86_regs_written, 1u32 << 0);
        // Store: `mov [rax], rcx`.
        let dec = decode_instruction_ex(Arch::X86_64, 0x1000, &[0x48, 0x89, 0x08], true, false);
        let m = dec.mem_op.expect("mem_op");
        assert!(m.is_write);
        assert_eq!(m.reg, 1);
        assert_eq!(m.base, 0);
        assert_eq!(m.width_bytes, 8);
        // Register masks: `mov rax, rbx` reads rbx, writes rax.
        let dec = decode_instruction_ex(Arch::X86_64, 0x1000, &[0x48, 0x89, 0xD8], true, false);
        assert_eq!(dec.x86_regs_written, 1u32 << 0);
        assert_eq!(dec.x86_regs_read, 1u32 << 3);
        // `cmp eax, 5` still works through the detail path.
        let dec = decode_instruction_ex(Arch::X86_64, 0x1000, &[0x83, 0xF8, 0x05], true, false);
        assert_eq!(dec.cmp_imm, Some((0, 5)));
        // `call rax` clobbers the System V caller-saved registers.
        let dec = decode_instruction_ex(Arch::X86_64, 0x1000, &[0xFF, 0xD0], true, false);
        assert!(dec.is_call);
        assert_eq!(dec.indirect_reg, Some(0));
        assert_eq!(dec.x86_regs_written & 0x0FC7, 0x0FC7);
        assert_eq!(dec.x86_regs_read & 1, 1);
    }

    #[test]
    fn addr_mask_clears_address_immediates() {
        // `bl` imm26: bytes 0..2 cleared, byte 3 keeps only the opcode bits.
        let bl = decode_instruction(Arch::AArch64, 0x1000, &0x9400_0001u32.to_le_bytes());
        assert_eq!(bl.mnemonic, "bl");
        assert_eq!(bl.addr_mask[0], 0x00);
        assert_eq!(bl.addr_mask[1], 0x00);
        assert_eq!(bl.addr_mask[2], 0x00);
        assert_eq!(bl.addr_mask[3], 0xFC);
        // `adrp x0, page`: immlo/immhi cleared, opcode kept.
        let adrp = decode_instruction(Arch::AArch64, 0x1000, &0x9000_0000u32.to_le_bytes());
        assert_eq!(adrp.mnemonic, "adrp");
        assert_eq!(adrp.addr_mask[0], 0x1F);
        assert_eq!(adrp.addr_mask[1], 0x00);
        assert_eq!(adrp.addr_mask[2], 0x00);
        assert_eq!(adrp.addr_mask[3], 0x9F);
        // `nop`: nothing masked.
        let nop = decode_instruction(Arch::AArch64, 0x1000, &0xD503_201Fu32.to_le_bytes());
        assert_eq!(nop.addr_mask[0], 0xFF);
        assert_eq!(nop.addr_mask[3], 0xFF);
        // A32 `bl`: imm24 cleared.
        let bl32 = decode_instruction(Arch::Arm, 0x1000, &0xEB00_0001u32.to_le_bytes());
        assert_eq!(bl32.addr_mask[0], 0x00);
        assert_eq!(bl32.addr_mask[1], 0x00);
        assert_eq!(bl32.addr_mask[2], 0x00);
        assert_eq!(bl32.addr_mask[3], 0xFF);
        // Thumb `b`: imm11 cleared.
        let bt = decode_instruction_ex(Arch::Arm, 0x1000, &0xE001u16.to_le_bytes(), true, true);
        assert_eq!(bt.addr_mask[0], 0x00);
        assert_eq!(bt.addr_mask[1], 0xF8);
    }

    #[test]
    fn decode_failure_flagged() {
        // Garbage AArch64 bytes fall back to `.inst` and are marked.
        let bad = decode_instruction_ex(
            Arch::AArch64,
            0x2000,
            &0x0001_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(bad.mnemonic, ".inst");
        assert!(bad.decode_failed);
        assert!(!bad.is_call && !bad.is_jump && !bad.is_ret);
        // `Arch::Unknown` has no engine: same fallback, also marked.
        let unk = decode_instruction_ex(
            Arch::Unknown(0x9999),
            0x2000,
            &[0x00, 0x00, 0x00, 0x00],
            true,
            false,
        );
        assert_eq!(unk.mnemonic, ".inst");
        assert!(unk.decode_failed);
        // A valid instruction is not marked.
        let dec = decode_instruction(Arch::AArch64, 0x1004, &0x9400_0003u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "bl");
        assert!(!dec.decode_failed);
        // A deliberate data item is not a failure.
        let item = DecodedInsn::data_item(0x2000, &[0x00, 0x00, 0x00, 0x00], true, 4);
        assert_eq!(item.mnemonic, ".word");
        assert!(!item.decode_failed);
    }

    #[test]
    fn riscv_mem_mov_and_jalr() {
        // `lw a0, 8(a1)`: mem_op from the Mem operand.
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x0085_A503u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "lw");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.reg, m.base, m.disp, m.width_bytes), (10, 11, 8, 4));
        assert!(!m.is_write);
        // `sw a0, 8(a1)`: store form.
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x00A5_A423u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "sw");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.reg, m.base, m.disp, m.width_bytes), (10, 11, 8, 4));
        assert!(m.is_write);
        // `lb` is a 1-byte load.
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x0005_8503u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mem_op.expect("mem_op").width_bytes, 1);
        // Compressed `c.lw a0, 8(a1)` (0x4588).
        let dec = decode_instruction_ex(Arch::RiscV64, 0x2000, &[0x88, 0x45], true, false);
        assert_eq!(dec.mnemonic, "c.lw");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.reg, m.base, m.disp, m.width_bytes), (10, 11, 8, 4));
        // `mv a0, a1` and `li a0, 5` (addi alias / addi rd, zero, imm).
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x0005_8513u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "mv");
        assert_eq!(dec.mov_pair, Some((10, 11)));
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x0050_0513u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mov_imm, Some((10, 5)));
        // `jalr ra, 0(a1)`: indirect call through a1.
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x0005_80E7u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "jalr");
        assert!(dec.is_call);
        assert!(dec.is_indirect_branch);
        assert_eq!(dec.indirect_reg, Some(11));
        // `ret` (jalr x0, 0(ra)) is a return, not an indirect call.
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x0000_8067u32.to_le_bytes(),
            true,
            false,
        );
        assert!(dec.is_ret);
        assert!(!dec.is_indirect_branch);
    }

    #[test]
    fn fixture_arm32_it_block_pop_and_add_pc() {
        // From libUE4_32bit.so (ELF 32-bit ARM, SHA256
        // 83005440…): real Thumb IT block, real `pop {…, pc}`, real
        // `add rd, pc, #imm` — VAs verified against
        // arm-linux-gnueabihf-objdump first.
        let path = "/home/hatch/workspace/fixtures/libUE4_32bit.so";
        let fixture = std::fs::read(path)
            .ok()
            .and_then(|data| Some((crate::binary::elf::ElfBinary::parse(&data).ok()?, data)));
        let bytes_or_default = |va: u64, expected: &[u8]| -> Vec<u8> {
            if let Some((elf, data)) = &fixture {
                let off = elf.va_to_offset(va).expect("va in file");
                let actual = &data[off..off + expected.len()];
                assert_eq!(actual, expected);
            }
            expected.to_vec()
        };

        // 0x49564cc: `it ne` (bf18) + `movne r4, #1` (2401).
        let seq = bytes_or_default(0x49564CC, &[0x18, 0xBF, 0x01, 0x24]);
        let mut got: Vec<(String, Option<u8>)> = Vec::new();
        scan_instructions(Arch::Arm, true, true, &seq, 0x49564CC, |d| {
            got.push((d.mnemonic.clone(), d.cond));
            true
        });
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], ("it".to_string(), None));
        assert_eq!(got[1], ("movne".to_string(), Some(1))); // NE
                                                            // 0x4957cf6: `it ge` (bfa8) + `movge.w r5, #1024` (f44f 6580).
        let seq = bytes_or_default(0x4957CF6, &[0xA8, 0xBF, 0x4F, 0xF4, 0x80, 0x65]);
        let mut got: Vec<(String, Option<u8>)> = Vec::new();
        scan_instructions(Arch::Arm, true, true, &seq, 0x4957CF6, |d| {
            got.push((d.mnemonic.clone(), d.cond));
            true
        });
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], ("it".to_string(), None));
        assert_eq!(got[1], ("movge.w".to_string(), Some(10))); // GE

        // 0x23e517c: `pop {r4, r5, r6, r7, r8, r9, sl, fp, pc}`.
        let pop = bytes_or_default(0x23E517C, &[0xF0, 0x8F, 0xBD, 0xE8]);
        let dec = decode_instruction_ex(Arch::Arm, 0x23E517C, &pop, true, false);
        assert_eq!(dec.mnemonic, "pop");
        assert!(dec.toggles_thumb);

        // 0x2592d38: `add r1, pc, #8` (switch-table base).
        let add = bytes_or_default(0x2592D38, &[0x08, 0x10, 0x8F, 0xE2]);
        let dec = decode_instruction_ex(Arch::Arm, 0x2592D38, &add, true, false);
        assert_eq!(dec.mnemonic, "add");
        assert_eq!(dec.arm_add_pc, Some((1, 1)));
        assert_eq!(dec.add_imm_pair, None);
    }

    #[test]
    fn capstone_decodes_arm_x86_and_ppc_handwritten_sequences() {
        // ARM32 A32: push {r4, lr}; bl +0x10 (from 0x1004 -> 0x1004 + 8 + 4 = 0x1010); bx lr
        let a32_push = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE92D_4010u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(a32_push.mnemonic, "push");
        assert_eq!(a32_push.len, 4);

        let a32_bl = decode_instruction_ex(
            Arch::Arm,
            0x1004,
            &0xEB00_0001u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(a32_bl.mnemonic, "bl");
        assert!(a32_bl.is_call);
        assert_eq!(a32_bl.branch_target, Some(0x1010));

        let a32_bx = decode_instruction_ex(
            Arch::Arm,
            0x1008,
            &0xE12F_FF1Eu32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(a32_bx.mnemonic, "bx");

        // Thumb-2: push {r4, lr} (0xB510) + b.w +0x10
        let t_push = decode_instruction_ex(Arch::Arm, 0x1000, &0xB510u16.to_le_bytes(), true, true);
        assert_eq!(t_push.mnemonic, "push");
        assert_eq!(t_push.len, 2);

        // x86 (32-bit): push ebp (55); call +5 from 0x1000 (e8 05 00 00 00 -> 0x100A); ret (c3)
        let x86_push = decode_instruction_ex(Arch::X86, 0x1000, &[0x55], true, false);
        assert_eq!(x86_push.mnemonic, "push");
        assert_eq!(x86_push.len, 1);

        let x86_call = decode_instruction_ex(
            Arch::X86,
            0x1000,
            &[0xE8, 0x05, 0x00, 0x00, 0x00],
            true,
            false,
        );
        assert_eq!(x86_call.mnemonic, "call");
        assert!(x86_call.is_call);
        assert_eq!(x86_call.len, 5);
        assert_eq!(x86_call.branch_target, Some(0x100A));

        let x86_ret = decode_instruction_ex(Arch::X86, 0x1005, &[0xC3], true, false);
        assert_eq!(x86_ret.mnemonic, "ret");
        assert!(x86_ret.is_ret);

        // PowerPC64 BE: mflr r0 (0x7C0802A6); bl 0x1010 (0x48000011 at 0x1000); blr (0x4E800020)
        let ppc_mflr = decode_instruction_ex(
            Arch::Ppc64,
            0x1000,
            &0x7C08_02A6u32.to_be_bytes(),
            false,
            false,
        );
        assert_eq!(ppc_mflr.mnemonic, "mflr");

        let ppc_bl = decode_instruction_ex(
            Arch::Ppc64,
            0x1000,
            &0x4800_0011u32.to_be_bytes(),
            false,
            false,
        );
        assert_eq!(ppc_bl.mnemonic, "bl");
        assert!(ppc_bl.is_call);
        assert_eq!(ppc_bl.branch_target, Some(0x1010));

        let ppc_blr = decode_instruction_ex(
            Arch::Ppc64,
            0x1004,
            &0x4E80_0020u32.to_be_bytes(),
            false,
            false,
        );
        assert_eq!(ppc_blr.mnemonic, "blr");
        assert!(ppc_blr.is_ret);
    }
