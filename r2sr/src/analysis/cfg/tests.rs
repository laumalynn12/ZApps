    use super::*;
    use crate::analysis::functions::FunctionSource;
    use crate::binary::elf::{RelocTable, SectionInfo};
    use std::collections::HashMap;

    fn make_a64_elf(words: &[u32]) -> (Vec<u8>, ElfBinary, Vec<FunctionEntry>) {
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for &w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 6,
                addr: 0x1000,
                offset: 0,
                size: bytes.len() as u64,
                entsize: 0,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: bytes.len() as u64,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        (bytes, elf, funcs)
    }

    fn make_arm_elf(words: &[u32]) -> (Vec<u8>, ElfBinary, Vec<FunctionEntry>) {
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for &w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let elf = ElfBinary {
            is_64: false,
            is_le: true,
            arch: Arch::Arm,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 6,
                addr: 0x1000,
                offset: 0,
                size: bytes.len() as u64,
                entsize: 0,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: bytes.len() as u64,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        (bytes, elf, funcs)
    }

    #[test]
    fn stripped_arm_literal_pool_is_not_decoded_as_code() {
        // 0x1000: ldr r0, [pc, #0x10] (->0x1018)   E59F0010
        // 0x1004: ldr r1, [pc, #0x10] (->0x101c)   E59F1010
        // 0x1008: add r0, r0, r1                   E0800001
        // 0x100c: cmp r0, #0                       E3500000
        // 0x1010: b.eq 0x1024                      0A000003
        // 0x1014: add r0, r0, #1                   E2800001
        // 0x1018: pool word 0x10                   00000010
        // 0x101c: pool word 0x3c                   0000003C
        // 0x1020: add r2, r2, #2                   E2822002
        // 0x1024: bx lr                            E12FFF1E
        let words = [
            0xE59F_0010u32,
            0xE59F_1010,
            0xE080_0001,
            0xE350_0000,
            0x0A00_0003,
            0xE280_0001,
            0x0000_0010,
            0x0000_003C,
            0xE282_2002,
            0xE12F_FF1E,
        ];
        let (bytes, elf, funcs) = make_arm_elf(&words);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        for block in &cfg.blocks {
            for insn in &block.insns {
                assert!(
                    !(0x1018..0x1020).contains(&insn.va),
                    "pool word at {:#x} decoded as code",
                    insn.va
                );
            }
        }
        assert!(cfg
            .blocks
            .iter()
            .any(|b| b.start_va == 0x1020 && b.insns.len() == 1));
    }

    #[test]
    fn stripped_arm_add_pc_switch_table_resolves() {
        // 0x1000: and r1, r0, #7                  E2001007
        // 0x1004: cmp r1, #3                      E3510003
        // 0x1008: bhi 0x1028                      8A000006
        // 0x100c: add r2, pc, #4 (->0x1018)       E28F2004
        // 0x1010: ldr r1, [r2, r1, lsl #2]        E7921101
        // 0x1014: add pc, r2, r1                  E082F001
        // 0x1018..0x1028: table entries 0x10,0x14,0x18,0x1c
        // 0x1028: add r0, r0, #1                  E2800001
        // 0x102c: add r0, r0, #2                  E2800002
        // 0x1030: add r0, r0, #3                  E2800003
        // 0x1034: bx lr                           E12FFF1E
        let words = [
            0xE200_1007u32,
            0xE351_0003,
            0x8A00_0006,
            0xE28F_2004,
            0xE792_1101,
            0xE082_F001,
            0x0000_0010,
            0x0000_0014,
            0x0000_0018,
            0x0000_001C,
            0xE280_0001,
            0xE280_0002,
            0xE280_0003,
            0xE12F_FF1E,
        ];
        let (bytes, elf, funcs) = make_arm_elf(&words);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        let cases = cfg
            .edges
            .iter()
            .filter(|e| e.kind == CfgEdgeKind::SwitchCase)
            .count();
        assert_eq!(cases, 4, "edges: {:?}", cfg.edges);
        for block in &cfg.blocks {
            for insn in &block.insns {
                assert!(
                    !(0x1018..0x1028).contains(&insn.va),
                    "table word at {:#x} decoded as code",
                    insn.va
                );
            }
        }
    }

    #[test]
    fn builds_cfg_with_conditional_loop_and_tail_call() {
        // 0x1000: mov w0, #0          (52800000)
        // 0x1004: cmp w0, #3          (71000C1F)  [loop head target]
        // 0x1008: b.eq +0xC (->1014)  (54000060)
        // 0x100C: add w0, w0, #1      (11000400)
        // 0x1010: b -0xC (->1004)     (17FFFFFD)
        // 0x1014: b +0xEC (->1100)    (1400003B) [tail call outside fn]
        let words = [
            0x5280_0000u32,
            0x7100_0C1F,
            0x5400_0060,
            0x1100_0400,
            0x17FF_FFFD,
            0x1400_003B,
        ];
        let (bytes, elf, funcs) = make_a64_elf(&words);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);

        // Expect 4 blocks:
        // B0: [0x1000] (Fallthrough -> B1)
        // B1: [0x1004, 0x1008] (CondTrue -> B3 @ 0x1014, CondFalse -> B2 @ 0x100C)
        // B2: [0x100C, 0x1010] (UncondJump -> B1 @ 0x1004)
        // B3: [0x1014] (TailCall -> 0x1100)
        assert_eq!(cfg.blocks.len(), 4);
        assert_eq!(cfg.blocks[0].start_va, 0x1000);
        assert_eq!(cfg.blocks[0].tail, BlockTailKind::Fallthrough);
        assert_eq!(cfg.blocks[1].start_va, 0x1004);
        assert_eq!(cfg.blocks[1].tail, BlockTailKind::CondBranch);
        assert_eq!(cfg.blocks[2].start_va, 0x100C);
        assert_eq!(cfg.blocks[2].tail, BlockTailKind::UncondJump);
        assert_eq!(cfg.blocks[3].start_va, 0x1014);
        assert_eq!(cfg.blocks[3].tail, BlockTailKind::TailCall);

        assert!(cfg
            .edges
            .iter()
            .any(|e| e.kind == CfgEdgeKind::CondTrue && e.to_block == Some(3)));
        assert!(cfg
            .edges
            .iter()
            .any(|e| e.kind == CfgEdgeKind::CondFalse && e.to_block == Some(2)));
        assert!(cfg
            .edges
            .iter()
            .any(|e| e.kind == CfgEdgeKind::UncondJump && e.to_block == Some(1)));
        assert!(cfg
            .edges
            .iter()
            .any(|e| e.kind == CfgEdgeKind::TailCall && e.to_va == 0x1100));
    }

    #[test]
    fn resolves_thumb_tbb_switch_table() {
        // Thumb-2 switch at 0x1000..0x1020:
        // 0x1000: cmp r0, #2          (2802)
        // 0x1002: bhi +0x10 (->1016)  (D808)
        // 0x1004: tbb [pc, r0]        (E8DF F000) -> table at 0x1008
        // 0x1008 ($d table): [0x03, 0x05, 0x07] -> +6 (0x100E), +10 (0x1012), +14 (0x1016)
        // Pad byte at 0x100B: 0x00
        // 0x100E: movs r0, #1; bx lr  (2001 4770)
        // 0x1012: movs r0, #2; bx lr  (2002 4770)
        // 0x1016: movs r0, #9; bx lr  (2009 4770)
        let bytes: Vec<u8> = vec![
            0x02, 0x28, // 0x1000: cmp r0, #2
            0x08, 0xD8, // 0x1002: bhi 0x1016
            0xDF, 0xE8, 0x00, 0xF0, // 0x1004: tbb [pc, r0]
            0x03, 0x05, 0x07, 0x00, // 0x1008: jump table bytes + pad
            0x00, 0xBF, // 0x100C: nop
            0x01, 0x20, 0x70, 0x47, // 0x100E: case 0
            0x02, 0x20, 0x70, 0x47, // 0x1012: case 1
            0x09, 0x20, 0x70, 0x47, // 0x1016: case 2 / default
        ];
        use crate::binary::elf::ArmMapEntry;
        let elf = ElfBinary {
            is_64: false,
            is_le: true,
            arch: Arch::Arm,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 6,
                addr: 0x1000,
                offset: 0,
                size: bytes.len() as u64,
                entsize: 0,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![
                ArmMapEntry {
                    va: 0x1000,
                    mode: ArmMode::Thumb,
                    priority: 3,
                },
                ArmMapEntry {
                    va: 0x1008,
                    mode: ArmMode::Data,
                    priority: 3,
                },
                ArmMapEntry {
                    va: 0x100E,
                    mode: ArmMode::Thumb,
                    priority: 3,
                },
            ],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: bytes.len() as u64,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        assert_eq!(cfg.switch_tables, 1);
        let switch_targets: Vec<u64> = cfg
            .edges
            .iter()
            .filter(|e| e.kind == CfgEdgeKind::SwitchCase)
            .map(|e| e.to_va)
            .collect();
        assert_eq!(switch_targets, vec![0x100E, 0x1012, 0x1016]);
    }

    /// The fixture, parsed with real layer-1 functions.
    /// Returns `None` (and skips the test) when the fixture is absent.
    fn fixture() -> Option<(Vec<u8>, ElfBinary, Vec<FunctionEntry>)> {
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        let Ok(data) = std::fs::read(path) else {
            eprintln!("skipping: fixture {path} not present");
            return None;
        };
        let elf = ElfBinary::parse(&data).expect("parse libUE4.so");
        let funcs = crate::analysis::functions::discover_layer1_functions(&elf);
        Some((data, elf, funcs))
    }

    fn switch_case_targets(cfg: &FunctionCfg) -> Vec<u64> {
        cfg.edges
            .iter()
            .filter(|e| e.kind == CfgEdgeKind::SwitchCase)
            .map(|e| e.to_va)
            .collect()
    }

    #[test]
    fn resolves_tick_switch_with_hoisted_table_base() {
        // FAppEventManager::Tick (0x2f7b488): the table base is hoisted 30
        // instructions above the `br` (adrp x24 at 0x2f7b594, add at
        // 0x2f7b5ac) — outside the old 18-instruction window — and the
        // index reaches the table load through `and x8, x21, #0xffffffff`
        // while the bound is `cmp w21, #0xc`.
        let Some((data, elf, funcs)) = fixture() else {
            return;
        };
        let cfg = build_function_cfg(&data, &elf, &funcs, 0x2f7b488);
        assert!(
            cfg.switch_tables >= 1,
            "switch_tables={}",
            cfg.switch_tables
        );
        let targets = switch_case_targets(&cfg);
        assert_eq!(targets.len(), 13, "targets: {targets:04X?}");
        assert!(targets.contains(&0x2f7b610), "targets: {targets:04X?}");
        assert!(targets.contains(&0x2f7b91c), "targets: {targets:04X?}");
        assert!(
            targets
                .iter()
                .all(|t| *t >= cfg.start_va && *t < cfg.end_va),
            "targets: {targets:04X?}"
        );
        let br_block = cfg
            .blocks
            .iter()
            .find(|b| b.insns.iter().any(|i| i.va == 0x2f7b60c))
            .expect("block with the switch br");
        assert_eq!(br_block.tail, BlockTailKind::SwitchJump);
    }

    #[test]
    fn resolves_release_resources_switch_with_hoisted_table_base() {
        // FVulkanRHI::FDeferredDeletionQueue::ReleaseResources (0x337c71c):
        // adrp x26 28 instructions above the `br`, add 22 above; the
        // index is the compared register itself (`cmp w9, #0xc`).
        let Some((data, elf, funcs)) = fixture() else {
            return;
        };
        let cfg = build_function_cfg(&data, &elf, &funcs, 0x337c71c);
        assert!(
            cfg.switch_tables >= 1,
            "switch_tables={}",
            cfg.switch_tables
        );
        let targets = switch_case_targets(&cfg);
        assert_eq!(targets.len(), 13, "targets: {targets:04X?}");
        // The 13 case targets are the blocks right after the `br`
        // (0x337c7d8..0x337c868, table 0x5d57720); the default 0x337c888
        // is reached via the `b.hi`, not a table entry.
        assert!(targets.contains(&0x337c7d8), "targets: {targets:04X?}");
        assert!(targets.contains(&0x337c868), "targets: {targets:04X?}");
        assert!(
            targets
                .iter()
                .all(|t| *t >= cfg.start_va && *t < cfg.end_va),
            "targets: {targets:04X?}"
        );
        assert!(
            cfg.edges
                .iter()
                .any(|e| e.kind == CfgEdgeKind::CondTrue && e.to_va == 0x337c888),
            "default 0x337c888 must be reachable via the b.hi CondTrue edge"
        );
        let br_block = cfg
            .blocks
            .iter()
            .find(|b| b.insns.iter().any(|i| i.va == 0x337c7d4))
            .expect("block with the switch br");
        assert_eq!(br_block.tail, BlockTailKind::SwitchJump);
    }

    #[test]
    fn keeps_transition_resource_switch_resolving() {
        // Control positive: FTransitionAndLayoutManager::TransitionResource
        // (0x3399ec8) — 8 cases, index via `mov w8, w2` after `cmp w2, #7`,
        // with an unrelated indexed load (`ldr w9, [x10, w9, sxtw #2]`)
        // earlier in the window that must not hijack the table.
        let Some((data, elf, funcs)) = fixture() else {
            return;
        };
        let cfg = build_function_cfg(&data, &elf, &funcs, 0x3399ec8);
        assert!(
            cfg.switch_tables >= 1,
            "switch_tables={}",
            cfg.switch_tables
        );
        let targets = switch_case_targets(&cfg);
        assert_eq!(targets.len(), 8, "targets: {targets:04X?}");
        assert!(targets.contains(&0x3399f7c), "targets: {targets:04X?}");
        assert!(targets.contains(&0x339a020), "targets: {targets:04X?}");
    }

    /// Synthetic AArch64 switch ELF: code words at 0x1000 plus a 4-byte
    /// entry table at 0x2010 (single section spanning both so the table
    /// is addressable).
    fn make_switch_elf(
        code_words: &[u32],
        table: &[u8],
    ) -> (Vec<u8>, ElfBinary, Vec<FunctionEntry>) {
        let mut bytes = vec![0u8; 0x1010 + table.len()];
        for (i, w) in code_words.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        bytes[0x1010..0x1010 + table.len()].copy_from_slice(table);
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 6,
                addr: 0x1000,
                offset: 0,
                size: bytes.len() as u64,
                entsize: 0,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: (code_words.len() * 4) as u64,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        (bytes, elf, funcs)
    }

    #[test]
    fn resolves_switch_with_cmp_reg_reg_bound() {
        // Bound from `cmp w0, w1` where w1 was `mov w1, #2`, index via
        // `mov x8, x0`.
        // 0x1000: mov w1, #2          (52800041)
        // 0x1004: cmp w0, w1          (6B01001F)
        // 0x1008: b.hi 0x1028         (54000108)
        // 0x100C: mov x8, x0          (AA0003E8)
        // 0x1010: adrp x9, 0x2000     (B0000009)
        // 0x1014: add x9, x9, #0x10   (91004129)
        // 0x1018: ldrsw x8,[x9,x8,lsl #2] (B8A87928)
        // 0x101C: add x8, x8, x9      (8B090108)
        // 0x1020: br x8               (D61F0100)
        // 0x1024: ret                 (D65F03C0)
        // 0x1028/0x102C/0x1030: ret (cases)
        let code = [
            0x5280_0041u32,
            0x6B01_001F,
            0x5400_0108,
            0xAA00_03E8,
            0xB000_0009,
            0x9100_4129,
            0xB8A8_7928,
            0x8B09_0108,
            0xD61F_0100,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
        ];
        // Table at 0x2010, i32 offsets from 0x2010 to 0x1028/0x102C/0x1030.
        let table: Vec<u8> = [-0xFE8i32, -0xFE4i32, -0xFE0i32]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let (bytes, elf, funcs) = make_switch_elf(&code, &table);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        assert_eq!(cfg.switch_tables, 1);
        assert_eq!(switch_case_targets(&cfg), vec![0x1028, 0x102C, 0x1030]);
    }

    #[test]
    fn resolves_switch_with_subs_bound() {
        // Bound from `subs w9, w0, #2` (a `cmp` that never fills cmp_imm).
        // 0x1000: subs w9, w0, #2     (71000809)
        // 0x1004: b.hi 0x1024         (54000108)
        // 0x1008: mov x8, x0          (AA0003E8)
        // 0x100C: adrp x9, 0x2000     (B0000009)
        // 0x1010: add x9, x9, #0x10   (91004129)
        // 0x1014: ldrsw x8,[x9,x8,lsl #2] (B8A87928)
        // 0x1018: add x8, x8, x9      (8B090108)
        // 0x101C: br x8               (D61F0100)
        // 0x1020: ret                 (D65F03C0)
        // 0x1024/0x1028/0x102C: ret (cases)
        let code = [
            0x7100_0809u32,
            0x5400_0108,
            0xAA00_03E8,
            0xB000_0009,
            0x9100_4129,
            0xB8A8_7928,
            0x8B09_0108,
            0xD61F_0100,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
        ];
        let table: Vec<u8> = [-0xFECi32, -0xFE8i32, -0xFE4i32]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let (bytes, elf, funcs) = make_switch_elf(&code, &table);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        assert_eq!(cfg.switch_tables, 1);
        assert_eq!(switch_case_targets(&cfg), vec![0x1024, 0x1028, 0x102C]);
    }

    #[test]
    fn resolves_no_load_branch_table() {
        // `adr x9, table; add x10, x9, w0, sxtw #2; br x10` — no table
        // load at all; the targets are the branch-table entries
        // themselves (one 4-byte instruction per case, stride from the
        // `add`'s shift). No real no-load example was found in the
        // sampled fixture switches, so this is synthetic-only.
        // 0x1000: cmp w0, #2          (7100081F)
        // 0x1004: b.hi 0x1014         (54000088)
        // 0x1008: adr x9, #0x18       (100000C9)  -> table 0x1020
        // 0x100C: add x10,x9,w0,sxtw #2 (8B20C92A)
        // 0x1010: br x10              (D61F0140)
        // 0x1014: ret                 (D65F03C0)  (default)
        // 0x1018/0x101C: nop          (D503201F)
        // 0x1020/0x1024/0x1028: ret (cases)
        let words = [
            0x7100_081Fu32,
            0x5400_0088,
            0x1000_00C9,
            0x8B20_C92A,
            0xD61F_0140,
            0xD65F_03C0,
            0xD503_201F,
            0xD503_201F,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
        ];
        let (bytes, elf, funcs) = make_a64_elf(&words);
        // The decoder must expose the register-offset add.
        let dec =
            crate::arch::decode_instruction_ex(Arch::AArch64, 0x100C, &bytes[0xC..], true, false);
        assert_eq!(dec.add_reg_extend, Some((10, 9, 0, 1, 2)));
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        assert_eq!(cfg.switch_tables, 1);
        assert_eq!(switch_case_targets(&cfg), vec![0x1020, 0x1024, 0x1028]);
    }

    /// Builds a caller (`bl` to `callee_va`) plus a callee whose raw name
    /// is `callee_name`, to test noreturn matching on demangled names.
    fn make_noreturn_elf(callee_name: &str) -> (Vec<u8>, ElfBinary, Vec<FunctionEntry>) {
        // 0x1000: bl 0x1100 (94000040); 0x1004: ret (D65F03C0)
        // 0x1100: ret
        let words = [0x9400_0040u32, 0xD65F_03C0, 0xD65F_03C0];
        let (mut bytes, mut elf, mut funcs) = make_a64_elf(&words);
        bytes.resize(0x104, 0);
        elf.file_len = bytes.len();
        elf.owned_sym_names = vec![callee_name.to_string()];
        elf.symbols = vec![crate::binary::elf::SymbolInfo {
            va: 0x1100,
            size: 4,
            name_off: crate::binary::elf::OWNED_SYM_FLAG,
            name_len: callee_name.len() as u32,
            sym_type: 2,
            bind: 1,
            kind: crate::binary::elf::SymbolKind::Export,
        }];
        funcs.push(FunctionEntry {
            va: 0x1100,
            size: 4,
            sym_idx: 0,
            source: FunctionSource::Symbol,
            is_named: true,
        });
        (bytes, elf, funcs)
    }

    #[test]
    fn mov_from_zero_register_decodes_as_immediate_zero() {
        // `mov w2, wzr` (2a1f03e2) and `mov x2, xzr` (aa1f03e2) are the
        // zero idiom: they must fill mov_imm (rd, 0), not mov_pair, so the
        // dataflow sees x2 = Const(0) instead of a copy of SP (31).
        let dec = crate::arch::decode_instruction_ex(
            Arch::AArch64,
            0x1000,
            &0x2a1f_03e2u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mov_imm, Some((2, 0)));
        assert_eq!(dec.mov_pair, None);
        let dec = crate::arch::decode_instruction_ex(
            Arch::AArch64,
            0x1000,
            &0xaa1f_03e2u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mov_imm, Some((2, 0)));
        assert_eq!(dec.mov_pair, None);
    }

    #[test]
    fn noreturn_matches_demangled_assert_failed() {
        // The demangled callee name carries an argument list, so an exact
        // match on "FDebug::AssertFailed" can never fire — substring
        // matching must.
        let (bytes, elf, funcs) = make_noreturn_elf("_ZN6FDebug12AssertFailedEv");
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        assert!(
            cfg.blocks
                .iter()
                .any(|b| b.tail == BlockTailKind::NoreturnCall),
            "blocks: {:?}",
            cfg.blocks
                .iter()
                .map(|b| (b.start_va, b.tail))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn noreturn_does_not_match_assert_something_else() {
        let (bytes, elf, funcs) = make_noreturn_elf("_ZN6FDebug12AssertSomethingElseEv");
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        assert!(
            cfg.blocks
                .iter()
                .all(|b| b.tail != BlockTailKind::NoreturnCall),
            "blocks: {:?}",
            cfg.blocks
                .iter()
                .map(|b| (b.start_va, b.tail))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn noreturn_abort_plt_on_fixture() {
        // FGenericPlatformMisc::RequestExit(bool) (0x340d8e4) calls
        // abort@plt at 0x340d904; the block must end NoreturnCall.
        // (FDebug::AssertFailed / __cxa_throw / __android_log_assert do
        // NOT exist in this libUE4.so's.dynsym, so the PLT path is the
        // only fixture-grounded noreturn check.)
        let Some((data, elf, funcs)) = fixture() else {
            return;
        };
        assert!(
            elf.plt_by_va
                .values()
                .any(|n| n.strip_suffix("@plt") == Some("abort")),
            "no abort@plt in fixture PLT map"
        );
        let cfg = build_function_cfg(&data, &elf, &funcs, 0x340d8e4);
        assert!(
            cfg.blocks
                .iter()
                .any(|b| b.tail == BlockTailKind::NoreturnCall),
            "blocks: {:?}",
            cfg.blocks
                .iter()
                .map(|b| (b.start_va, b.tail))
                .collect::<Vec<_>>()
        );
    }
