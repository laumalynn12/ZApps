    use super::*;
    use crate::analysis::functions::FunctionSource;
    use crate::binary::elf::{Arch, ElfBinary, RelocTable, SectionInfo, SymbolKind};

    fn a64_test_elf(sections: Vec<SectionInfo>, relocs: RelocTable, file_len: usize) -> ElfBinary {
        ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections,
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len,
            relocs_by_target: relocs,
            owned_sym_names: vec![],
            lazy: Default::default(),
        }
    }

    fn text_section(size: usize) -> SectionInfo {
        SectionInfo {
            name: ".text".to_string(),
            sh_type: 1,
            flags: 6,
            addr: 0x1000,
            offset: 0,
            size: size as u64,
            entsize: 0,
            link: 0,
        }
    }

    #[test]
    fn finds_adrp_add_string_xref_and_bl_caller_xref() {
        // Text at 0x1000:
        // 0x1000: STP X29, X30, [SP, #-16]! -> 0xA9BF7BFD
        // 0x1004: ADRP X0, 0x3000           -> +2 pages from 0x1000 = 0x3000 -> 0xD0000000? Let's encode imm=2: immlo=2 (10b<<29=0x40000000), immhi=0 => 0xD0000000
        // 0x1008: ADD X0, X0, #0x20         -> 0x91008000
        // 0x100C: BL 0x1014                 -> +2 insns -> 0x94000002
        // 0x1010: RET                       -> 0xD65F03C0
        // 0x1014: RET                       -> 0xD65F03C0
        let adrp_x0_plus2 = 0x9000_0000u32 | (2 << 29);
        let add_x0_0x20 = 0x9100_0000u32 | (0x20 << 10);
        let words = [
            0xA9BF_7BFDu32,
            adrp_x0_plus2,
            add_x0_0x20,
            0x9400_0002,
            0xD65F_03C0,
            0xD65F_03C0,
        ];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }

        let mut elf = ElfBinary {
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
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let s0 = elf.make_owned_symbol("caller_fn", 0x1000, 0x14, 2, 1, SymbolKind::Export);
        let s1 = elf.make_owned_symbol("helper_fn", 0x1014, 0x4, 2, 1, SymbolKind::Export);
        elf.symbols.push(s0);
        elf.symbols.push(s1);
        let funcs = vec![
            FunctionEntry {
                va: 0x1000,
                size: 0x14,
                sym_idx: 0,
                source: FunctionSource::Symbol,
                is_named: true,
            },
            FunctionEntry {
                va: 0x1014,
                size: 0x4,
                sym_idx: 1,
                source: FunctionSource::Symbol,
                is_named: true,
            },
        ];

        let (str_hits, str_total) = find_xrefs_to(&bytes, &elf, &funcs, 0x3020);
        assert_eq!(str_total, 1);
        assert_eq!(str_hits[0].site_va, 0x1008);
        assert_eq!(str_hits[0].label, "caller_fn+0x8");

        let (call_hits, call_total) = find_xrefs_to(&bytes, &elf, &funcs, 0x1014);
        assert_eq!(call_total, 1);
        assert_eq!(call_hits[0].site_va, 0x100C);
        assert_eq!(call_hits[0].label, "caller_fn+0xC");
    }

    #[test]
    fn finds_arm_pc_literal_and_skips_dollar_d_pool() {
        use crate::binary::elf::ArmMapEntry;
        // 0x1000: ldr r0, [pc, #0]  -> reads literal at 0x1008 (0x5000)
        // 0x1004: bx lr
        // 0x1008 ($d): 0x00005000
        // 0x100C ($d): 0xEB000001 (would look like `bl 0x1018` if mistakenly decoded!)
        let words = [0xE59F_0000u32, 0xE12F_FF1E, 0x0000_5000, 0xEB00_0001];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }

        let elf = ElfBinary {
            is_64: false,
            is_le: true,
            arch: Arch::Arm,
            e_type: 3,
            entry_va: 0x1000,
            stripped: false,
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
                    mode: ArmMode::Arm,
                    priority: 3,
                },
                ArmMapEntry {
                    va: 0x1008,
                    mode: ArmMode::Data,
                    priority: 3,
                },
            ],
            file_len: bytes.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: 8,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];

        let (lit_hits, lit_total) = find_xrefs_to(&bytes, &elf, &funcs, 0x5000);
        assert_eq!(lit_total, 1);
        assert_eq!(lit_hits[0].site_va, 0x1000);
        assert_eq!(lit_hits[0].op, "LDR [PC]");

        // Must NOT treat 0x100C ($d word) as `bl 0x1018`.
        let (_, bogus_total) = find_xrefs_to(&bytes, &elf, &funcs, 0x1018);
        assert_eq!(bogus_total, 0);
    }

    #[test]
    fn rejects_sub_and_clobbered_adrp_false_positives() {
        // 0x1000: ADRP X0, 0x3000 (imm=+2 pages)
        // 0x1004: SUB X0, X0, #0x20 -> 0xD1008000 (not ADD; also clobbers X0!)
        // 0x1008: ADD X0, X0, #0x20 -> must NOT pair with stale ADRP X0
        let adrp = 0x9000_0000u32 | (2 << 29);
        let sub_x0 = 0xD100_8000u32;
        let add_x0 = 0x9100_8000u32;
        let mut bytes = Vec::new();
        for w in [adrp, sub_x0, add_x0, 0xD65F_03C0u32] {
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
            relocs_by_target: Default::default(),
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
        assert_eq!(find_xrefs_to(&bytes, &elf, &funcs, 0x2FE0).1, 0);
        assert_eq!(find_xrefs_to(&bytes, &elf, &funcs, 0x3020).1, 0);
    }

    #[test]
    fn finds_arm32_pic_and_reloc_xrefs() {
        use crate::binary::elf::ArmMapEntry;
        // 0x1000: ldr r0, [pc, #4] -> pool at 0x100C (0x3FF4)
        // 0x1004: add r0, pc, r0   -> pc = 0x100C -> 0x100C + 0x3FF4 = 0x5000!
        // 0x1008: bx lr
        // 0x100C ($d): 0x00003FF4
        let words = [0xE59F_0004u32, 0xE08F_0000, 0xE12F_FF1E, 0x0000_3FF4];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let mut relocs = HashMap::new();
        relocs.insert(0x5000u64, vec![0x8000u64]);

        let elf = ElfBinary {
            is_64: false,
            is_le: true,
            arch: Arch::Arm,
            e_type: 3,
            entry_va: 0x1000,
            stripped: false,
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
                    mode: ArmMode::Arm,
                    priority: 3,
                },
                ArmMapEntry {
                    va: 0x100C,
                    mode: ArmMode::Data,
                    priority: 3,
                },
            ],
            file_len: bytes.len(),
            relocs_by_target: relocs.into(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: 12,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        let (hits, total) = find_xrefs_to(&bytes, &elf, &funcs, 0x5000);
        assert_eq!(total, 2);
        assert!(hits.iter().any(|h| h.site_va == 0x8000 && h.op == "RELOC"));
        assert!(hits
            .iter()
            .any(|h| h.site_va == 0x1004 && h.op == "PIC LDR+ADD PC"));
    }

    #[test]
    fn finds_adrp_add_xref_17_insns_away() {
        // ADRP x9 at 0x2E6FD8C in libUE4.so is first
        // used as a base 17 instructions later (ldr q7,[x9,#3984] at
        // 0x2E6FDD0). The old 16-instruction window missed it.
        let adrp_x0_plus2 = 0x9000_0000u32 | (2 << 29);
        let add_x0_0x20 = 0x9100_0000u32 | (0x20 << 10);
        let mut words = vec![adrp_x0_plus2];
        words.extend(std::iter::repeat_n(0xD503_201Fu32, 16));
        words.push(add_x0_0x20);
        words.push(0xD65F_03C0);
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let elf = a64_test_elf(
            vec![text_section(bytes.len())],
            RelocTable::default(),
            bytes.len(),
        );
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: bytes.len() as u64,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        let (hits, total) = find_xrefs_to(&bytes, &elf, &funcs, 0x3020);
        assert_eq!(total, 1);
        assert_eq!(hits[0].site_va, 0x1044);
        assert_eq!(hits[0].op, "ADRP+ADD");
    }

    #[test]
    fn finds_got_indirection_xref() {
        // `adrp x0,.got; ldr x0, [x0, #0x10]` loads a function
        // pointer from GOT slot 0x3010, whose RELATIVE reloc addend is the
        // target 0x5000. The raw slot bytes are 0 (PIE), so only the
        // relocation resolves it.
        let adrp = 0x9000_0000u32 | (2 << 29);
        let ldr_x0_slot16 = 0xF940_0800u32;
        let mut bytes = Vec::new();
        for w in [adrp, ldr_x0_slot16, 0xD65F_03C0u32] {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        // .got contents (all zeros, as in a PIE before relocation).
        bytes.extend_from_slice(&[0u8; 32]);
        let sections = vec![
            text_section(12),
            SectionInfo {
                name: ".got".to_string(),
                sh_type: 1,
                flags: 3,
                addr: 0x3000,
                offset: 12,
                size: 32,
                entsize: 0,
                link: 0,
            },
        ];
        let elf = a64_test_elf(
            sections,
            RelocTable::from_pairs(vec![(0x5000, 0x3010)]),
            bytes.len(),
        );
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: 12,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        let (hits, total) = find_xrefs_to(&bytes, &elf, &funcs, 0x5000);
        // One RELOC hit for the slot itself plus one ADRP+LDR hit for the load.
        assert_eq!(total, 2);
        assert!(hits
            .iter()
            .any(|h| h.site_va == 0x1004 && h.op == "ADRP+LDR"));
        assert!(hits.iter().any(|h| h.site_va == 0x3010 && h.op == "RELOC"));
    }

    #[test]
    fn step_adrp_state_propagates_mov() {
        // `adrp x8, 0x3000; mov x0, x8; add x0, x0, #0x20`.
        let words = [0xD000_0008u32, 0xAA08_03E0, 0x9100_8000];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let mut pages: [Option<(u64, usize)>; 32] = [None; 32];
        let mut resolved = None;
        for (idx, off) in (0..bytes.len()).step_by(4).enumerate() {
            let dec = decode_instruction_ex(
                Arch::AArch64,
                0x1000 + off as u64,
                &bytes[off..],
                true,
                false,
            );
            if let Some(r) = step_adrp_state(&mut pages, idx, &dec) {
                resolved = Some(r);
            }
        }
        assert_eq!(resolved, Some((0x3020, "ADRP+ADD")));
    }

    #[test]
    fn finds_register_offset_load_xref_weak() {
        // `adrp x9, 0x3000; ldr x0, [x9, x8, lsl #3]` resolves
        // weakly to the table base 0x3000 (the index value is unknown).
        let adrp_x9_plus2 = 0x9000_0000u32 | (2 << 29) | 9;
        let ldr_x0_base9_idx8 = 0xF868_7920u32;
        let mut bytes = Vec::new();
        for w in [adrp_x9_plus2, ldr_x0_base9_idx8, 0xD65F_03C0u32] {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let elf = a64_test_elf(
            vec![text_section(bytes.len())],
            RelocTable::default(),
            bytes.len(),
        );
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: bytes.len() as u64,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        let (hits, total) = find_xrefs_to(&bytes, &elf, &funcs, 0x3000);
        assert_eq!(total, 1);
        assert_eq!(hits[0].site_va, 0x1004);
        assert_eq!(hits[0].op, "ADRP+LDR-IDX");
    }

    #[test]
    fn finds_raw_data_table_pointer_xref() {
        // Fallback: a raw qword in.data.rel.ro pointing at the
        // target, with no relocation covering it (RELR-style binary).
        let mut bytes = Vec::new();
        for _ in 0..3 {
            bytes.extend_from_slice(&0xD65F_03C0u32.to_le_bytes());
        }
        let data_off = bytes.len();
        bytes.extend_from_slice(&0x5000u64.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        let sections = vec![
            text_section(12),
            SectionInfo {
                name: ".data.rel.ro".to_string(),
                sh_type: 1,
                flags: 2,
                addr: 0x8000,
                offset: data_off as u64,
                size: 16,
                entsize: 0,
                link: 0,
            },
        ];
        let elf = a64_test_elf(sections, RelocTable::default(), bytes.len());
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: 12,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        let (hits, total) = find_xrefs_to(&bytes, &elf, &funcs, 0x5000);
        assert_eq!(total, 1);
        assert_eq!(hits[0].site_va, 0x8000);
        assert_eq!(hits[0].op, "TABLE");
    }
