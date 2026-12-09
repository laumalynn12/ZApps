    use super::*;
    use crate::binary::elf::{Arch, ElfBinary, RelocTable, SectionInfo};
    use std::collections::HashMap;

    #[test]
    fn discovers_call_target_and_prologue_in_stripped_a64() {
        // 0x1000: STP X29, X30, [SP, #-16]!
        // 0x1004: BL 0x1010 (delta +0xC -> imm = 3 -> 0x94000003)
        // 0x1008: RET
        // 0x100C: NOP
        // 0x1010: RET
        let words = [
            0xA9BF_7BFDu32,
            0x9400_0003,
            0xD65F_03C0,
            0xD503_201F,
            0xD65F_03C0,
        ];
        let mut bytes = Vec::new();
        for w in words {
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

        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].va, 0x1000);
        assert_eq!(funcs[1].va, 0x1010);
        assert_eq!(find_containing_function(&funcs, 0x1004).unwrap().va, 0x1000);
    }

    #[test]
    fn discovers_b_tail_call_and_bcond_targets() {
        // Unconditional `b` targets are tail-call candidates,
        // and `b.cond` targets outside any known function are too.
        // 0x1000: B 0x1010 (0x14000004); 0x1020: B.EQ 0x1030 (0x54000080).
        let words = [
            0x1400_0004u32,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0x5400_0080,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
        ];
        let mut bytes = Vec::new();
        for w in words {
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
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].va, 0x1010);
        assert_eq!(funcs[0].source, FunctionSource::CallTarget);
        assert_eq!(funcs[1].va, 0x1030);
        assert_eq!(funcs[1].source, FunctionSource::CallTarget);
    }

    #[test]
    fn discovers_any_pair_stp_prologue() {
        // 0x55AD394 in libUE4 starts with
        // `stp x28,x27,[sp,#-32]!` (0xa9be6ffc) followed by
        // `stp x29,x30,[sp,#16]` (0xa9017bfd) — a valid prologue with a
        // register pair other than x29/x30.
        let words = [0xA9BE_6FFCu32, 0xA901_7BFD, 0xD65F_03C0];
        let mut bytes = Vec::new();
        for w in words {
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
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].va, 0x1000);
        assert_eq!(funcs[0].source, FunctionSource::Prologue);
    }

    #[test]
    fn discovers_str_x30_prologue() {
        // `str x30,[sp,#-16]!` (0xF81F0FFE) is a weak prologue
        // on its own (no following `stp`, no BL target), so Layer 3 alone
        // must not invent it — but it is still a prologue shape.
        assert_eq!(prologue_class(0xF81F_0FFE), PrologueClass::Weak);
        assert_eq!(prologue_class(0xA9BE_6FFC), PrologueClass::Weak);
        assert_eq!(prologue_class(0xA9BF_7BFD), PrologueClass::Strong);
        assert_eq!(prologue_class(0xD65F_03C0), PrologueClass::None);
        // A bare `sub sp,sp,#imm` is Weak, never Strong.
        assert_eq!(prologue_class(0xD100_C3FF), PrologueClass::Weak);
        assert!(is_bare_sub_sp_word(0xD100_C3FF));
        assert!(!is_bare_sub_sp_word(0xA9BF_7BFD));
    }

    /// Minimal stripped AArch64 ELF: `words` as `.text` at 0x1000, no symbols.
    fn stripped_a64_elf(words: &[u32]) -> (Vec<u8>, ElfBinary) {
        let mut bytes = Vec::new();
        for w in words {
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
        (bytes, elf)
    }

    #[test]
    fn bare_sub_sp_mid_function_is_not_a_function() {
        // A bare `sub sp,sp,#0x30` in the middle of nowhere —
        // 8-byte aligned, not followed by a frame `stp`, not a BL target —
        // must not invent a function. Only the real `stp x29,x30` entry
        // at 0x1000 is found.
        let words = [
            0xA9BF_7BFDu32, // 0x1000: stp x29,x30,[sp,#-16]!
            0xD65F_03C0,    // 0x1004: ret
            0xD100_C3FF,    // 0x1008: sub sp,sp,#0x30 (mid-gap, 8-aligned)
            0xD503_201F,    // 0x100C: nop
            0xD65F_03C0,    // 0x1010: ret
        ];
        let (bytes, elf) = stripped_a64_elf(&words);
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].va, 0x1000);
        assert_eq!(funcs[0].source, FunctionSource::Prologue);
    }

    #[test]
    fn bare_sub_sp_with_corroboration_is_a_function() {
        // The same bare `sub sp` IS a function entry when
        // corroborated — by a following frame `stp` (0x1000, the
        // AMan::AddMoney shape), by 16-byte alignment (0x1010), or by
        // being a BL target (0x1034).
        let words = [
            0xD100_C3FF, // 0x1000: sub sp,sp,#0x30
            0xA901_7BFD, // 0x1004: stp x29,x30,[sp,#0x20] (corroborates)
            0xD65F_03C0, // 0x1008: ret
            0xD503_201F, // 0x100C: nop
            0xD100_83FF, // 0x1010: sub sp,sp,#0x20 (16-byte aligned)
            0xD65F_03C0, // 0x1014: ret
            0xD503_201F, // 0x1018: nop
            0xD503_201F, // 0x101C: nop
            0x9400_0005, // 0x1020: bl 0x1034
            0xD65F_03C0, // 0x1024: ret
            0xD503_201F, // 0x1028: nop
            0xD503_201F, // 0x102C: nop
            0xD503_201F, // 0x1030: nop
            0xD100_43FF, // 0x1034: sub sp,sp,#0x10 (BL target)
            0xD65F_03C0, // 0x1038: ret
        ];
        let (bytes, elf) = stripped_a64_elf(&words);
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 3);
        assert_eq!(funcs[0].va, 0x1000);
        assert_eq!(funcs[0].source, FunctionSource::Prologue);
        assert_eq!(funcs[1].va, 0x1010);
        assert_eq!(funcs[1].source, FunctionSource::Prologue);
        assert_eq!(funcs[2].va, 0x1034);
        // 0x1034 is reached as a BL target first, so it is recorded as a
        // call target; the weak-prologue corroboration agrees with it.
        assert_eq!(funcs[2].source, FunctionSource::CallTarget);
    }

    #[test]
    fn bare_sub_sp_prologues_on_fixture_are_corroborated() {
        // Every Layer-3 Prologue entry in the
        // real libUE4.so whose first word is a bare `sub sp` must satisfy
        // at least one corroboration — a frame `stp` within 1-2
        // instructions, a BL/B target, or 16-byte alignment. A bare
        // `sub sp` with none of these is a mid-function stack adjustment,
        // not a function entry.
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        let Ok(data) = std::fs::read(path) else {
            eprintln!("skipping: fixture {path} not present");
            return;
        };
        let elf = ElfBinary::parse(&data).expect("parse libUE4.so");
        let funcs = discover_functions(&data, &elf);
        let Some((text_va, text_off, text_len)) = elf.text_range() else {
            return;
        };
        // BL/B/B.cond targets over.text (same decoding as scan_a64_l3_chunk).
        let mut targets = std::collections::HashSet::new();
        let text_end = text_off.saturating_add(text_len).min(data.len());
        let text = &data[text_off..text_end];
        for (idx, chunk) in text.as_chunks::<4>().0.iter().enumerate() {
            let w = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let va = text_va.wrapping_add((idx * 4) as u64);
            let t = if (w >> 26) == 0x25 || (w >> 26) == 0x05 {
                let imm26 = (((w & 0x03FF_FFFF) as i32) << 6) >> 6;
                Some((va as i64).wrapping_add((imm26 as i64) * 4) as u64)
            } else if (w & 0xFF00_0010) == 0x5400_0000 {
                let imm19 = ((((w >> 5) & 0x7_FFFF) as i32) << 13) >> 13;
                Some((va as i64).wrapping_add((imm19 as i64) * 4) as u64)
            } else {
                None
            };
            if let Some(t) = t {
                targets.insert(t);
            }
        }
        let mut checked = 0usize;
        let mut uncorroborated = Vec::new();
        for f in funcs
            .iter()
            .filter(|f| f.source == FunctionSource::Prologue)
        {
            let Some(off) = elf.va_to_offset(f.va) else {
                continue;
            };
            let Ok(w) = read_u32(&data, off, elf.is_le) else {
                continue;
            };
            if !is_bare_sub_sp_word(w) {
                continue;
            }
            checked += 1;
            let stp_follow = (1..=2).any(|k| {
                read_u32(&data, off + k * 4, elf.is_le)
                    .map(is_a64_stp_sp_word)
                    .unwrap_or(false)
            });
            if !(stp_follow || f.va.is_multiple_of(16) || targets.contains(&f.va)) {
                uncorroborated.push(f.va);
            }
        }
        eprintln!(
            "bare-sub-sp Prologue entries on fixture: {checked}, uncorroborated: {}",
            uncorroborated.len()
        );
        assert!(
            uncorroborated.is_empty(),
            "uncorroborated bare-sub-sp prologues: {:X?}",
            &uncorroborated[..uncorroborated.len().min(8)]
        );
    }

    #[test]
    fn seeds_functions_from_relocation_targets() {
        // A RELATIVE reloc addend pointing at 0x1010 seeds a
        // function there. 0x1010 starts with `str x30,[sp,#-16]!` — a weak
        // prologue with no following `stp` and no BL target, so Layer 3
        // alone does not discover it; the data pointer is the corroboration.
        let mut bytes = vec![0u8; 0x20];
        bytes[0x10..0x14].copy_from_slice(&0xF81F_0FFEu32.to_le_bytes());
        bytes[0x14..0x18].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
        // Bytes 0x18..0x20 are the `.data.rel.ro` slot itself (raw qword 0,
        // as in a PIE — only the relocation addend carries the target).
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![
                SectionInfo {
                    name: ".text".to_string(),
                    sh_type: 1,
                    flags: 6,
                    addr: 0x1000,
                    offset: 0,
                    size: 0x18,
                    entsize: 0,
                    link: 0,
                },
                SectionInfo {
                    name: ".data.rel.ro".to_string(),
                    sh_type: 1,
                    flags: 2,
                    addr: 0x8000,
                    offset: 0x18,
                    size: 8,
                    entsize: 0,
                    link: 0,
                },
            ],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::from_pairs(vec![(0x1010, 0x8000)]),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].va, 0x1010);
        assert_eq!(funcs[0].source, FunctionSource::CallTarget);
    }

    #[test]
    fn function_size_not_capped_at_64kib_and_l3_does_not_cut_l1() {
        // A 128 KiB function keeps its full size, and an L3
        // prologue found inside it (0x1080) does not cut the L1 entry.
        let mut elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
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
                size: 0x1F000,
                entsize: 0,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: 0x1F000,
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let s0 = elf.make_owned_symbol("big_fn", 0x1000, 0, 2, 1, SymbolKind::Export);
        let s1 = elf.make_owned_symbol("next_fn", 0x20000, 0x10, 2, 1, SymbolKind::Export);
        elf.symbols.push(s0);
        elf.symbols.push(s1);
        let mut bytes = vec![0u8; 0x1F000];
        bytes[0x80..0x84].copy_from_slice(&0xA9BF_7BFDu32.to_le_bytes());
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 3);
        assert_eq!(funcs[0].va, 0x1000);
        assert_eq!(funcs[0].size, 0x1F000);
        assert_eq!(funcs[1].va, 0x1080);
        assert_eq!(funcs[1].source, FunctionSource::Prologue);
        assert_eq!(funcs[2].va, 0x20000);

        // Layer 1 alone: a >64 KiB gap between two symbols is not truncated.
        let l1 = discover_layer1_functions(&elf);
        assert_eq!(l1[0].size, 0x1F000);
    }

    #[test]
    fn suppresses_layer3_false_positives_inside_known_functions() {
        // Known symbol fn `real_fn` covers 0x1000..0x1014.
        // At 0x1008 inside `real_fn`, there is an inline `STP X29, X30, [SP, #-16]!` prologue pattern
        // AND a `BL 0x100C` call into middle of `real_fn`. Neither must produce fake `sub_1008`/`sub_100C`.
        let words = [
            0xA9BF_7BFDu32,
            0x9400_0002,
            0xA9BF_7BFDu32,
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
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let sym = elf.make_owned_symbol("real_fn", 0x1000, 0x14, 2, 1, SymbolKind::Export);
        elf.symbols.push(sym);
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].raw_name(&bytes, &elf).as_deref(), Some("real_fn"));
    }
