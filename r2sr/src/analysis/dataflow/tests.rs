    use super::*;
    use crate::analysis::cfg::build_function_cfg;
    use crate::analysis::functions::FunctionSource;
    use crate::analysis::strings::scan_strings;
    use crate::binary::elf::{RelocTable, SectionInfo};
    use std::collections::HashMap;

    #[test]
    fn resolves_indirect_vtable_call_got_and_args() {
        // ELF64 AArch64 layout:
        // .text @ 0x1000..0x1040 (off 0..64):
        //   0x1000: ldr x8, [x0]            -> F9400008 (vptr of arg0)
        //   0x1004: ldr x9, [x8, #0x48]     -> F9402509 (vtable slot +0x48)
        //   0x1008: adrp x1, +0x2000 (->3000) -> 90000001 | (2<<29) => 0xD0000001? wait imm=+2 -> immlo=2(bits30:29=10)=>0xD0000001?
        // Actually use ADRP imm=+2: immlo = 2 (0b10 -> bits 30:29 = 10 => 0x8000_0000 | 0x4000_0000 = 0xD000_0000)!
        //   0x100C: add x1, x1, #0x10       -> 91004021 (x1 = 0x3010 = "hello_vcall")
        //   0x1010: mov w2, #7              -> 528000E2
        //   0x1014: blr x9                  -> D63F0120 (vtable[+0x48], x0=arg0, x1="hello_vcall", x2=7)
        //   0x1018: ret                     -> D65F03C0
        // .rodata @ 0x3000 (off 0x100, size 64):
        //   0x3010 (off 0x110): b"hello_vcall\0"
        let mut bytes = vec![0u8; 512];
        let code: [u32; 7] = [
            0xF940_0008,
            0xF940_2509,
            0xD000_0001, // adrp x1, +2 pages (0x1008 -> 0x3000)
            0x9100_4021, // add x1, x1, #0x10 -> 0x3010
            0x5280_00E2, // mov w2, #7
            0xD63F_0120, // blr x9
            0xD65F_03C0, // ret
        ];
        for (i, w) in code.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        bytes[0x110..0x11C].copy_from_slice(b"hello_vcall\0");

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
                    size: 28,
                    entsize: 0,
                    link: 0,
                },
                SectionInfo {
                    name: ".rodata".to_string(),
                    sh_type: 1,
                    flags: 2,
                    addr: 0x3000,
                    offset: 0x100,
                    size: 64,
                    entsize: 1,
                    link: 0,
                },
            ],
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
            size: 28,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        let strings = scan_strings(&bytes, &elf);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        let df = analyze_function_dataflow(
            &bytes,
            &elf,
            &funcs,
            &cfg,
            |va| {
                strings
                    .binary_search_by_key(&va, |s| s.va)
                    .ok()
                    .map(|i| &strings[i])
            },
            |_| None,
        );

        assert_eq!(df.call_sites.len(), 1);
        let cs = &df.call_sites[0];
        assert!(cs.is_indirect);
        assert!(
            cs.target_label.contains("vtable[+0x48]"),
            "got {}",
            cs.target_label
        );
        assert!(
            cs.args.iter().any(|a| a == "x0=arg0"),
            "args: {:?}",
            cs.args
        );
        assert!(
            cs.args.iter().any(|a| a == "x1=\"hello_vcall\""),
            "args: {:?}",
            cs.args
        );
        assert!(cs.args.iter().any(|a| a == "x2=7"), "args: {:?}", cs.args);
        assert_eq!(df.struct_accesses.len(), 1);
        assert_eq!(df.struct_accesses[0].base_arg, 0);
        assert_eq!(df.struct_accesses[0].offset, 0);
        assert!(!df.truncated, "small synthetic function must not truncate");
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

    /// Runs the full cfg + dataflow pipeline on the fixture for one
    /// function. Strings/symbols come from the real ELF (demangled).
    fn analyze_fixture(target_va: u64) -> Option<FunctionDataflow> {
        let (data, elf, funcs) = fixture()?;
        let cfg = crate::analysis::cfg::build_function_cfg(&data, &elf, &funcs, target_va);
        let strings = crate::analysis::strings::scan_strings(&data, &elf);
        let df = analyze_function_dataflow(
            &data,
            &elf,
            &funcs,
            &cfg,
            |va| {
                strings
                    .binary_search_by_key(&va, |s| s.va)
                    .ok()
                    .map(|i| &strings[i])
            },
            |va| {
                elf.symbols.iter().find(|s| s.va == va).map(|s| {
                    let raw = elf.sym_raw_bytes(&data, s);
                    let raw_str = std::str::from_utf8(raw).unwrap_or("");
                    Cow::Owned(
                        demangle_raw_with_scratch(raw_str, &mut DemangleScratch::default())
                            .into_owned(),
                    )
                })
            },
        );
        Some(df)
    }

    #[test]
    fn resolves_slot_load_from_relative_reloc() {
        // _ZTV4AMan+0x208 (0x6e27210) lives in.data.rel.ro: the raw file
        // bytes there are 0, so only the RELATIVE reloc yields the real
        // value 0x2fa4e28 (UObject::GetConfigOverridePlatform() const).
        let Some((data, elf, _funcs)) = fixture() else {
            return;
        };
        assert_eq!(
            resolve_slot_load(&data, &elf, 0x6e27210),
            AbsVal::Addr(0x2fa4e28)
        );
    }

    #[test]
    fn resolves_add_money_vtable_slot_to_real_function() {
        // AMan::AddMoney (0x334d700): `ldr x8, [x19]; ldr x20, [x8, #520];
        // bl FindFunctionChecked; blr x20` — the blr must resolve through
        // this's vtable (class AMan) to ProcessEvent. `slot_off` is
        // measured from the object vptr, i.e. _ZTV + 0x10 (header) + 520;
        // in the bench libUE4 that slot holds AActor::ProcessEvent
        // (0x45cda24), verified with the slot_check example.
        let Some(df) = analyze_fixture(0x334d700) else {
            return;
        };
        let cs = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x334d738)
            .expect("blr x20 call site at 0x334d738");
        assert!(cs.is_indirect, "cs: {:?}", cs);
        assert_eq!(cs.target_va, Some(0x45cda24), "cs: {:?}", cs);
        assert!(
            cs.target_label.contains("ProcessEvent"),
            "label: {}",
            cs.target_label
        );
        assert_eq!(cs.confidence, Confidence::Resolved);
    }

    #[test]
    fn resolves_three_level_field_ptr_chains_in_buy_ammo_pistol() {
        // UHUDWidget::BuyAmmoPistol (0x32bb088): two chains that must
        // survive the FieldPtr -> FieldPtr -> VtableLoad steps.
        // (a) ldr x8, [x20] / ldr x8, [x8, #328] / blr x8
        // (b) ldr x8, [x19, #648] / ldr x0, [x8, #1880] / ldr x8, [x0] /
        //     ldr x8, [x8, #1656] / blr x8
        let Some(df) = analyze_fixture(0x32bb088) else {
            return;
        };
        let cs_a = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x32bb0e0)
            .expect("blr x8 call site at 0x32bb0e0");
        assert!(cs_a.is_indirect, "cs_a: {:?}", cs_a);
        assert!(
            cs_a.target_label.contains("vtable[+0x148]"),
            "label: {}",
            cs_a.target_label
        );
        let cs_b = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x32bb170)
            .expect("blr x8 call site at 0x32bb170");
        assert!(cs_b.is_indirect, "cs_b: {:?}", cs_b);
        assert!(
            cs_b.target_label.contains("vtable[+0x678]"),
            "label: {}",
            cs_b.target_label
        );
    }

    #[test]
    fn records_br_tail_calls_as_call_sites() {
        // QueueWork (0x31a0b54): `br x1` at 0x31a0b68 after
        // `ldr x1, [x8, #16]` through this's vptr. The slot is
        // vptr-relative, so it reads _ZTV + 0x10 (header) + 0x10,
        // which holds FRunnable::Stop in the bench libUE4
        // (FImgMediaSchedulerThread vtable: Init/Run/Stop/Exit).
        let Some(df) = analyze_fixture(0x31a0b54) else {
            return;
        };
        let cs = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x31a0b68)
            .expect("br x1 call site at 0x31a0b68");
        assert_eq!(cs.mnemonic, "br");
        assert!(cs.is_indirect, "cs: {:?}", cs);
        assert_eq!(cs.target_va, Some(0x301e1f0), "cs: {:?}", cs);
        assert!(
            cs.target_label.contains("FRunnable::Stop"),
            "label: {}",
            cs.target_label
        );
        assert_eq!(cs.confidence, Confidence::Resolved);
        // BeginPickupWeapon (0x3357968): the vtable pointer is spilled to
        // [sp, #8] across a call and reloaded into x3 before `br x3`.
        // The slot resolves through AMyPlayerController's own vtable to
        // the real function, so the label is the resolved name, not the
        // heuristic `vtable[+0x208]` form.
        let Some(df) = analyze_fixture(0x3357968) else {
            return;
        };
        let cs = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x33579ac)
            .expect("br x3 call site at 0x33579ac");
        assert_eq!(cs.mnemonic, "br");
        assert!(cs.is_indirect, "cs: {:?}", cs);
        assert_eq!(cs.target_va, Some(0x45cda24), "cs: {:?}", cs);
        assert!(
            cs.target_label.contains("ProcessEvent"),
            "label: {}",
            cs.target_label
        );
        assert_eq!(cs.confidence, Confidence::Resolved);
        // PauseRendering (0x2f7beb4): the chain goes through a.bss object
        // whose runtime value is statically unknowable, so the site must
        // exist as an indirect `br` with no resolved target.
        let Some(df) = analyze_fixture(0x2f7beb4) else {
            return;
        };
        let cs = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x2f7bf4c)
            .expect("br x1 call site at 0x2f7bf4c");
        assert_eq!(cs.mnemonic, "br");
        assert!(cs.is_indirect, "cs: {:?}", cs);
        assert_eq!(cs.target_va, None, "cs: {:?}", cs);
    }

    #[test]
    fn reports_x4_and_float_call_args() {
        // TransitionResource (0x3399ec8): ImagePipelineBarrier at
        // 0x3399fac takes x4 = [sp+8] (written after the previous call).
        // The dataflow's StackOff is relative to the *entry* SP, and the
        // prologue does `sub sp, sp, #0x60`, so current sp+8 is entry
        // sp-88 — the same address, expressed in entry-SP terms.
        let Some(df) = analyze_fixture(0x3399ec8) else {
            return;
        };
        let cs = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x3399fac)
            .expect("call site at 0x3399fac");
        assert!(
            cs.args.iter().any(|a| a == "x0=(arg1+0x40)"),
            "args: {:?}",
            cs.args
        );
        assert!(
            cs.args.iter().any(|a| a == "x1=(arg2+0x10)"),
            "args: {:?}",
            cs.args
        );
        assert!(cs.args.iter().any(|a| a == "x2=0"), "args: {:?}", cs.args);
        assert!(
            cs.args.iter().any(|a| a == "x3=arg3"),
            "args: {:?}",
            cs.args
        );
        let x4 = cs.args.iter().position(|a| a == "x4=[sp-88]");
        assert!(x4.is_some(), "args: {:?}", cs.args);
        assert!(
            cs.args_prepared[x4.unwrap()],
            "prepared: {:?}",
            cs.args_prepared
        );
        // PlayWeaponAnimation3p (0x331aae4): the tail-call `b 0x32cda48`
        // at 0x331aaf8 passes `fmov s0, #1.0`; x1 is a passthrough arg.
        let Some(df) = analyze_fixture(0x331aae4) else {
            return;
        };
        let cs = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x331aaf8)
            .expect("call site at 0x331aaf8");
        let s0 = cs.args.iter().position(|a| a == "s0=1.0");
        assert!(s0.is_some(), "args: {:?}", cs.args);
        assert!(
            cs.args_prepared[s0.unwrap()],
            "prepared: {:?}",
            cs.args_prepared
        );
        let x1 = cs.args.iter().position(|a| a == "x1=arg1");
        assert!(x1.is_some(), "args: {:?}", cs.args);
        assert!(
            !cs.args_prepared[x1.unwrap()],
            "x1 is passthrough, prepared: {:?}",
            cs.args_prepared
        );
    }

    /// Minimal synthetic AArch64 ELF: the given words as `.text` at 0x1000.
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

    #[test]
    fn const_zero_formats_as_zero_not_a_bogus_string() {
        // Regression: Const(0) used to resolve VA 0 (the ELF header page,
        // which looks "mappable") as a pointer and format as whatever
        // string the header bytes landed on ("strtod").
        let Some((data, elf, funcs)) = fixture() else {
            return;
        };
        let s = format_abs_val(&data, &elf, &funcs, &|_| None, &|_| None, AbsVal::Const(0));
        assert_eq!(s, "0");
    }

    #[test]
    fn marks_truncated_on_stack_eviction() {
        // 65 distinct stack stores overflow the 64-slot spill model
        // (the old 16-slot bound evicted at 17 stores).
        let mut words = Vec::with_capacity(66);
        for i in 0..65u32 {
            // str x0, [sp, #(i*8)]: 0xF9000000 | ((i) << 10) | (31 << 5)
            words.push(0xF900_0000u32 | (i << 10) | (31 << 5));
        }
        words.push(0xD65F_03C0); // ret
        let (bytes, elf, funcs) = make_a64_elf(&words);
        let cfg = crate::analysis::cfg::build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        let df = analyze_function_dataflow(&bytes, &elf, &funcs, &cfg, |_| None, |_| None);
        assert!(
            df.truncated,
            "65 stack stores must overflow the spill model"
        );
    }

    #[test]
    fn sixty_four_stack_stores_do_not_truncate() {
        // The 64-slot bound itself must hold without eviction.
        let mut words = Vec::with_capacity(65);
        for i in 0..64u32 {
            words.push(0xF900_0000u32 | (i << 10) | (31 << 5));
        }
        words.push(0xD65F_03C0); // ret
        let (bytes, elf, funcs) = make_a64_elf(&words);
        let cfg = crate::analysis::cfg::build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        let df = analyze_function_dataflow(&bytes, &elf, &funcs, &cfg, |_| None, |_| None);
        assert!(!df.truncated, "64 stack stores must fit the spill model");
        assert_eq!(df.max_stack_slots, 64);
    }

    #[test]
    fn measures_max_stack_slots_on_fixture() {
        // Prove the 64-slot bound against real code. Run
        // cfg + dataflow over a spread sample of libUE4.so
        // layer-1 functions plus the big example functions, and
        // record the high-water mark of simultaneously live spill slots.
        // The bound is safe only if no sampled function evicts (i.e. the
        // max stays below the capacity with headroom to spare).
        let Some((data, elf, funcs)) = fixture() else {
            return;
        };
        let strings = crate::analysis::strings::scan_strings(&data, &elf);
        let get_str = |va: u64| {
            strings
                .binary_search_by_key(&va, |s| s.va)
                .ok()
                .map(|i| &strings[i])
        };
        let get_sym = |va: u64| {
            elf.symbols.iter().find(|s| s.va == va).map(|s| {
                let raw = elf.sym_raw_bytes(&data, s);
                let raw_str = std::str::from_utf8(raw).unwrap_or("");
                Cow::Owned(
                    demangle_raw_with_scratch(raw_str, &mut DemangleScratch::default())
                        .into_owned(),
                )
            })
        };
        // Spread sample: every 113th layer-1 function (covers the whole
        // file) + the example functions, which are among the largest.
        let mut sample: Vec<u64> = funcs.iter().step_by(113).take(250).map(|f| f.va).collect();
        for va in [0x331aa94u64, 0x334d700, 0x32bb088, 0x3399ec8, 0x331aae4] {
            sample.push(va);
        }
        let mut max_seen = 0usize;
        let mut worst_va = 0u64;
        let mut visit_cap_truncated = 0usize;
        for va in &sample {
            let cfg = crate::analysis::cfg::build_function_cfg(&data, &elf, &funcs, *va);
            let df = analyze_function_dataflow(&data, &elf, &funcs, &cfg, get_str, get_sym);
            if df.max_stack_slots > max_seen {
                max_seen = df.max_stack_slots;
                worst_va = *va;
            }
            if df.truncated {
                // `truncated` also covers the per-block visit cap:
                // with max_seen below the capacity no sampled function
                // evicted a spill slot, so any truncation here is the
                // visit cap, not the stack.
                visit_cap_truncated += 1;
            }
        }
        eprintln!(
            "max live spill slots over {} fixture functions: {} (worst 0x{:X}); truncated (visit cap): {}",
            sample.len(),
            max_seen,
            worst_va,
            visit_cap_truncated
        );
        assert!(
            max_seen < ABS_STACK_SLOTS,
            "sampled max {max_seen} leaves no headroom under the {ABS_STACK_SLOTS}-slot bound"
        );
    }
