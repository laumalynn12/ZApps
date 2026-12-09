    use super::*;
    use crate::binary::elf::{Arch, ElfBinary, SectionInfo};
    use std::collections::HashMap;

    #[test]
    fn scans_ascii_and_utf16le_strings() {
        let mut blob = Vec::new();
        blob.extend_from_slice(b"\x00\x01\x02GodModeEnabled\x00\x00");
        // UTF-16LE "Boss"
        blob.extend_from_slice(b"B\x00o\x00s\x00s\x00\x00\x00");

        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".rodata".to_string(),
                sh_type: 1,
                flags: 2,
                addr: 0x5000,
                offset: 0,
                size: blob.len() as u64,
                entsize: 1,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: blob.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };

        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].read_preview(&blob, 64), "GodModeEnabled");
        assert_eq!(items[0].va, 0x5003);
        assert_eq!(items[1].read_preview(&blob, 64), "Boss");
        assert_eq!(items[1].encoding, StringEncoding::Utf16Le);
    }

    #[test]
    fn scans_utf16le_non_ascii_and_fstring() {
        // UTF-16 with a non-ASCII unit (é) must not be cut off,
        // and a UE4 int32 length-prefixed FString must be found.
        let mut blob = Vec::new();
        // UTF-16LE "Héllo" + double-null terminator.
        for u in [0x48u16, 0xE9, 0x6C, 0x6C, 0x6F, 0] {
            blob.extend_from_slice(&u.to_le_bytes());
        }
        blob.extend_from_slice(&[0u8; 2]);
        // FString: int32 length 5 ("Boss" + NUL) + UTF-16 units.
        blob.extend_from_slice(&5i32.to_le_bytes());
        for u in [0x42u16, 0x6F, 0x73, 0x73, 0] {
            blob.extend_from_slice(&u.to_le_bytes());
        }
        // UTF-16LE "End" + "!" at end of section (no terminator): too short
        // (< 4 chars), so it must not appear; instead check end-of-section
        // termination with a 4-char run below.
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".rodata".to_string(),
                sh_type: 1,
                flags: 2,
                addr: 0x5000,
                offset: 0,
                size: blob.len() as u64,
                entsize: 1,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: blob.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };

        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].read_preview(&blob, 64), "Héllo");
        assert_eq!(items[0].encoding, StringEncoding::Utf16Le);
        assert_eq!(items[0].va, 0x5000);
        assert_eq!(items[1].read_preview(&blob, 64), "Boss");
        assert_eq!(items[1].encoding, StringEncoding::Utf16Le);
        assert_eq!(items[1].va, 0x5012);
    }

    #[test]
    fn scans_utf16le_at_end_of_section_without_terminator() {
        // A UTF-16 run ending at the end of the section is a
        // valid string even without a double-null terminator.
        let mut blob = Vec::new();
        for u in [0x54u16, 0x61, 0x69, 0x6C] {
            blob.extend_from_slice(&u.to_le_bytes());
        }
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".rodata".to_string(),
                sh_type: 1,
                flags: 2,
                addr: 0x5000,
                offset: 0,
                size: blob.len() as u64,
                entsize: 1,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: blob.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].read_preview(&blob, 64), "Tail");
        assert_eq!(items[0].encoding, StringEncoding::Utf16Le);
    }

    #[test]
    fn does_not_scan_writable_data_sections() {
        // `.data.rel.ro` (pointers/zeros) must not be scanned,
        // while `.rodata` still is.
        let mut blob = Vec::new();
        blob.extend_from_slice(b"VisibleString\x00");
        blob.extend_from_slice(b"SecretString\x00");
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![
                SectionInfo {
                    name: ".rodata".to_string(),
                    sh_type: 1,
                    flags: 2,
                    addr: 0x5000,
                    offset: 0,
                    size: 14,
                    entsize: 1,
                    link: 0,
                },
                SectionInfo {
                    name: ".data.rel.ro".to_string(),
                    sh_type: 1,
                    flags: 3,
                    addr: 0x6000,
                    offset: 14,
                    size: 13,
                    entsize: 1,
                    link: 0,
                },
            ],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: blob.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].read_preview(&blob, 64), "VisibleString");
        assert_eq!(items[0].va, 0x5000);
    }

    #[test]
    fn scans_long_strings_without_splitting_or_skipping_bytes() {
        let mut blob = b"\x00\x00".to_vec();
        blob.extend(std::iter::repeat_n(b'A', 700));
        blob.push(0);

        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".rodata.str1.1".to_string(),
                sh_type: 1,
                flags: 0x22, // SHF_ALLOC | SHF_STRINGS
                addr: 0x6000,
                offset: 0,
                size: blob.len() as u64,
                entsize: 1,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: blob.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };

        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].byte_len, 700);
        assert_eq!(items[0].va, 0x6002);
    }

    /// Single `.rodata` section at 0x5000 covering `blob`.
    fn rodata_elf(blob: &[u8]) -> ElfBinary {
        ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".rodata".to_string(),
                sh_type: 1,
                flags: 2,
                addr: 0x5000,
                offset: 0,
                size: blob.len() as u64,
                entsize: 1,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: blob.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        }
    }

    #[test]
    fn strings_over_64k_are_not_truncated() {
        // byte_len was u16, so strings over 65,535 bytes
        // truncated. Both an ASCII and a UTF-16 run over the old cap keep
        // their full length now.
        let mut ascii = vec![b'A'; 70_000];
        ascii.push(0);
        let elf = rodata_elf(&ascii);
        let items = scan_strings(&ascii, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].byte_len, 70_000);
        assert_eq!(items[0].read_preview(&ascii, 3), "AAA");

        let mut utf16 = Vec::with_capacity(80_004);
        for _ in 0..40_000 {
            utf16.extend_from_slice(&0x41u16.to_le_bytes());
        }
        utf16.extend_from_slice(&[0, 0, 0, 0]);
        let elf = rodata_elf(&utf16);
        let items = scan_strings(&utf16, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].byte_len, 80_000);
        assert_eq!(items[0].encoding, StringEncoding::Utf16Le);
        assert_eq!(items[0].read_preview(&utf16, 5).chars().count(), 5);
    }

    #[test]
    fn short_ascii_string_at_section_end_without_nul_is_found() {
        // Off-by-one: a 4-7 char ASCII run reaching the end
        // of the section is terminated by the section itself (like a
        // UTF-16 run), so it must be reported, not dropped for lack of a
        // NUL terminator.
        let blob = b"Tail".to_vec();
        let elf = rodata_elf(&blob);
        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].read_preview(&blob, 64), "Tail");
        assert_eq!(items[0].encoding, StringEncoding::Ascii);
    }

    #[test]
    fn utf16_run_starting_with_ascii_char_is_one_string() {
        // Merge, documented decision: `"X\0"` followed by
        // UTF-16 `"Boss"` is byte-identical to UTF-16 `"XBoss"`, and on
        // the libUE4.so `.rodata` 23,059 of 23,336 all-ASCII
        // UTF-16 runs have exactly this shape — the samples are genuine
        // UTF-16 strings (`"Unknown"`, `"/UE4Game/..."`), so the run is
        // reported as one UTF-16 string rather than split.
        let mut blob = Vec::new();
        blob.extend_from_slice(b"X\x00B\x00o\x00s\x00s\x00\x00\x00");
        let elf = rodata_elf(&blob);
        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].read_preview(&blob, 64), "XBoss");
        assert_eq!(items[0].encoding, StringEncoding::Utf16Le);
        assert_eq!(items[0].va, 0x5000);
    }

    #[test]
    fn parallel_scan_matches_single_threaded_on_fixture() {
        // The parallel scan splits sections at NUL-run boundaries; the
        // result must be bit-identical to the single-threaded scan on
        // the fixture (60,769 strings), or the split logic
        // is wrong. Forces the parallel path with 4 threads even on
        // single-CPU machines, and also checks the public entry point.
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        let Ok(data) = std::fs::read(path) else {
            eprintln!("skipping: fixture {path} not present");
            return;
        };
        let elf = ElfBinary::parse(&data).expect("parse libUE4.so");
        let sections = string_sections(&data, &elf);
        let mut single = Vec::new();
        for (sec_idx, base_va, start, end) in &sections {
            scan_ascii_range(&data, *sec_idx, *base_va, *start, *start, *end, &mut single);
        }
        single.sort_unstable_by_key(|s| s.va);
        let par = scan_strings_parallel(&data, &sections, 4)
            .expect("parallel scan must split the fixture");
        let mut par_sorted = par;
        par_sorted.sort_unstable_by_key(|s| s.va);
        assert_eq!(par_sorted.len(), single.len());
        assert_eq!(par_sorted, single);
        // Public entry point (parallel when threads allow) agrees too.
        let via_public = scan_strings(&data, &elf);
        assert_eq!(via_public.len(), single.len());
        assert_eq!(via_public, single);
    }
