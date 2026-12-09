    use super::*;

    #[test]
    fn parses_minimal_elf64_header_and_maps_va() {
        let mut buf = vec![0u8; 256];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // LE
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&0xB7u16.to_le_bytes()); // AArch64
        buf[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // entry
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum

        // One PT_LOAD segment at offset 0..256, vaddr 0x1000..0x1100.
        buf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[68..72].copy_from_slice(&5u32.to_le_bytes()); // R|X
        buf[72..80].copy_from_slice(&0u64.to_le_bytes()); // offset
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes()); // vaddr
        buf[96..104].copy_from_slice(&256u64.to_le_bytes()); // filesz
        buf[104..112].copy_from_slice(&256u64.to_le_bytes()); // memsz

        let elf = ElfBinary::parse(&buf).expect("parse minimal ELF64");
        assert_eq!(elf.arch, Arch::AArch64);
        assert_eq!(elf.va_to_offset(0x1040), Some(0x40));
        assert_eq!(elf.offset_to_va(0x40), Some(0x1040));
    }

    #[test]
    fn parses_big_endian_mips_and_arm_mapping_symbols() {
        // Minimal big-endian MIPS32 ELF.
        let mut be = vec![0u8; 128];
        be[0..4].copy_from_slice(b"\x7FELF");
        be[4] = 1; // ELF32
        be[5] = 2; // MSB (Big-Endian)
        be[16..18].copy_from_slice(&3u16.to_be_bytes());
        be[18..20].copy_from_slice(&0x08u16.to_be_bytes()); // EM_MIPS
        be[24..28].copy_from_slice(&0x400100u32.to_be_bytes());
        let mips = ElfBinary::parse(&be).expect("parse BE MIPS32 ELF");
        assert!(!mips.is_64);
        assert!(!mips.is_le);
        assert_eq!(mips.arch, Arch::Mips32);
        assert_eq!(mips.entry_va, 0x400100);

        // ARM32 mapping symbols ($a/$t/$d) + STT_FUNC bit0 without polluting user symbols.
        // Layout: EHDR (52B) + SHDR[0..4] (4*40 = 160B at off 64) +.shstrtab +.strtab +.symtab.
        let mut arm = vec![0u8; 512];
        arm[0..4].copy_from_slice(b"\x7FELF");
        arm[4] = 1;
        arm[5] = 1;
        arm[16..18].copy_from_slice(&3u16.to_le_bytes());
        arm[18..20].copy_from_slice(&0x28u16.to_le_bytes()); // EM_ARM
        arm[24..28].copy_from_slice(&0x1021u32.to_le_bytes()); // Thumb entry (bit0=1)
        arm[32..36].copy_from_slice(&64u32.to_le_bytes()); // shoff
        arm[46..48].copy_from_slice(&40u16.to_le_bytes()); // shentsize
        arm[48..50].copy_from_slice(&4u16.to_le_bytes()); // shnum
        arm[50..52].copy_from_slice(&1u16.to_le_bytes()); // shstrndx

        let shstr = b"\0.shstrtab\0.strtab\0.symtab\0";
        arm[240..240 + shstr.len()].copy_from_slice(shstr);
        // .strtab: "\0$a\0$t.0\0$d\0thumb_fn\0"
        let strs = b"\0$a\0$t.0\0$d\0thumb_fn\0";
        arm[280..280 + strs.len()].copy_from_slice(strs);

        // Helper to write ELF32 Shdr at slot i
        let write_shdr = |buf: &mut [u8],
                          idx: usize,
                          name: u32,
                          ty: u32,
                          off: u32,
                          size: u32,
                          link: u32,
                          ent: u32| {
            let b = 64 + idx * 40;
            buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
            buf[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
            buf[b + 16..b + 20].copy_from_slice(&off.to_le_bytes());
            buf[b + 20..b + 24].copy_from_slice(&size.to_le_bytes());
            buf[b + 24..b + 28].copy_from_slice(&link.to_le_bytes());
            buf[b + 36..b + 40].copy_from_slice(&ent.to_le_bytes());
        };
        write_shdr(&mut arm, 1, 1, 3, 240, shstr.len() as u32, 0, 0);
        write_shdr(&mut arm, 2, 11, 3, 280, strs.len() as u32, 0, 0);
        // 4 Elf32_Sym entries (16B each = 64B) at offset 320, linked to section 2
        write_shdr(&mut arm, 3, 19, 2, 320, 64, 2, 16);

        let write_sym =
            |buf: &mut [u8], idx: usize, name: u32, val: u32, size: u32, info: u8, shndx: u16| {
                let b = 320 + idx * 16;
                buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
                buf[b + 4..b + 8].copy_from_slice(&val.to_le_bytes());
                buf[b + 8..b + 12].copy_from_slice(&size.to_le_bytes());
                buf[b + 12] = info;
                buf[b + 14..b + 16].copy_from_slice(&shndx.to_le_bytes());
            };
        write_sym(&mut arm, 0, 1, 0x1000, 0, 0, 1); // $a @ 0x1000
        write_sym(&mut arm, 1, 4, 0x1010, 0, 0, 1); // $t.0 @ 0x1010
        write_sym(&mut arm, 2, 9, 0x1024, 0, 0, 1); // $d @ 0x1024
        write_sym(&mut arm, 3, 12, 0x1011, 8, (1 << 4) | 2, 1); // thumb_fn STT_FUNC @ 0x1011

        let parsed = ElfBinary::parse(&arm).expect("parse ARM ELF with mapping symbols");
        assert_eq!(parsed.arch, Arch::Arm);
        assert_eq!(parsed.entry_va, 0x1020);
        // Only thumb_fn should remain in user symbols ($a/$t.0/$d filtered out).
        assert_eq!(parsed.symbols.len(), 1);
        assert_eq!(parsed.symbols[0].raw_name(&arm, &parsed), "thumb_fn");
        assert_eq!(parsed.symbols[0].va, 0x1010);
        assert_eq!(parsed.arm_mode_at(0x1000), ArmMode::Arm);
        assert_eq!(parsed.arm_mode_at(0x1010), ArmMode::Thumb);
        assert_eq!(parsed.arm_mode_at(0x1020), ArmMode::Thumb);
        assert_eq!(parsed.arm_mode_at(0x1024), ArmMode::Data);
        assert_eq!(parsed.next_arm_map_va(0x1024), None);
    }

    #[test]
    fn guards_bounds_and_parses_relr_data_relocations() {
        // ELF64 LE AArch64 with PT_LOAD(0..512 -> 0x1000..0x1200) +.relr.dyn pointing at 0x1100
        let mut buf = vec![0u8; 512];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[40..48].copy_from_slice(&128u64.to_le_bytes()); // shoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&3u16.to_le_bytes());
        buf[62..64].copy_from_slice(&1u16.to_le_bytes());

        // PT_LOAD at off 64
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[68..72].copy_from_slice(&6u32.to_le_bytes());
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&512u64.to_le_bytes());
        buf[104..112].copy_from_slice(&512u64.to_le_bytes());

        let shstr = b"\0.shstrtab\0.relr.dyn\0";
        buf[320..320 + shstr.len()].copy_from_slice(shstr);
        // .relr.dyn entry at off 352: base = 0x1180 (even) -> pointer stored at VA 0x1180 (off 0x180)
        buf[352..360].copy_from_slice(&0x1180u64.to_le_bytes());
        buf[0x180..0x188].copy_from_slice(&0x5000u64.to_le_bytes());

        let write_shdr64 =
            |b: &mut [u8], idx: usize, name: u32, ty: u32, off: u64, sz: u64, ent: u64| {
                let p = 128 + idx * 64;
                b[p..p + 4].copy_from_slice(&name.to_le_bytes());
                b[p + 4..p + 8].copy_from_slice(&ty.to_le_bytes());
                b[p + 24..p + 32].copy_from_slice(&off.to_le_bytes());
                b[p + 32..p + 40].copy_from_slice(&sz.to_le_bytes());
                b[p + 56..p + 64].copy_from_slice(&ent.to_le_bytes());
            };
        write_shdr64(&mut buf, 1, 1, 3, 320, shstr.len() as u64, 0);
        write_shdr64(&mut buf, 2, 11, SHT_RELR, 352, 8, 8);

        let elf = ElfBinary::parse(&buf).expect("parse RELR ELF64");
        assert_eq!(elf.relocs(&buf).get_vec(0x5000), vec![0x1180]);
        assert_eq!(elf.va_to_offset(u64::MAX), None);
        assert!(read_u64(&buf, usize::MAX, true).is_err());
    }

    #[test]
    fn fuzz_byte_mutations_zero_panic() {
        use crate::analysis::functions::discover_functions;
        use crate::analysis::strings::scan_strings;
        use crate::analysis::xrefs::{find_xrefs_to, inspect_function_flow};
        use crate::arch::decode_instruction_ex;
        use std::panic::{catch_unwind, AssertUnwindSafe};

        // Base valid minimal ELF64 AArch64 fixture with.text and.rodata
        let mut base = vec![0u8; 512];
        base[0..4].copy_from_slice(b"\x7FELF");
        base[4] = 2;
        base[5] = 1;
        base[16..18].copy_from_slice(&3u16.to_le_bytes());
        base[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        base[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        base[32..40].copy_from_slice(&64u64.to_le_bytes());
        base[54..56].copy_from_slice(&56u16.to_le_bytes());
        base[56..58].copy_from_slice(&1u16.to_le_bytes());
        base[64..68].copy_from_slice(&1u32.to_le_bytes());
        base[68..72].copy_from_slice(&5u32.to_le_bytes());
        base[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        base[96..104].copy_from_slice(&512u64.to_le_bytes());
        base[104..112].copy_from_slice(&512u64.to_le_bytes());
        base[256..260].copy_from_slice(&0xA9BF_7BFDu32.to_le_bytes());
        base[260..264].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
        base[300..312].copy_from_slice(b"hello_world\0");

        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let next_rand = |s: &mut u64| -> u64 {
            *s ^= *s << 13;
            *s ^= *s >> 7;
            *s ^= *s << 17;
            *s
        };

        for iter in 0..200 {
            let mut mutated = base.clone();
            if iter % 5 == 0 {
                let trunc = (next_rand(&mut seed) as usize) % (base.len() + 1);
                mutated.truncate(trunc);
            }
            if !mutated.is_empty() {
                for _ in 0..6 {
                    let pos = (next_rand(&mut seed) as usize) % mutated.len();
                    mutated[pos] = (next_rand(&mut seed) & 0xFF) as u8;
                }
            }
            let res = catch_unwind(AssertUnwindSafe(|| {
                if let Ok(elf) = ElfBinary::parse(&mutated) {
                    let strings = scan_strings(&mutated, &elf);
                    let funcs = discover_functions(&mutated, &elf);
                    let syms: HashMap<u64, String> = elf
                        .symbols
                        .iter()
                        .map(|s| (s.va, s.raw_name(&mutated, &elf).into_owned()))
                        .collect();
                    let syms_ref: HashMap<u64, &str> =
                        syms.iter().map(|(&k, v)| (k, v.as_str())).collect();
                    let str_map: HashMap<u64, _> = strings.iter().map(|s| (s.va, s)).collect();
                    if let Some(f) = funcs.first() {
                        let _ = inspect_function_flow(
                            &mutated, &elf, &funcs, &str_map, &syms_ref, f.va,
                        );
                        let _ = find_xrefs_to(&mutated, &elf, &funcs, f.va);
                    }
                    let _ = decode_instruction_ex(
                        elf.arch,
                        0x1000,
                        &mutated[..mutated.len().min(16)],
                        elf.is_le,
                        false,
                    );
                }
            }));
            assert!(res.is_ok(), "panic on mutation iter {iter}");
        }
    }

    #[test]
    fn parses_sectionless_elf_via_pt_dynamic_and_got_imports() {
        // Sectionless ELF64 LE (shnum = 0):
        // PT_LOAD[0]: off 0..2048, va 0x1000..0x1800
        // PT_DYNAMIC: off 0x100..0x240, va 0x1100
        // .dynstr: off 0x300..0x340, va 0x1300 ("\0malloc\0my_export\0")
        // .dynsym: off 0x380..0x3C8, va 0x1380 (3 entries * 24B)
        // DT_HASH: off 0x400, va 0x1400 (nbucket=1, nchain=3)
        // DT_JMPREL: off 0x440, va 0x1440 (1 RELA entry pointing GOT slot 0x1700 -> sym 1 "malloc")
        let mut buf = vec![0u8; 2048];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0xB7u16.to_le_bytes()); // AArch64
        buf[24..32].copy_from_slice(&0x1500u64.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum

        // PHDR 0: PT_LOAD
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[68..72].copy_from_slice(&5u32.to_le_bytes());
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&2048u64.to_le_bytes());
        buf[104..112].copy_from_slice(&2048u64.to_le_bytes());

        // PHDR 1: PT_DYNAMIC at off 0x100..0x240, va 0x1100
        let ph1 = 64 + 56;
        buf[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes());
        buf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
        buf[ph1 + 8..ph1 + 16].copy_from_slice(&0x100u64.to_le_bytes());
        buf[ph1 + 16..ph1 + 24].copy_from_slice(&0x1100u64.to_le_bytes());
        buf[ph1 + 32..ph1 + 40].copy_from_slice(&0x140u64.to_le_bytes());
        buf[ph1 + 40..ph1 + 48].copy_from_slice(&0x140u64.to_le_bytes());

        // Dynamic table at 0x100
        let mut dpos = 0x100usize;
        let mut put_dyn = |tag: u64, val: u64| {
            buf[dpos..dpos + 8].copy_from_slice(&tag.to_le_bytes());
            buf[dpos + 8..dpos + 16].copy_from_slice(&val.to_le_bytes());
            dpos += 16;
        };
        put_dyn(5, 0x1300); // DT_STRTAB
        put_dyn(10, 0x40); // DT_STRSZ
        put_dyn(6, 0x1380); // DT_SYMTAB
        put_dyn(11, 24); // DT_SYMENT
        put_dyn(4, 0x1400); // DT_HASH
        put_dyn(23, 0x1440); // DT_JMPREL
        put_dyn(2, 24); // DT_PLTRELSZ
        put_dyn(20, 7); // DT_PLTREL = DT_RELA
        put_dyn(12, 0x1540); // DT_INIT
        put_dyn(0, 0); // DT_NULL

        // .dynstr at 0x300
        let dynstr = b"\0malloc\0my_export\0";
        buf[0x300..0x300 + dynstr.len()].copy_from_slice(dynstr);

        // .dynsym[1] "malloc" (UND: shndx=0, st_name=1)
        buf[0x380 + 24..0x380 + 28].copy_from_slice(&1u32.to_le_bytes());
        buf[0x380 + 28] = (1 << 4) | 2;
        // .dynsym[2] "my_export" (va=0x1500, size=16, shndx=1, st_name=8)
        let s2 = 0x380 + 48;
        buf[s2..s2 + 4].copy_from_slice(&8u32.to_le_bytes());
        buf[s2 + 4] = (1 << 4) | 2;
        buf[s2 + 6..s2 + 8].copy_from_slice(&1u16.to_le_bytes());
        buf[s2 + 8..s2 + 16].copy_from_slice(&0x1500u64.to_le_bytes());
        buf[s2 + 16..s2 + 24].copy_from_slice(&16u64.to_le_bytes());

        // DT_HASH at 0x400: nbucket=1, nchain=3
        buf[0x400..0x404].copy_from_slice(&1u32.to_le_bytes());
        buf[0x404..0x408].copy_from_slice(&3u32.to_le_bytes());

        // DT_JMPREL at 0x440: r_offset=0x1700, r_info=(1<<32)|1026 (R_AARCH64_JUMP_SLOT)
        buf[0x440..0x448].copy_from_slice(&0x1700u64.to_le_bytes());
        buf[0x448..0x450].copy_from_slice(&((1u64 << 32) | 1026u64).to_le_bytes());

        let elf = ElfBinary::parse(&buf).expect("parse sectionless ELF");
        assert!(elf.sections.is_empty());
        assert!(elf.init_funcs.contains(&0x1540));
        assert!(elf
            .symbols
            .iter()
            .any(|s| s.va == 0x1500 && s.raw_name(&buf, &elf) == "my_export"));
        assert_eq!(
            elf.lookup_got_import(&buf, 0x1700).as_deref(),
            Some("malloc")
        );
    }

    /// Build a synthetic ELF64 LE AArch64 with a `.plt.sec` holding one
    /// stub per `entries` item. Each stub loads its GOT slot from
    /// `0x1000 + got_off` and is labelled by the matching `.rela.plt`
    /// entry. When `bti` is set each stub opens with `bti c`; `entry_size`
    /// is 16 or 24 (PAC padding). When `pac_tag` is set a PT_DYNAMIC with
    /// DT_AARCH64_PAC_PLT is added.
    fn synthetic_plt_sec_elf(
        entries: &[(u64, &str)],
        bti: bool,
        entry_size: usize,
        pac_tag: bool,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 2048];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[40..48].copy_from_slice(&128u64.to_le_bytes()); // shoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        let phnum: u16 = if pac_tag { 2 } else { 1 };
        buf[56..58].copy_from_slice(&phnum.to_le_bytes()); // phnum
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        buf[60..62].copy_from_slice(&6u16.to_le_bytes()); // shnum
        buf[62..64].copy_from_slice(&1u16.to_le_bytes()); // shstrndx

        // PHDR 0: PT_LOAD off 0..2048, va 0x1000..0x1800, R|X.
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[68..72].copy_from_slice(&5u32.to_le_bytes());
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&2048u64.to_le_bytes());
        buf[104..112].copy_from_slice(&2048u64.to_le_bytes());
        // PHDR 1: PT_DYNAMIC (only with pac_tag).
        if pac_tag {
            let ph1 = 64 + 56;
            buf[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes());
            buf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
            buf[ph1 + 8..ph1 + 16].copy_from_slice(&0x340u64.to_le_bytes());
            buf[ph1 + 16..ph1 + 24].copy_from_slice(&0x1340u64.to_le_bytes());
            buf[ph1 + 32..ph1 + 40].copy_from_slice(&32u64.to_le_bytes());
            buf[ph1 + 40..ph1 + 48].copy_from_slice(&32u64.to_le_bytes());
            buf[0x340..0x348].copy_from_slice(&0x7000_0003u64.to_le_bytes()); // DT_AARCH64_PAC_PLT
            buf[0x348..0x350].copy_from_slice(&1u64.to_le_bytes());
            // DT_NULL already zero.
        }

        let shstr = b"\0.shstrtab\0.plt.sec\0.dynstr\0.dynsym\0.rela.plt\0";
        buf[0x200..0x200 + shstr.len()].copy_from_slice(shstr);
        // .dynstr: "\0" + names.
        let mut dynstr = vec![0u8];
        let mut name_offs = Vec::new();
        for (_, name) in entries {
            name_offs.push(dynstr.len() as u32);
            dynstr.extend_from_slice(name.as_bytes());
            dynstr.push(0);
        }
        buf[0x280..0x280 + dynstr.len()].copy_from_slice(&dynstr);

        let plt_va: u64 = 0x1240;
        let plt_off = 0x240usize;
        let plt_size = entries.len() * entry_size;
        for (i, (got_off, _)) in entries.iter().enumerate() {
            let base = plt_off + i * entry_size;
            let mut w = 0usize; // word index within the entry
            if bti {
                buf[base + w * 4..base + w * 4 + 4].copy_from_slice(&0xd503_245fu32.to_le_bytes()); // bti c
                w += 1;
            }
            // adrp x16, 0x1000 (imm 0: pc page and target page are both 0x1000)
            buf[base + w * 4..base + w * 4 + 4].copy_from_slice(&0x9000_0010u32.to_le_bytes());
            w += 1;
            // ldr x17, [x16, #got_off]
            let imm12 = (got_off / 8) as u32;
            let ldr = 0xF940_0000u32 | (imm12 << 10) | (16 << 5) | 17;
            buf[base + w * 4..base + w * 4 + 4].copy_from_slice(&ldr.to_le_bytes());
            w += 1;
            // add x16, x16, #got_off
            let add = 0x9100_0000u32 | (((*got_off as u32) & 0xFFF) << 10) | (16 << 5) | 16;
            buf[base + w * 4..base + w * 4 + 4].copy_from_slice(&add.to_le_bytes());
            w += 1;
            // br x17
            buf[base + w * 4..base + w * 4 + 4].copy_from_slice(&0xd61f_0220u32.to_le_bytes());
            w += 1;
            // Pad the rest of the entry with nops.
            while w * 4 < entry_size {
                buf[base + w * 4..base + w * 4 + 4].copy_from_slice(&0xd503_201fu32.to_le_bytes());
                w += 1;
            }
        }
        // .dynsym: null + one undefined FUNC per entry.
        let sym_off = 0x2a0usize;
        for (i, _) in entries.iter().enumerate() {
            let s = sym_off + (i + 1) * 24;
            buf[s..s + 4].copy_from_slice(&name_offs[i].to_le_bytes());
            buf[s + 4] = (1 << 4) | 2; // GLOBAL FUNC
        }
        // .rela.plt: one JUMP_SLOT per entry.
        let rela_off = 0x300usize;
        for (i, (got_off, _)) in entries.iter().enumerate() {
            let r = rela_off + i * 24;
            buf[r..r + 8].copy_from_slice(&(0x1000u64 + got_off).to_le_bytes());
            buf[r + 8..r + 16].copy_from_slice(&(((i as u64 + 1) << 32) | 1026u64).to_le_bytes());
        }

        let write_shdr = |b: &mut [u8],
                          idx: usize,
                          name: u32,
                          ty: u32,
                          flags: u64,
                          addr: u64,
                          off: u64,
                          size: u64,
                          link: u32,
                          ent: u64| {
            let p = 128 + idx * 64;
            b[p..p + 4].copy_from_slice(&name.to_le_bytes());
            b[p + 4..p + 8].copy_from_slice(&ty.to_le_bytes());
            b[p + 8..p + 16].copy_from_slice(&flags.to_le_bytes());
            b[p + 16..p + 24].copy_from_slice(&addr.to_le_bytes());
            b[p + 24..p + 32].copy_from_slice(&off.to_le_bytes());
            b[p + 32..p + 40].copy_from_slice(&size.to_le_bytes());
            b[p + 40..p + 44].copy_from_slice(&link.to_le_bytes());
            b[p + 56..p + 64].copy_from_slice(&ent.to_le_bytes());
        };
        write_shdr(&mut buf, 1, 1, 3, 0, 0, 0x200, shstr.len() as u64, 0, 0);
        write_shdr(
            &mut buf,
            2,
            11,
            1,
            6,
            plt_va,
            plt_off as u64,
            plt_size as u64,
            0,
            0,
        );
        write_shdr(&mut buf, 3, 20, 3, 0, 0, 0x280, dynstr.len() as u64, 0, 0);
        write_shdr(
            &mut buf,
            4,
            28,
            11,
            0,
            0,
            sym_off as u64,
            ((entries.len() + 1) * 24) as u64,
            3,
            24,
        );
        write_shdr(
            &mut buf,
            5,
            36,
            4,
            0,
            0,
            rela_off as u64,
            (entries.len() * 24) as u64,
            4,
            24,
        );
        buf
    }

    #[test]
    fn radix_sort_u64_pairs_matches_sort_unstable() {
        // Small inputs take the sort_unstable fallback; large inputs the
        // radix passes (threshold 4096). Both must produce exactly the
        // tuple order, including duplicates and equal first keys.
        for n in [0usize, 1, 2, 3, 100, 4095, 4096, 5000, 20000] {
            let mut rng: u64 =
                0x9E37_79B9_7F4A_7C15 ^ (n as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let mut next = move || {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };
            let mut v: Vec<(u64, u64)> = (0..n).map(|_| (next() % 97, next() % 13)).collect();
            let mut expected = v.clone();
            expected.sort_unstable();
            radix_sort_u64_pairs(&mut v);
            assert_eq!(v, expected, "n={n}");
        }
        // Sorted input and reverse-sorted input stay sorted.
        let mut v: Vec<(u64, u64)> = (0..10000u64).map(|i| (i, 10000 - i)).collect();
        let mut expected = v.clone();
        expected.sort_unstable();
        radix_sort_u64_pairs(&mut v);
        assert_eq!(v, expected);
    }

    #[test]
    fn vtable_map_matches_known_classes() {
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        let Ok(data) = std::fs::read(path) else {
            eprintln!("skipping: fixture {path} not present");
            return;
        };
        let elf = ElfBinary::parse(&data).expect("parse libUE4.so");
        assert_eq!(elf.vtable_va_for_class(&data, "AMan"), Some(0x6e27008));
        assert_eq!(elf.vtable_va_for_class(&data, "AWeapon"), Some(0x6e354f8));
        assert_eq!(
            elf.vtable_va_for_class(&data, "UHUDWidget"),
            Some(0x6e25df0)
        );
        assert_eq!(elf.vtable_va_for_class(&data, "UObject"), Some(0x6e79918));
        // No vtable exists for this class (no virtuals): must be None,
        // and must stay fast (the old scan demangled all 13,968 _ZTV
        // symbols per call here).
        assert_eq!(elf.vtable_va_for_class(&data, "FAppEventManager"), None);
        assert_eq!(elf.vtable_va_for_class(&data, ""), None);
        assert_eq!(elf.vtable_va_for_class(&data, "NoSuchClass"), None);
    }

    #[test]
    fn relocated_value_resolves_vtable_slot_from_relative_reloc() {
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        let Ok(data) = std::fs::read(path) else {
            eprintln!("skipping: fixture {path} not present");
            return;
        };
        let elf = ElfBinary::parse(&data).expect("parse libUE4.so");
        let relocs = elf.relocs(&data);
        // _ZTV4AMan+0x208 (VA 0x6e27210): the raw qword in.data.rel.ro is 0;
        // the R_AARCH64_RELATIVE addend 0x2fa4e28 is the relocated value.
        assert_eq!(relocs.relocated_value(0x6e27210), Some(0x2fa4e28));
        // The existing slots(target) API still works for the same pair.
        assert!(relocs.slots(0x2fa4e28).any(|s| s == 0x6e27210));
        // A VA with no relocation (mid-slot, unaligned) resolves to nothing.
        assert_eq!(relocs.relocated_value(0x6e27214), None);
    }

    #[test]
    fn eh_frame_hdr_sizes_from_fixture_exceed_64k() {
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        let Ok(data) = std::fs::read(path) else {
            eprintln!("skipping: fixture {path} not present");
            return;
        };
        let elf = ElfBinary::parse(&data).expect("parse libUE4.so");
        let mut hdr = Vec::new();
        elf.collect_eh_frame_hdr(&data, &mut hdr);
        assert!(!hdr.is_empty());
        // FDE at 0x364ca54 has range 0x166c4; the next FDE starts at
        // 0x3663118, so the hdr-derived size must be the full 0x166c4,
        // not the old 64 KiB cap.
        let big = hdr
            .iter()
            .find(|f| f.va == 0x364ca54)
            .expect("hdr entry 0x364ca54");
        assert_eq!(big.size, 0x166c4);
        // The last hdr entry (0x5d20e94) runs to the end of.text
        // (0x5d20ea0) instead of getting size 0.
        let last = hdr.last().expect("hdr entries");
        assert_eq!(last.va, 0x5d20e94);
        assert_eq!(last.size, 0xC);
    }

    #[test]
    fn plt_bti_corrected_stub_va_and_pac_stride() {
        let buf = synthetic_plt_sec_elf(&[(0x10, "func_a"), (0x18, "func_b")], true, 24, false);
        let elf = ElfBinary::parse(&buf).expect("parse synthetic .plt.sec ELF");
        // Stub VAs are the BTI positions (adrp_va - 4), not the ADRP positions.
        assert_eq!(
            elf.plt_by_va.get(&0x1240).map(String::as_str),
            Some("func_a@plt")
        );
        assert_eq!(
            elf.plt_by_va.get(&0x1258).map(String::as_str),
            Some("func_b@plt")
        );
        assert!(!elf.plt_by_va.contains_key(&0x1244));
        assert!(!elf.plt_by_va.contains_key(&0x125c));
        // 24-byte stride measured from the distance between the two entries.
        for va in [0x1240u64, 0x1258] {
            let sym = elf.symbols.iter().find(|s| s.va == va).expect("plt symbol");
            assert_eq!(sym.size, 24);
        }
    }

    #[test]
    fn plt_pac_tag_pins_24_byte_stride_for_single_entry() {
        let buf = synthetic_plt_sec_elf(&[(0x10, "func_a")], true, 24, true);
        let elf = ElfBinary::parse(&buf).expect("parse synthetic PAC PLT ELF");
        assert_eq!(
            elf.plt_by_va.get(&0x1240).map(String::as_str),
            Some("func_a@plt")
        );
        // A single entry gives no gap to measure, so the 24-byte size can
        // only come from DT_AARCH64_PAC_PLT.
        let sym = elf
            .symbols
            .iter()
            .find(|s| s.va == 0x1240)
            .expect("plt symbol");
        assert_eq!(sym.size, 24);
    }

    #[test]
    fn plt_plain_16_byte_stubs_keep_adrp_va() {
        let buf = synthetic_plt_sec_elf(&[(0x10, "func_a"), (0x18, "func_b")], false, 16, false);
        let elf = ElfBinary::parse(&buf).expect("parse synthetic plain .plt.sec ELF");
        assert_eq!(
            elf.plt_by_va.get(&0x1240).map(String::as_str),
            Some("func_a@plt")
        );
        assert_eq!(
            elf.plt_by_va.get(&0x1250).map(String::as_str),
            Some("func_b@plt")
        );
        for va in [0x1240u64, 0x1250] {
            let sym = elf.symbols.iter().find(|s| s.va == va).expect("plt symbol");
            assert_eq!(sym.size, 16);
        }
    }

    #[test]
    fn jump_slot_and_abs64_pairs_for_undefined_and_defined_symbols() {
        // ELF64 LE AArch64:.dynsym has a defined FUNC (sym 1, va 0x4000)
        // and an undefined FUNC (sym 2);.rela.dyn mixes JUMP_SLOT to both
        // plus symbol-less ABS64/GLOB_DAT.
        let mut buf = vec![0u8; 2048];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[40..48].copy_from_slice(&128u64.to_le_bytes()); // shoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&5u16.to_le_bytes());
        buf[62..64].copy_from_slice(&1u16.to_le_bytes());

        // PT_LOAD off 0..2048, va 0x1000..0x1800, R|X.
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[68..72].copy_from_slice(&5u32.to_le_bytes());
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&2048u64.to_le_bytes());
        buf[104..112].copy_from_slice(&2048u64.to_le_bytes());

        let shstr = b"\0.shstrtab\0.dynstr\0.dynsym\0.rela.dyn\0";
        buf[0x200..0x200 + shstr.len()].copy_from_slice(shstr);
        let dynstr = b"\0defined_fn\0undef_fn\0";
        buf[0x240..0x240 + dynstr.len()].copy_from_slice(dynstr);

        // .dynsym[1] "defined_fn" (GLOBAL FUNC, shndx=1, va 0x4000).
        let s1 = 0x258 + 24;
        buf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[s1 + 4] = (1 << 4) | 2;
        buf[s1 + 6..s1 + 8].copy_from_slice(&1u16.to_le_bytes());
        buf[s1 + 8..s1 + 16].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[s1 + 16..s1 + 24].copy_from_slice(&16u64.to_le_bytes());
        // .dynsym[2] "undef_fn" (GLOBAL FUNC, shndx=0, va 0).
        let s2 = 0x258 + 48;
        buf[s2..s2 + 4].copy_from_slice(&12u32.to_le_bytes());
        buf[s2 + 4] = (1 << 4) | 2;

        // .rela.dyn: (slot, sym, type, addend).
        let rela = [
            (0x2000u64, 1u64, 1026u64, 0i64), // JUMP_SLOT, defined
            (0x2008, 0, 257, 0x5000),         // ABS64, no symbol
            (0x2010, 0, 1025, 0x6000),        // GLOB_DAT, no symbol
            (0x2018, 2, 1026, 0),             // JUMP_SLOT, undefined
        ];
        for (i, (off, sym, ty, add)) in rela.iter().enumerate() {
            let r = 0x2a0 + i * 24;
            buf[r..r + 8].copy_from_slice(&off.to_le_bytes());
            buf[r + 8..r + 16].copy_from_slice(&((sym << 32) | ty).to_le_bytes());
            buf[r + 16..r + 24].copy_from_slice(&(*add as u64).to_le_bytes());
        }

        let write_shdr = |b: &mut [u8],
                          idx: usize,
                          name: u32,
                          ty: u32,
                          off: u64,
                          size: u64,
                          link: u32,
                          ent: u64| {
            let p = 128 + idx * 64;
            b[p..p + 4].copy_from_slice(&name.to_le_bytes());
            b[p + 4..p + 8].copy_from_slice(&ty.to_le_bytes());
            b[p + 24..p + 32].copy_from_slice(&off.to_le_bytes());
            b[p + 32..p + 40].copy_from_slice(&size.to_le_bytes());
            b[p + 40..p + 44].copy_from_slice(&link.to_le_bytes());
            b[p + 56..p + 64].copy_from_slice(&ent.to_le_bytes());
        };
        write_shdr(&mut buf, 1, 1, 3, 0x200, shstr.len() as u64, 0, 0);
        write_shdr(&mut buf, 2, 11, 3, 0x240, dynstr.len() as u64, 0, 0);
        write_shdr(&mut buf, 3, 19, 11, 0x258, 72, 2, 24);
        write_shdr(&mut buf, 4, 27, 4, 0x2a0, 96, 3, 24);

        let elf = ElfBinary::parse(&buf).expect("parse synthetic reloc ELF");
        let relocs = elf.relocs(&buf);
        // A defined-symbol JUMP_SLOT must not be dropped.
        assert_eq!(relocs.get_vec(0x4000), vec![0x2000]);
        assert_eq!(relocs.relocated_value(0x2000), Some(0x4000));
        // ABS64/GLOB_DAT with sym_idx == 0 resolve to the addend.
        assert_eq!(relocs.relocated_value(0x2008), Some(0x5000));
        assert_eq!(relocs.relocated_value(0x2010), Some(0x6000));
        // An undefined-symbol JUMP_SLOT has no pair, but keeps its import name.
        assert_eq!(relocs.relocated_value(0x2018), None);
        assert_eq!(
            elf.lookup_got_import(&buf, 0x2018).as_deref(),
            Some("undef_fn")
        );
    }

    #[test]
    fn eh_frame_hdr_sizes_exceed_64k_and_last_entry_sized() {
        // Synthetic.eh_frame_hdr (pcrel|sdata4 table, 3 FDEs) with a
        // 0x1f000 gap between the first two entries and.text ending at
        // 0x21000. The first size must not be capped at 64 KiB and the
        // last entry must run to the end of.text instead of size 0.
        let mut buf = vec![0u8; 0x20400];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[40..48].copy_from_slice(&128u64.to_le_bytes()); // shoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&4u16.to_le_bytes());
        buf[62..64].copy_from_slice(&1u16.to_le_bytes());

        // PT_LOAD off 0..0x20400, va 0x1000, R|X.
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[68..72].copy_from_slice(&5u32.to_le_bytes());
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&0x20400u64.to_le_bytes());
        buf[104..112].copy_from_slice(&0x20400u64.to_le_bytes());

        let shstr = b"\0.shstrtab\0.eh_frame_hdr\0.text\0";
        buf[0x180..0x180 + shstr.len()].copy_from_slice(shstr);

        // .eh_frame_hdr at 0x1a0, va 0x5000.
        let hdr_va: u64 = 0x5000;
        let h = 0x1a0usize;
        buf[h] = 1; // version
        buf[h + 1] = 0x1b; // eh_ptr_enc: pcrel|sdata4
        buf[h + 2] = 0x03; // fde_count_enc: udata4
        buf[h + 3] = 0x1b; // table_enc: pcrel|sdata4
                           // eh_ptr (sdata4 pcrel) = 0; fde_count (udata4) = 3.
        buf[h + 8..h + 12].copy_from_slice(&3u32.to_le_bytes());
        // Table pairs (initial_location, fde_ptr), each sdata4 pcrel.
        let put_pair = |b: &mut [u8], off: usize, field_va: u64, target: u64| {
            let raw = target.wrapping_sub(field_va) as u32;
            b[off..off + 4].copy_from_slice(&raw.to_le_bytes());
            let raw2 = 0u64.wrapping_sub(field_va + 4) as u32;
            b[off + 4..off + 8].copy_from_slice(&raw2.to_le_bytes());
        };
        put_pair(&mut buf, h + 12, hdr_va + 12, 0x1000);
        put_pair(&mut buf, h + 20, hdr_va + 20, 0x20000);
        put_pair(&mut buf, h + 28, hdr_va + 28, 0x20800);

        let write_shdr = |b: &mut [u8],
                          idx: usize,
                          name: u32,
                          ty: u32,
                          flags: u64,
                          addr: u64,
                          off: u64,
                          size: u64| {
            let p = 128 + idx * 64;
            b[p..p + 4].copy_from_slice(&name.to_le_bytes());
            b[p + 4..p + 8].copy_from_slice(&ty.to_le_bytes());
            b[p + 8..p + 16].copy_from_slice(&flags.to_le_bytes());
            b[p + 16..p + 24].copy_from_slice(&addr.to_le_bytes());
            b[p + 24..p + 32].copy_from_slice(&off.to_le_bytes());
            b[p + 32..p + 40].copy_from_slice(&size.to_le_bytes());
        };
        write_shdr(&mut buf, 1, 1, 3, 0, 0, 0x180, shstr.len() as u64);
        write_shdr(&mut buf, 2, 11, 1, 0, hdr_va, 0x1a0, 36);
        write_shdr(&mut buf, 3, 25, 1, 6, 0x1000, 0x400, 0x20000);

        let elf = ElfBinary::parse(&buf).expect("parse synthetic eh_frame_hdr ELF");
        let unwinds = elf.unwinds(&buf);
        assert_eq!(unwinds.len(), 3);
        assert_eq!(unwinds[0].va, 0x1000);
        assert_eq!(unwinds[0].size, 0x1f000);
        assert_eq!(unwinds[1].va, 0x20000);
        assert_eq!(unwinds[1].size, 0x800);
        assert_eq!(unwinds[2].va, 0x20800);
        assert_eq!(unwinds[2].size, 0x800);
    }

    #[test]
    fn eh_frame_hdr_complements_partial_eh_frame_parse() {
        // .eh_frame holds a single FDE for 0x1000 (size 0x100); the
        // .eh_frame_hdr table lists 0x1000 AND 0x2000. The hdr must fill
        // in the missing 0x2000 entry without duplicating 0x1000 and
        // without overwriting its exact FDE size (0x100, not the
        // hdr-derived 0x1000 gap).
        let mut buf = vec![0u8; 0x20400];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[40..48].copy_from_slice(&128u64.to_le_bytes()); // shoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&5u16.to_le_bytes());
        buf[62..64].copy_from_slice(&1u16.to_le_bytes());

        // PT_LOAD off 0..0x20400, va 0x1000, R|X.
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[68..72].copy_from_slice(&5u32.to_le_bytes());
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&0x20400u64.to_le_bytes());
        buf[104..112].copy_from_slice(&0x20400u64.to_le_bytes());

        let shstr = b"\0.shstrtab\0.eh_frame\0.eh_frame_hdr\0.text\0";
        buf[0x1c0..0x1c0 + shstr.len()].copy_from_slice(shstr);

        // .eh_frame at 0x1f0, va 0x6000: one CIE (v1 "zR", FDE enc 0x1b)
        // + one FDE for 0x1000 with range 0x100.
        let eh = 0x1f0usize;
        buf[eh..eh + 4].copy_from_slice(&16u32.to_le_bytes()); // CIE length
        buf[eh + 8] = 1; // version
        buf[eh + 9] = b'z';
        buf[eh + 10] = b'R';
        buf[eh + 12] = 1; // code_align
        buf[eh + 13] = 0x78; // data_align sleb -8
        buf[eh + 14] = 30; // return address reg
        buf[eh + 15] = 1; // augmentation data length
        buf[eh + 16] = 0x1b; // 'R' FDE encoding: pcrel|sdata4
        buf[eh + 20..eh + 24].copy_from_slice(&12u32.to_le_bytes()); // FDE length
        buf[eh + 24..eh + 28].copy_from_slice(&24u32.to_le_bytes()); // CIE pointer
                                                                     // initial_location: pcrel sdata4, field va 0x6000+28, target 0x1000.
        let init_raw = 0x1000u64.wrapping_sub(0x6000 + 28) as u32;
        buf[eh + 28..eh + 32].copy_from_slice(&init_raw.to_le_bytes());
        buf[eh + 32..eh + 36].copy_from_slice(&0x100u32.to_le_bytes()); // range

        // .eh_frame_hdr at 0x218, va 0x5000: table_enc 0x1b, 2 entries.
        let hdr_va: u64 = 0x5000;
        let h = 0x218usize;
        buf[h] = 1;
        buf[h + 1] = 0x1b;
        buf[h + 2] = 0x03;
        buf[h + 3] = 0x1b;
        buf[h + 8..h + 12].copy_from_slice(&2u32.to_le_bytes());
        let put_pair = |b: &mut [u8], off: usize, field_va: u64, target: u64| {
            let raw = target.wrapping_sub(field_va) as u32;
            b[off..off + 4].copy_from_slice(&raw.to_le_bytes());
            let raw2 = 0u64.wrapping_sub(field_va + 4) as u32;
            b[off + 4..off + 8].copy_from_slice(&raw2.to_le_bytes());
        };
        put_pair(&mut buf, h + 12, hdr_va + 12, 0x1000);
        put_pair(&mut buf, h + 20, hdr_va + 20, 0x2000);

        let write_shdr = |b: &mut [u8],
                          idx: usize,
                          name: u32,
                          ty: u32,
                          flags: u64,
                          addr: u64,
                          off: u64,
                          size: u64| {
            let p = 128 + idx * 64;
            b[p..p + 4].copy_from_slice(&name.to_le_bytes());
            b[p + 4..p + 8].copy_from_slice(&ty.to_le_bytes());
            b[p + 8..p + 16].copy_from_slice(&flags.to_le_bytes());
            b[p + 16..p + 24].copy_from_slice(&addr.to_le_bytes());
            b[p + 24..p + 32].copy_from_slice(&off.to_le_bytes());
            b[p + 32..p + 40].copy_from_slice(&size.to_le_bytes());
        };
        write_shdr(&mut buf, 1, 1, 3, 0, 0, 0x1c0, shstr.len() as u64);
        write_shdr(&mut buf, 2, 11, 1, 0, 0x6000, 0x1f0, 36);
        write_shdr(&mut buf, 3, 21, 1, 0, hdr_va, 0x218, 28);
        write_shdr(&mut buf, 4, 35, 1, 6, 0x1000, 0x400, 0x20000);

        let elf = ElfBinary::parse(&buf).expect("parse synthetic eh_frame ELF");
        let unwinds = elf.unwinds(&buf);
        assert_eq!(unwinds.len(), 2);
        assert_eq!(unwinds[0].va, 0x1000);
        assert_eq!(unwinds[0].size, 0x100);
        assert_eq!(unwinds[1].va, 0x2000);
        assert_eq!(unwinds[1].size, 0x1f000);
    }

    #[test]
    fn exidx_entry_vas_keep_thumb_bit() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x1001u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0x1FF8u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            exidx_entry_vas(&bytes, 0x1000, true),
            vec![0x2001, 0x3000]
        );
    }

    #[test]
    fn dwarf_uleb_sleb_pointer_decoding() {
        let no_deref = &|_: u64| None;
        // uleb128 absolute: 0x1234, range 0x40.
        assert_eq!(
            decode_eh_ptr_pair(
                &[0xB4, 0x24, 0x40],
                0,
                0x1000,
                0x01,
                true,
                true,
                0,
                0,
                no_deref
            ),
            Some((0x1234, 0x40))
        );
        // sleb128 absolute: -2, range 0x10.
        assert_eq!(
            decode_eh_ptr_pair(&[0x7E, 0x10], 0, 0x1000, 0x09, true, true, 0, 0, no_deref),
            Some((0xFFFF_FFFF_FFFF_FFFE, 0x10))
        );
        // pcrel|uleb128: field at sec_va 0x1000, value 0x20 -> 0x1020.
        assert_eq!(
            decode_eh_ptr_pair(&[0x20, 0x08], 0, 0x1000, 0x11, true, true, 0, 0, no_deref),
            Some((0x1020, 0x08))
        );
        // textrel|uleb128: text base 0x400000, value 0x100 -> 0x400100.
        assert_eq!(
            decode_eh_ptr_pair(
                &[0x80, 0x02, 0x10],
                0,
                0x1000,
                0x21,
                true,
                true,
                0x400000,
                0,
                no_deref
            ),
            Some((0x400100, 0x10))
        );
        // funcrel|uleb128: function base 0x8000, value 0x08 -> 0x8008.
        assert_eq!(
            decode_eh_ptr_pair(
                &[0x08, 0x04],
                0,
                0x1000,
                0x41,
                true,
                true,
                0,
                0x8000,
                no_deref
            ),
            Some((0x8008, 0x04))
        );
        // indirect|uleb128: value 0x2000 is a pointer to the real value.
        let deref = &|va: u64| if va == 0x2000 { Some(0x7777) } else { None };
        assert_eq!(
            decode_eh_ptr_pair(
                &[0x80, 0x40, 0x04],
                0,
                0x1000,
                0x81,
                true,
                true,
                0,
                0,
                deref
            ),
            Some((0x7777, 0x04))
        );
        // Indirect with an unresolvable pointer yields nothing.
        assert_eq!(
            decode_eh_ptr_pair(
                &[0x80, 0x40, 0x04],
                0,
                0x1000,
                0x81,
                true,
                true,
                0,
                0,
                no_deref
            ),
            None
        );
        // pcrel|sdata4 still works (existing behaviour): 0x1000 + 0x100.
        assert_eq!(
            decode_eh_ptr_pair(
                &[0x00, 0x01, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00],
                0,
                0x1000,
                0x1B,
                true,
                true,
                0,
                0,
                no_deref
            ),
            Some((0x1100, 0x20))
        );
    }

    #[test]
    fn plt_resolved_from_dynamic_segment_without_sections() {
        // Sectionless ELF64 LE (same layout as
        // parses_sectionless_elf_via_pt_dynamic_and_got_imports) plus one
        // AArch64 PLT stub in the executable PT_LOAD at VA 0x1600:
        //   adrp x16, 0x1000; ldr x17, [x16, #0x700]  -> GOT slot 0x1700
        //   add x16, x16, #0x700; br x17
        // With no.plt section, the stub must be found from DT_JMPREL.
        let mut buf = vec![0u8; 2048];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        buf[24..32].copy_from_slice(&0x1500u64.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum

        // PHDR 0: PT_LOAD
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[68..72].copy_from_slice(&5u32.to_le_bytes());
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&2048u64.to_le_bytes());
        buf[104..112].copy_from_slice(&2048u64.to_le_bytes());

        // PHDR 1: PT_DYNAMIC at off 0x100..0x240, va 0x1100
        let ph1 = 64 + 56;
        buf[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes());
        buf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
        buf[ph1 + 8..ph1 + 16].copy_from_slice(&0x100u64.to_le_bytes());
        buf[ph1 + 16..ph1 + 24].copy_from_slice(&0x1100u64.to_le_bytes());
        buf[ph1 + 32..ph1 + 40].copy_from_slice(&0x140u64.to_le_bytes());
        buf[ph1 + 40..ph1 + 48].copy_from_slice(&0x140u64.to_le_bytes());

        // Dynamic table at 0x100
        let mut dpos = 0x100usize;
        let mut put_dyn = |tag: u64, val: u64| {
            buf[dpos..dpos + 8].copy_from_slice(&tag.to_le_bytes());
            buf[dpos + 8..dpos + 16].copy_from_slice(&val.to_le_bytes());
            dpos += 16;
        };
        put_dyn(5, 0x1300); // DT_STRTAB
        put_dyn(10, 0x40); // DT_STRSZ
        put_dyn(6, 0x1380); // DT_SYMTAB
        put_dyn(11, 24); // DT_SYMENT
        put_dyn(4, 0x1400); // DT_HASH
        put_dyn(23, 0x1440); // DT_JMPREL
        put_dyn(2, 24); // DT_PLTRELSZ
        put_dyn(20, 7); // DT_PLTREL = DT_RELA
        put_dyn(12, 0x1540); // DT_INIT
        put_dyn(0, 0); // DT_NULL

        // .dynstr at 0x300
        let dynstr = b"\0malloc\0my_export\0";
        buf[0x300..0x300 + dynstr.len()].copy_from_slice(dynstr);

        // .dynsym[1] "malloc" (UND: shndx=0, st_name=1)
        buf[0x380 + 24..0x380 + 28].copy_from_slice(&1u32.to_le_bytes());
        buf[0x380 + 28] = (1 << 4) | 2;
        // .dynsym[2] "my_export" (va=0x1500, size=16, shndx=1, st_name=8)
        let s2 = 0x380 + 48;
        buf[s2..s2 + 4].copy_from_slice(&8u32.to_le_bytes());
        buf[s2 + 4] = (1 << 4) | 2;
        buf[s2 + 6..s2 + 8].copy_from_slice(&1u16.to_le_bytes());
        buf[s2 + 8..s2 + 16].copy_from_slice(&0x1500u64.to_le_bytes());
        buf[s2 + 16..s2 + 24].copy_from_slice(&16u64.to_le_bytes());

        // DT_HASH at 0x400: nbucket=1, nchain=3
        buf[0x400..0x404].copy_from_slice(&1u32.to_le_bytes());
        buf[0x404..0x408].copy_from_slice(&3u32.to_le_bytes());

        // DT_JMPREL at 0x440: r_offset=0x1700, r_info=(1<<32)|1026 (R_AARCH64_JUMP_SLOT)
        buf[0x440..0x448].copy_from_slice(&0x1700u64.to_le_bytes());
        buf[0x448..0x450].copy_from_slice(&((1u64 << 32) | 1026u64).to_le_bytes());

        // PLT stub at file offset 0x600 (VA 0x1600).
        buf[0x600..0x604].copy_from_slice(&0x9000_0010u32.to_le_bytes()); // adrp x16, 0x1000
        buf[0x604..0x608].copy_from_slice(&0xF943_8211u32.to_le_bytes()); // ldr x17, [x16, #0x700]
        buf[0x608..0x60c].copy_from_slice(&0x911C_0210u32.to_le_bytes()); // add x16, x16, #0x700
        buf[0x60c..0x610].copy_from_slice(&0xd61f_0220u32.to_le_bytes()); // br x17

        let elf = ElfBinary::parse(&buf).expect("parse sectionless ELF with PLT stub");
        assert!(elf.sections.is_empty());
        assert_eq!(
            elf.plt_by_va.get(&0x1600).map(String::as_str),
            Some("malloc@plt")
        );
    }

    #[test]
    fn parses_extended_elf_numbering() {
        // ELF64 with e_shnum == 0, e_phnum == 0xffff (PN_XNUM) and
        // e_shstrndx == 0xffff (SHN_XINDEX); the real counts live in
        // section header 0 (sh_size = 3 sections, sh_info = 1 phdr,
        // sh_link = 1 shstrndx).
        let mut buf = vec![0u8; 512];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[40..48].copy_from_slice(&128u64.to_le_bytes()); // shoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        buf[56..58].copy_from_slice(&0xFFFFu16.to_le_bytes()); // phnum = PN_XNUM
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        buf[60..62].copy_from_slice(&0u16.to_le_bytes()); // shnum = 0 (extended)
        buf[62..64].copy_from_slice(&0xFFFFu16.to_le_bytes()); // shstrndx = SHN_XINDEX

        // PHDR 0: PT_LOAD off 0..512, va 0x1000..0x1200, R|X.
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[68..72].copy_from_slice(&5u32.to_le_bytes());
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&512u64.to_le_bytes());
        buf[104..112].copy_from_slice(&512u64.to_le_bytes());

        // SHDR 0: sh_size=3, sh_link=1, sh_info=1.
        buf[128 + 32..128 + 40].copy_from_slice(&3u64.to_le_bytes());
        buf[128 + 40..128 + 44].copy_from_slice(&1u32.to_le_bytes());
        buf[128 + 44..128 + 48].copy_from_slice(&1u32.to_le_bytes());

        let shstr = b"\0.shstrtab\0.text\0";
        buf[320..320 + shstr.len()].copy_from_slice(shstr);

        let write_shdr = |b: &mut [u8],
                          idx: usize,
                          name: u32,
                          ty: u32,
                          flags: u64,
                          addr: u64,
                          off: u64,
                          size: u64| {
            let p = 128 + idx * 64;
            b[p..p + 4].copy_from_slice(&name.to_le_bytes());
            b[p + 4..p + 8].copy_from_slice(&ty.to_le_bytes());
            b[p + 8..p + 16].copy_from_slice(&flags.to_le_bytes());
            b[p + 16..p + 24].copy_from_slice(&addr.to_le_bytes());
            b[p + 24..p + 32].copy_from_slice(&off.to_le_bytes());
            b[p + 32..p + 40].copy_from_slice(&size.to_le_bytes());
        };
        write_shdr(&mut buf, 1, 1, 3, 0, 0, 320, shstr.len() as u64);
        write_shdr(&mut buf, 2, 11, 1, 6, 0x1000, 0, 512);

        let elf = ElfBinary::parse(&buf).expect("parse extended-numbering ELF");
        assert_eq!(elf.segments.len(), 1);
        assert_eq!(elf.sections.len(), 3);
        assert_eq!(elf.sections[1].name, ".shstrtab");
        assert_eq!(elf.sections[2].name, ".text");
        assert_eq!(elf.text_range(), Some((0x1000, 0, 512)));
    }

    /// Minimal ELF64 LE AArch64 skeleton with one PT_LOAD (off 0..512,
    /// va 0x1000..0x1200) and three section headers at off 128. Returns
    /// the buffer; callers add their section contents and headers.
    fn relr_test_elf(shstr: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[40..48].copy_from_slice(&128u64.to_le_bytes()); // shoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&3u16.to_le_bytes());
        buf[62..64].copy_from_slice(&1u16.to_le_bytes());
        // PT_LOAD at off 64
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[68..72].copy_from_slice(&6u32.to_le_bytes());
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&512u64.to_le_bytes());
        buf[104..112].copy_from_slice(&512u64.to_le_bytes());
        buf[320..320 + shstr.len()].copy_from_slice(shstr);
        buf
    }

    /// Writes a 64-bit section header (name/type/offset/size/entsize only;
    /// flags/addr/link are zero, as in `guards_bounds_and_parses_relr_data_relocations`).
    fn write_shdr64_reloc(
        b: &mut [u8],
        idx: usize,
        name: u32,
        ty: u32,
        off: u64,
        sz: u64,
        ent: u64,
    ) {
        let p = 128 + idx * 64;
        b[p..p + 4].copy_from_slice(&name.to_le_bytes());
        b[p + 4..p + 8].copy_from_slice(&ty.to_le_bytes());
        b[p + 24..p + 32].copy_from_slice(&off.to_le_bytes());
        b[p + 32..p + 40].copy_from_slice(&sz.to_le_bytes());
        b[p + 56..p + 64].copy_from_slice(&ent.to_le_bytes());
    }

    #[test]
    fn relr_bitmap_entries_resolve_slots() {
        // RELR beyond the single base entry
        // covered by `guards_bounds_and_parses_relr_data_relocations`.
        // `.relr.dyn` at off 352 (3 entries):
        //   0x1180            base  -> slot 0x1180
        //   0x15              bitmap (entry>>1 = 0b1010): bits 1 and 3 ->
        //                     slots 0x1190 and 0x11A0 (where_va was 0x1188)
        //   0x11C0            base  -> slot 0x11C0
        // Stored qwords are the relocated values (load bias 0 here).
        // Slot 0x1188 holds a decoy nonzero qword but its bitmap bit is
        // clear, so it must NOT resolve.
        let mut buf = relr_test_elf(b"\0.shstrtab\0.relr.dyn\0");
        buf[0x180..0x188].copy_from_slice(&0x5000u64.to_le_bytes());
        buf[0x188..0x190].copy_from_slice(&0x9999u64.to_le_bytes());
        buf[0x190..0x198].copy_from_slice(&0x5100u64.to_le_bytes());
        buf[0x1A0..0x1A8].copy_from_slice(&0x5200u64.to_le_bytes());
        buf[0x1C0..0x1C8].copy_from_slice(&0x5300u64.to_le_bytes());
        buf[352..360].copy_from_slice(&0x1180u64.to_le_bytes());
        buf[360..368].copy_from_slice(&0x15u64.to_le_bytes());
        buf[368..376].copy_from_slice(&0x11C0u64.to_le_bytes());
        write_shdr64_reloc(&mut buf, 1, 1, 3, 320, 22, 0);
        write_shdr64_reloc(&mut buf, 2, 12, SHT_RELR, 352, 24, 8);

        let elf = ElfBinary::parse(&buf).expect("parse RELR bitmap ELF64");
        let relocs = elf.relocs(&buf);
        assert_eq!(relocs.relocated_value(0x1180), Some(0x5000));
        assert_eq!(relocs.relocated_value(0x1190), Some(0x5100));
        assert_eq!(relocs.relocated_value(0x11A0), Some(0x5200));
        assert_eq!(relocs.relocated_value(0x11C0), Some(0x5300));
        assert_eq!(relocs.relocated_value(0x1188), None);
        assert_eq!(relocs.get_vec(0x5100), vec![0x1190]);
    }

    #[test]
    fn relr_via_dynamic_tag_resolves_slots() {
        // The DT_RELR/DT_RELRSZ path (used when the ELF has
        // no relocation sections at all — the `dyn_info` fallback in
        // `collect_data_relocations`). Sectionless ELF64: PT_LOAD +
        // PT_DYNAMIC with DT_RELR = 0x1440, DT_RELRSZ = 16.
        let mut buf = vec![0u8; 2048];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum
                                                          // PHDR 0: PT_LOAD off 0..2048, va 0x1000.
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[68..72].copy_from_slice(&5u32.to_le_bytes());
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&2048u64.to_le_bytes());
        buf[104..112].copy_from_slice(&2048u64.to_le_bytes());
        // PHDR 1: PT_DYNAMIC at off 0x100, va 0x1100.
        let ph1 = 64 + 56;
        buf[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes());
        buf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
        buf[ph1 + 8..ph1 + 16].copy_from_slice(&0x100u64.to_le_bytes());
        buf[ph1 + 16..ph1 + 24].copy_from_slice(&0x1100u64.to_le_bytes());
        buf[ph1 + 32..ph1 + 40].copy_from_slice(&0x30u64.to_le_bytes());
        buf[ph1 + 40..ph1 + 48].copy_from_slice(&0x30u64.to_le_bytes());
        // Dynamic table at 0x100: DT_RELR, DT_RELRSZ, DT_NULL.
        buf[0x100..0x108].copy_from_slice(&36u64.to_le_bytes()); // DT_RELR
        buf[0x108..0x110].copy_from_slice(&0x1440u64.to_le_bytes());
        buf[0x110..0x118].copy_from_slice(&35u64.to_le_bytes()); // DT_RELRSZ
        buf[0x118..0x120].copy_from_slice(&16u64.to_le_bytes());
        // .relr bytes at 0x440 (va 0x1440): base 0x1500 + bitmap 0x15
        // (bits 1,3 -> slots 0x1510, 0x1520).
        buf[0x440..0x448].copy_from_slice(&0x1500u64.to_le_bytes());
        buf[0x448..0x450].copy_from_slice(&0x15u64.to_le_bytes());
        // Stored qwords at 0x1500/0x1510/0x1520 (offs 0x500/0x510/0x520).
        buf[0x500..0x508].copy_from_slice(&0x6000u64.to_le_bytes());
        buf[0x510..0x518].copy_from_slice(&0x6100u64.to_le_bytes());
        buf[0x520..0x528].copy_from_slice(&0x6200u64.to_le_bytes());

        let elf = ElfBinary::parse(&buf).expect("parse DT_RELR ELF64");
        assert!(elf.sections.is_empty());
        let relocs = elf.relocs(&buf);
        assert_eq!(relocs.relocated_value(0x1500), Some(0x6000));
        assert_eq!(relocs.relocated_value(0x1510), Some(0x6100));
        assert_eq!(relocs.relocated_value(0x1520), Some(0x6200));
        assert_eq!(relocs.relocated_value(0x1508), None);
    }

    #[test]
    fn android_packed_relocs_rela_resolve() {
        // Android packed relocations (APS2, RELA) via a
        // SHT_ANDROID_RELA section. Two R_AARCH64_RELATIVE (1027) entries
        // with per-reloc delta/info/addend (group flags = 8, has-addend).
        // Addends accumulate across the stream: 0x5000, then +0x100.
        let mut buf = relr_test_elf(b"\0.shstrtab\0.android.rela\0");
        // APS2: total=2, base=0x1180; group size=2, flags=8;
        //   reloc 1: delta=0, info=1027, addend-delta=0x5000
        //   reloc 2: delta=8, info=1027, addend-delta=0x100
        let aps2: &[u8] = &[
            b'A', b'P', b'S', b'2', // magic
            0x02, // total = 2
            0x80, 0x23, // base = 0x1180 (sleb128)
            0x02, // group size = 2
            0x08, // group flags = 8 (has addend)
            0x00, // reloc 1 delta = 0
            0x83, 0x08, // reloc 1 info = 1027
            0x80, 0xA0, 0x01, // reloc 1 addend delta = 0x5000
            0x08, // reloc 2 delta = 8
            0x83, 0x08, // reloc 2 info = 1027
            0x80, 0x02, // reloc 2 addend delta = 0x100
        ];
        buf[352..352 + aps2.len()].copy_from_slice(aps2);
        write_shdr64_reloc(&mut buf, 1, 1, 3, 320, 26, 0);
        write_shdr64_reloc(&mut buf, 2, 12, SHT_ANDROID_RELA, 352, aps2.len() as u64, 0);

        let elf = ElfBinary::parse(&buf).expect("parse APS2 RELA ELF64");
        let relocs = elf.relocs(&buf);
        assert_eq!(relocs.relocated_value(0x1180), Some(0x5000));
        assert_eq!(relocs.relocated_value(0x1188), Some(0x5100));
        assert_eq!(relocs.get_vec(0x5100), vec![0x1188]);
    }

    #[test]
    fn android_packed_relocs_rel_grouped_via_dynamic_tag() {
        // Android packed relocations (APS2, REL — no
        // addends, values read from the slots themselves) via the
        // DT_ANDROID_REL/DT_ANDROID_RELSZ dynamic tags, with one group
        // sharing its delta and r_info (group flags = 1|2). Sectionless
        // ELF64: PT_LOAD + PT_DYNAMIC.
        let mut buf = vec![0u8; 2048];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum
                                                          // PHDR 0: PT_LOAD off 0..2048, va 0x1000.
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[68..72].copy_from_slice(&5u32.to_le_bytes());
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&2048u64.to_le_bytes());
        buf[104..112].copy_from_slice(&2048u64.to_le_bytes());
        // PHDR 1: PT_DYNAMIC at off 0x100, va 0x1100.
        let ph1 = 64 + 56;
        buf[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes());
        buf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
        buf[ph1 + 8..ph1 + 16].copy_from_slice(&0x100u64.to_le_bytes());
        buf[ph1 + 16..ph1 + 24].copy_from_slice(&0x1100u64.to_le_bytes());
        buf[ph1 + 32..ph1 + 40].copy_from_slice(&0x30u64.to_le_bytes());
        buf[ph1 + 40..ph1 + 48].copy_from_slice(&0x30u64.to_le_bytes());
        // APS2 at 0x440 (va 0x1440): total=3, base=0x1500; one group of 3,
        // flags=3 (grouped by delta | grouped by info), shared delta=8,
        // shared info=1027 (R_AARCH64_RELATIVE, sym 0). Slots land at
        // 0x1508, 0x1510, 0x1518; their stored qwords are the targets.
        let aps2: &[u8] = &[
            b'A', b'P', b'S', b'2', // magic
            0x03, // total = 3
            0x80, 0x2A, // base = 0x1500 (sleb128)
            0x03, // group size = 3
            0x03, // group flags = 1|2 (grouped by info, grouped by delta)
            0x08, // shared delta = 8
            0x83, 0x08, // shared info = 1027
        ];
        // Dynamic table at 0x100: DT_ANDROID_REL, DT_ANDROID_RELSZ, DT_NULL.
        buf[0x100..0x108].copy_from_slice(&0x6000_000Fu64.to_le_bytes());
        buf[0x108..0x110].copy_from_slice(&0x1440u64.to_le_bytes());
        buf[0x110..0x118].copy_from_slice(&0x6000_0010u64.to_le_bytes());
        buf[0x118..0x120].copy_from_slice(&(aps2.len() as u64).to_le_bytes());
        buf[0x440..0x440 + aps2.len()].copy_from_slice(aps2);
        buf[0x508..0x510].copy_from_slice(&0x6000u64.to_le_bytes());
        buf[0x510..0x518].copy_from_slice(&0x6100u64.to_le_bytes());
        buf[0x518..0x520].copy_from_slice(&0x6200u64.to_le_bytes());

        let elf = ElfBinary::parse(&buf).expect("parse APS2 REL ELF64");
        assert!(elf.sections.is_empty());
        let relocs = elf.relocs(&buf);
        assert_eq!(relocs.relocated_value(0x1508), Some(0x6000));
        assert_eq!(relocs.relocated_value(0x1510), Some(0x6100));
        assert_eq!(relocs.relocated_value(0x1518), Some(0x6200));
        assert_eq!(relocs.get_vec(0x6100), vec![0x1510]);
    }

    #[test]
    fn android_packed_relocs_rejects_bad_magic() {
        // Malformed packed relocs (wrong magic, truncated header) must
        // yield no relocations and never panic.
        let mut buf = relr_test_elf(b"\0.shstrtab\0.android.rel\0");
        buf[352..360].copy_from_slice(b"XXXX\x02\x80\x23\x02");
        write_shdr64_reloc(&mut buf, 1, 1, 3, 320, 25, 0);
        write_shdr64_reloc(&mut buf, 2, 12, SHT_ANDROID_REL, 352, 8, 0);
        let elf = ElfBinary::parse(&buf).expect("parse bad-magic APS2 ELF64");
        assert!(elf.relocs(&buf).is_empty());
    }
