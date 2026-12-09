
    use super::*;

    fn synthetic_v4() -> (DwarfSections, Vec<u8>, Vec<u8>, Vec<u8>) {
        // .debug_abbrev: CU(1) + subprogram(2)
        let mut abbrev: Vec<u8> = Vec::new();
        abbrev.extend_from_slice(&[1, 0x11, 1]); // code 1, CU tag, children
        for (a, f) in [(0x03u8, 0x08u8), (0x1b, 0x08), (0x10, 0x17), (0x25, 0x08)] {
            abbrev.extend_from_slice(&[a, f]);
        }
        abbrev.extend_from_slice(&[0, 0]);
        abbrev.extend_from_slice(&[2, 0x2e, 0]); // code 2, subprogram, no children
        for (a, f) in [
            (0x03u8, 0x08u8),
            (0x11, 0x01),
            (0x12, 0x06),
            (0x3a, 0x0b),
            (0x3b, 0x0b),
        ] {
            abbrev.extend_from_slice(&[a, f]);
        }
        abbrev.extend_from_slice(&[0, 0, 0]);

        // .debug_line v4: one file test.c in /tmp/fix, row at 0x1000 line 7.
        let mut line_body: Vec<u8> = Vec::new();
        // header after unit_length(4)+version(2): header_length(4) placeholder patched later
        let mut lp: Vec<u8> = Vec::new();
        lp.extend_from_slice(&4u16.to_le_bytes()); // version
        let header_len_pos = lp.len();
        lp.extend_from_slice(&0u32.to_le_bytes());
        lp.extend_from_slice(&[1, 1, 1, (-5i8) as u8, 14, 13]); // v4: min,max_ops,default,base,range,opcode_base
        lp.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]); // std lens
        lp.extend_from_slice(b"/tmp/fix\0\0");
        lp.extend_from_slice(b"test.c\0");
        lp.extend_from_slice(&[0, 0, 0, 0]); // dir_idx=0, mtime=0, size=0, empty-name terminator
        let header_length = (lp.len() - header_len_pos - 4) as u32;
        lp[header_len_pos..header_len_pos + 4].copy_from_slice(&header_length.to_le_bytes());
        // program: set_address 0x1000, advance_line +6, copy, end_sequence
        lp.extend_from_slice(&[0, 9, 2]);
        lp.extend_from_slice(&0x1000u64.to_le_bytes());
        lp.extend_from_slice(&[3, 6, 1]);
        lp.extend_from_slice(&[2, 4, 0, 1, 1]); // advance_pc 4, then end_sequence at 0x1004
        let total_len = (lp.len() + 4) as u32;
        line_body.extend_from_slice(&total_len.to_le_bytes());
        line_body.extend_from_slice(&lp);
        // File entry above uses directory index 0 (= /tmp/fix).

        // .debug_info: one CU, CU DIE + one subprogram DIE + null
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&4u16.to_le_bytes()); // version 4
        body.extend_from_slice(&0u32.to_le_bytes()); // abbrev offset
        body.push(8); // addr size
        body.push(1); // CU code
        body.extend_from_slice(b"test.c\0");
        body.extend_from_slice(b"/tmp/fix\0");
        body.extend_from_slice(&0u32.to_le_bytes()); // stmt_list
        body.extend_from_slice(b"synthetic gcc\0");
        body.push(2); // subprogram code
        body.extend_from_slice(b"helper\0");
        body.extend_from_slice(&0x1000u64.to_le_bytes());
        body.extend_from_slice(&0x20u32.to_le_bytes());
        body.push(1); // decl_file
        body.push(7); // decl_line
        body.push(0); // null DIE
        let mut info_bytes: Vec<u8> = Vec::new();
        info_bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
        info_bytes.extend_from_slice(&body);

        let secs = DwarfSections {
            info: info_bytes.clone(),
            abbrev: abbrev.clone(),
            str_tab: Vec::new(),
            line_str: Vec::new(),
            str_offsets: Vec::new(),
            line: line_body.clone(),
            ranges: Vec::new(),
            rnglists: Vec::new(),
            addr: Vec::new(),
        };
        (secs, info_bytes, abbrev, line_body)
    }

    #[test]
    fn parses_synthetic_v4_cu_function_and_line() {
        let (secs, _, _, _) = synthetic_v4();
        let info = DwarfInfo::parse_sections(&secs, true);
        assert!(info.has_dwarf);
        assert_eq!(info.cus.len(), 1);
        assert_eq!(info.cus[0].name, "test.c");
        assert_eq!(info.cus[0].comp_dir, "/tmp/fix");
        assert_eq!(info.functions.len(), 1);
        let f = &info.functions[0];
        assert_eq!(f.name, "helper");
        assert_eq!(f.va, 0x1000);
        assert_eq!(f.end, 0x1020);
        assert_eq!(f.line, 7);
        let (file, line, _col) = info.line_for(0x1000).expect("line row at 0x1000");
        assert!(file.ends_with("test.c"), "file={file}");
        assert_eq!(line, 7);
        assert!(info.line_for(0x5000).is_none());
        let at = info.function_at(0x1010).expect("containing function");
        assert_eq!(at.name, "helper");
    }

    #[test]
    fn empty_sections_mean_no_dwarf() {
        let secs = DwarfSections::default();
        let info = DwarfInfo::parse_sections(&secs, true);
        assert!(!info.has_dwarf);
        assert!(info.functions.is_empty());
        assert!(info.line_for(0x1000).is_none());
    }

    #[test]
    fn inflate_stored_block() {
        // zlib("abc"): stored final block + Adler-32 0x024D0127.
        let stream: [u8; 13] = [
            0x78, 0x01, 0x01, 0x03, 0x00, 0xFC, 0xFF, b'a', b'b', b'c', 0x02, 0x4D, 0x01,
        ];
        assert_eq!(zlib_decompress(&stream, Some(3)).unwrap(), b"abc");
        assert!(zlib_decompress(&stream, Some(4)).is_none());
    }

    #[test]
    fn inflate_fixed_block() {
        // zlib("aaaa"): fixed-Huffman literals + end block, Adler 0x04F50186.
        let stream: [u8; 14] = [
            0x78, 0x9C, 0x4B, 0x4C, 0x4C, 0x4C, 0x04, 0x00, 0x04, 0xF5, 0x01, 0x86, 0x00, 0x00,
        ];
        assert_eq!(zlib_decompress(&stream[..12], Some(4)).unwrap(), b"aaaa");
    }

    #[test]
    fn decompressors_never_panic_on_mutated_input() {
        // Deterministic LCG fuzz: mutated/truncated streams must return
        // None or Some, never panic.
        let mut state: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let seeds: [&[u8]; 3] = [
            &[0x78, 0x9C, 0x4B, 0x4C, 0x4C, 0x4C, 0x04, 0x00, 0x04, 0xF5, 0x01, 0x86],
            &[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x58, 0x01, 0x00, 0x00, 0x68, 0x69],
            b"ZAppsDwarfBanner_Long_Enough",
        ];
        for seed in seeds {
            for _ in 0..256 {
                let mut buf: Vec<u8> = seed.to_vec();
                for _ in 0..(next() % 8 + 1) {
                    if buf.is_empty() {
                        break;
                    }
                    let idx = (next() as usize) % buf.len();
                    buf[idx] = next() as u8;
                }
                if next() % 3 == 0 && !buf.is_empty() {
                    buf.truncate((next() as usize) % buf.len());
                }
                let _ = zlib_decompress(&buf, None);
                let _ = zlib_decompress(&buf, Some(64));
                let _ = zstd_decompress(&buf, 64);
            }
        }
    }

    #[test]
    fn inflate_rejects_garbage() {
        assert!(zlib_decompress(&[], None).is_none());
        assert!(zlib_decompress(&[0x78, 0x9C, 0xFF, 0xFF], None).is_none());
        assert!(zlib_decompress(&[0x00, 0x00, 0x01, 0x05, 0x00], None).is_none());
    }
