    use super::*;

    /// Minimal 64-byte ELF64 header (AArch64, DYN, no sections/segments) —
    /// just enough for `ElfBinary::parse_fast` to succeed.
    fn minimal_elf64_bytes() -> [u8; 64] {
        let mut b = [0u8; 64];
        b[0..4].copy_from_slice(b"\x7FELF");
        b[4] = 2; // 64-bit
        b[5] = 1; // little-endian
        b[6] = 1; // version
        b[16..18].copy_from_slice(&3u16.to_le_bytes()); // DYN
        b[18..20].copy_from_slice(&183u16.to_le_bytes()); // AArch64
        b[20..24].copy_from_slice(&1u32.to_le_bytes()); // version
        b[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        b[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        b
    }

    #[test]
    fn functions_arc_recovers_from_poisoned_lock() {
        // A thread that panics while holding the functions
        // write lock must not make every later query panic in
        // `functions_arc()` — it recovers via `into_inner()`.
        let path = std::env::current_dir().unwrap().join(format!(
            "target/test-poison-minimal-{}.so",
            std::process::id()
        ));
        std::fs::write(&path, minimal_elf64_bytes()).unwrap();
        let session = Arc::new(AnalysisSession::open(path.to_str().unwrap()).unwrap());
        let poisoner = Arc::clone(&session);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.functions.write().unwrap();
            panic!("intentional poison for test");
        })
        .join();
        let funcs = session.functions_arc();
        assert_eq!(funcs.len(), 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_defers_enrichment() {
        // Open() must not run full discovery, so a fresh
        // session reports not-enriched until run_enrichment() is called.
        let path = std::env::current_dir().unwrap().join(format!(
            "target/test-defer-minimal-{}.so",
            std::process::id()
        ));
        std::fs::write(&path, minimal_elf64_bytes()).unwrap();
        let session = AnalysisSession::open(path.to_str().unwrap()).unwrap();
        assert!(!session.is_enriched());
        session.run_enrichment();
        assert!(session.is_enriched());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    #[cfg(unix)]
    fn export_all_fd_closes_fd_on_success() {
        // `export_all_fd` takes ownership of the raw fd via
        // `File::from_raw_fd`, so the descriptor must be closed when the
        // call returns — including on the success path. A minimal-ELF
        // session has no functions, so the export itself is instant.
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!("target/test-export-fd-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("minimal.so");
        std::fs::write(&path, minimal_elf64_bytes()).unwrap();
        let session = AnalysisSession::open(path.to_str().unwrap()).unwrap();
        let out_path = dir.join("out.txt");
        let file = std::fs::File::create(&out_path).unwrap();
        use std::os::unix::io::IntoRawFd;
        let fd = file.into_raw_fd();
        let rc = session.export_all_fd(fd, 0, 0, 0, 0);
        assert_eq!(rc, 0);
        // The fd must be closed (either absent, or if immediately reused by a
        // parallel test thread, no longer pointing to `out_path`).
        if let Ok(target) = std::fs::read_link(format!("/proc/self/fd/{fd}")) {
            assert_ne!(
                target, out_path,
                "export_all_fd leaked fd {fd} pointing to {target:?} on the success path"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
