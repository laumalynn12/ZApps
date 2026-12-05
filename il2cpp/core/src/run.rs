//! Top-level orchestration for a dump run.
//!
//! Flow: read metadata -> read il2cpp binary (magic dispatch, incl. FAT
//! Mach-O platform choice) -> set properties -> dump detection -> search
//! chain (plus search, then search, then symbol search, then manual
//! prompts) -> initialise from metadata -> dumped v>=27 ImageBase fixup
//! -> decompile -> struct generation -> dummy DLL export.

use crate::binary::engine::Engine;
use crate::config::{Config, LogLevel, Logger, Prompter, RunSummary};
use crate::executor::Executor;
use crate::metadata::Metadata;
use crate::output::cs::Decompiler;
use crate::output::dll::DummyDllGenerator;
use crate::output::structs::StructGenerator;
use anyhow::{anyhow, Context, Result};
use std::sync::atomic::{AtomicBool, Ordering};

pub const CANCELLED_MESSAGE: &str = "Operation cancelled by user";

/// Read a file via a memory map (large lib/metadata files are paged in by
/// the OS instead of being copied through read buffers); falls back to a
/// plain read for empty files or mapping failures.
fn read_file_bytes(path: &str) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    // SAFETY: the mapping is read-only and is copied into an owned Vec
    // immediately; the file stays open for the mapping's lifetime, and a
    // mapping failure falls back to a plain read below.
    match unsafe { memmap2::Mmap::map(&file) } {
        Ok(mmap) => Ok(mmap.to_vec()),
        Err(_) => Ok(std::fs::read(path)?),
    }
}

fn check_cancel(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(anyhow!(CANCELLED_MESSAGE));
    }
    Ok(())
}

pub fn run(
    metadata_path: &str,
    lib_path: &str,
    output_dir: &str,
    config: &Config,
    logger: &dyn Logger,
    prompter: &dyn Prompter,
    cancel: &AtomicBool,
) -> Result<RunSummary> {
    check_cancel(cancel)?;
    let mut output_dir = output_dir.to_string();
    if !output_dir.ends_with('/') && !output_dir.ends_with('\\') {
        output_dir.push('/');
    }
    std::fs::create_dir_all(&output_dir)
        .with_context(|| format!("cannot create output directory {output_dir}"))?;

    logger.log(LogLevel::Info, "Initializing metadata...");
    let metadata_bytes = read_file_bytes(metadata_path)
        .with_context(|| format!("cannot read metadata file {metadata_path}"))?;
    let mut metadata = Metadata::new(metadata_bytes)
        .with_context(|| format!("cannot parse metadata file {metadata_path}"))?;
    logger.log(
        LogLevel::Info,
        &format!("Metadata Version: {}", metadata.version),
    );

    logger.log(LogLevel::Info, "Initializing il2cpp file...");
    let lib_bytes =
        read_file_bytes(lib_path).with_context(|| format!("cannot read il2cpp file {lib_path}"))?;
    let mut engine = load_engine(&lib_bytes, prompter, logger)?;
    let version = if config.force_il2cpp_version {
        config.force_version
    } else {
        metadata.version
    };
    engine.set_properties(version, metadata.metadata_usages_count);
    logger.log(
        LogLevel::Info,
        &format!("Il2Cpp Version: {}", engine.version),
    );
    // A forced version that disagrees with the file fails confusingly
    // later (wrong layouts -> auto search finds a false CodeRegistration
    // -> "Can't use auto mode"), so say so up front while the two
    // versions are still on screen together.
    if config.force_il2cpp_version && (version - metadata.version).abs() > 0.001 {
        // No "WARNING: " prefix here: the CLI logger adds it for
        // Warn-level lines (and the app console colors the line amber).
        logger.log(
            LogLevel::Warn,
            &format!(
                "Forced Il2Cpp version {version} differs from metadata version {}; the dump may fail.",
                metadata.version
            ),
        );
    }
    check_cancel(cancel)?;

    if config.force_dump || engine.check_dump() {
        if engine.kind.is_elf() {
            logger.log(LogLevel::Info, "Detected this may be a dump file.");
            let dump_addr = prompter
                .prompt_hex(
                    "Dump file",
                    "Input il2cpp dump address or input 0 to force continue:",
                    None,
                )
                .ok_or_else(|| anyhow!(CANCELLED_MESSAGE))?;
            if dump_addr != 0 {
                engine.image_base = dump_addr;
                engine.is_dumped = true;
                if !config.no_redirected_pointer {
                    engine.reload().context("failed to reload dumped ELF")?;
                }
            }
        } else {
            engine.is_dumped = true;
        }
    }

    logger.log(LogLevel::Info, "Searching...");
    let log_fn = |msg: &str| logger.log(LogLevel::Info, msg);
    let method_count = metadata
        .method_defs
        .iter()
        .filter(|m| m.method_index >= 0)
        .count() as i32;
    let mut flag = engine.plus_search(
        method_count,
        metadata.type_defs.len() as i32,
        metadata.image_defs.len() as i32,
        &log_fn,
    );
    if !flag {
        flag = engine.search(&log_fn);
    }
    if !flag {
        flag = engine.symbol_search(&log_fn);
    }
    if !flag {
        logger.log(
            LogLevel::Info,
            "ERROR: Can't use auto mode to process file, try manual mode.",
        );
        let code_registration = prompter
            .prompt_hex("Manual mode", "Input CodeRegistration:", None)
            .ok_or_else(|| anyhow!(CANCELLED_MESSAGE))?;
        let metadata_registration = prompter
            .prompt_hex("Manual mode", "Input MetadataRegistration:", None)
            .ok_or_else(|| anyhow!(CANCELLED_MESSAGE))?;
        engine
            .init(code_registration, metadata_registration, &log_fn)
            .context("manual Init failed")?;
    }
    check_cancel(cancel)?;
    engine
        .init_from_metadata(&mut metadata)
        .context("InitFromMetadata failed")?;
    if engine.version >= 27.0 && engine.is_dumped {
        let type_def = metadata.type_defs[0].clone();
        let il2cpp_type = engine.types[type_def.byval_type_index as usize].clone();
        let type_definitions_offset: u64 = if engine.version < 38.0 {
            metadata.header.type_definitions_offset as u64
        } else {
            metadata.header.type_definitions.offset as u64
        };
        metadata.image_base = il2cpp_type.datapoint.wrapping_sub(type_definitions_offset);
    }

    logger.log(LogLevel::Info, "Dumping...");
    let executor = Executor::new(&metadata, &engine);
    let mut decompiler = Decompiler::new(&executor);
    let dump_cs_lines = decompiler
        .decompile(config, &output_dir)
        .with_context(|| format!("failed to write {output_dir}dump.cs"))?;
    logger.log(LogLevel::Info, "Done!");
    check_cancel(cancel)?;

    if config.generate_struct {
        logger.log(LogLevel::Info, "Generate struct...");
        let mut script_generator = StructGenerator::new(&executor);
        script_generator
            .write_script(&output_dir)
            .context("failed to generate struct/script files")?;
        logger.log(LogLevel::Info, "Done!");
    }
    check_cancel(cancel)?;

    let mut dll_count = 0u64;
    if config.generate_dummy_dll {
        logger.log(LogLevel::Info, "Generate dummy dll...");
        let mut dummy = DummyDllGenerator::new(&executor, config.dummy_dll_add_token)
            .context("failed to generate dummy assemblies")?;
        dll_count = dummy
            .export(&output_dir)
            .context("failed to export dummy DLLs")?;
        logger.log(LogLevel::Info, "Done!");
    }

    Ok(RunSummary {
        output_dir,
        dump_cs_lines,
        dll_count,
    })
}

fn load_engine(lib_bytes: &[u8], prompter: &dyn Prompter, logger: &dyn Logger) -> Result<Engine> {
    if lib_bytes.len() < 4 {
        return Err(anyhow!("ERROR: il2cpp file not supported."));
    }
    let magic = u32::from_le_bytes(lib_bytes[0..4].try_into().unwrap());
    if magic == 0xCAFEBABE || magic == 0xBEBAFECA {
        let fats = Engine::fat_slices(lib_bytes).context("cannot parse FAT Mach-O")?;
        let options: Vec<String> = fats
            .iter()
            .map(|(fat_magic, _, _)| {
                if *fat_magic == 0xFEEDFACF {
                    "64-bit".to_string()
                } else {
                    "32-bit".to_string()
                }
            })
            .collect();
        logger.log(LogLevel::Info, "Select Platform:");
        let index = prompter
            .prompt_choice(
                "Select Platform",
                "Select the platform slice to dump:",
                &options,
            )
            .ok_or_else(|| anyhow!(CANCELLED_MESSAGE))?;
        if index >= fats.len() {
            return Err(anyhow!("invalid platform choice"));
        }
        return Engine::from_fat(lib_bytes.to_vec(), index).context("cannot load FAT Mach-O slice");
    }
    Engine::from_bytes(lib_bytes.to_vec()).context("ERROR: il2cpp file not supported.")
}
