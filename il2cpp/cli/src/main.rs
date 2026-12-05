//! il2cppdumper-cli — command-line front end for il2cppdumper_core.
//!
//! Usage:
//!   il2cppdumper-cli --metadata <path> --lib <path> --out <dir>
//!     [--config <path>] [--force-version N] [--force-il2cpp-version]
//!     [--no-dummy-dll] [--no-struct] [--no-token]
//!     [--no-dump-method] [--no-dump-field] [--dump-property]
//!     [--dump-attribute] [--no-dump-field-offset] [--no-dump-method-offset]
//!     [--no-dump-type-def-index] [--force-dump] [--no-redirected-pointer]
//!     [--no-require-any-key]
//! Positional arguments are also accepted:
//!   il2cppdumper-cli <executable-file> <global-metadata> <output-directory>

use il2cppdumper_core::{run, Config, LogLevel, Logger, Prompter};
use std::io::Write;
use std::sync::atomic::AtomicBool;

struct StdoutLogger;

impl Logger for StdoutLogger {
    fn log(&self, level: LogLevel, msg: &str) {
        match level {
            LogLevel::Info => println!("{msg}"),
            LogLevel::Warn => eprintln!("WARNING: {msg}"),
            LogLevel::Error => eprintln!("ERROR: {msg}"),
        }
    }
}

struct StdinPrompter;

impl Prompter for StdinPrompter {
    fn prompt_hex(&self, title: &str, message: &str, default: Option<u64>) -> Option<u64> {
        print!("{title}: {message}");
        if let Some(d) = default {
            print!(" [default 0x{d:X}]");
        }
        println!();
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            return None;
        }
        let line = line.trim();
        if line.is_empty() {
            return default;
        }
        let hex = line
            .strip_prefix("0x")
            .or_else(|| line.strip_prefix("0X"))
            .unwrap_or(line);
        u64::from_str_radix(hex, 16).ok()
    }

    fn prompt_choice(&self, title: &str, message: &str, options: &[String]) -> Option<usize> {
        println!("{title}: {message}");
        for (i, option) in options.iter().enumerate() {
            println!("  {}. {}", i + 1, option);
        }
        print!("Enter choice [1-{}]: ", options.len());
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            return None;
        }
        let n: usize = line.trim().parse().ok()?;
        if n >= 1 && n <= options.len() {
            Some(n - 1)
        } else {
            None
        }
    }
}

fn print_help() {
    println!(
        "usage: il2cppdumper-cli --metadata <path> --lib <path> --out <dir> [options]\n\
         \n\
         Options:\n\
         \x20 --config <path>           JSON config file (Config fields)\n\
         \x20 --force-version N         force il2cpp version (e.g. 24.3)\n\
         \x20 --force-il2cpp-version    use --force-version instead of metadata version\n\
         \x20 --no-dummy-dll            skip DummyDll generation\n\
         \x20 --no-struct               skip il2cpp.h / script.json generation\n\
         \x20 --no-token                skip Token attributes in DummyDll\n\
         \x20 --no-dump-method          skip methods in dump.cs\n\
         \x20 --no-dump-field           skip fields in dump.cs\n\
         \x20 --dump-property           dump properties in dump.cs\n\
         \x20 --dump-attribute          dump attributes in dump.cs\n\
         \x20 --no-dump-field-offset    skip field offsets in dump.cs\n\
         \x20 --no-dump-method-offset   skip method offsets in dump.cs\n\
         \x20 --no-dump-type-def-index  skip type definition indices in dump.cs\n\
         \x20 --force-dump              treat the binary as a dump file\n\
         \x20 --no-redirected-pointer   do not reload after setting a dump address\n\
         \n\
         Positional arguments are also accepted:\n\
         \x20 il2cppdumper-cli <executable-file> <global-metadata> <output-directory>"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args
        .iter()
        .any(|a| a == "-h" || a == "--help" || a == "/?" || a == "/h")
    {
        print_help();
        return;
    }
    let mut metadata_path: Option<String> = None;
    let mut lib_path: Option<String> = None;
    let mut output_dir: Option<String> = None;
    let mut config_path: Option<String> = None;
    // Pre-scan for --config so a config file is the base that CLI flags
    // override (rather than replacing flags given before it).
    {
        let mut j = 0usize;
        while j < args.len() {
            if args[j] == "--config" {
                if let Some(p) = args.get(j + 1) {
                    config_path = Some(p.clone());
                }
            }
            j += 1;
        }
    }
    let mut config = Config::default();
    if let Some(config_path) = &config_path {
        match std::fs::read_to_string(config_path) {
            Ok(json) => match Config::from_json(&json) {
                Ok(c) => config = c,
                Err(e) => {
                    eprintln!("ERROR: cannot parse config file {config_path}: {e}");
                    std::process::exit(2);
                }
            },
            Err(e) => {
                eprintln!("ERROR: cannot read config file {config_path}: {e}");
                std::process::exit(2);
            }
        }
    }
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        let take_value = |i: &mut usize| -> Option<String> {
            *i += 1;
            args.get(*i).cloned()
        };
        match arg.as_str() {
            "--metadata" => metadata_path = take_value(&mut i),
            "--lib" => lib_path = take_value(&mut i),
            "--out" => output_dir = take_value(&mut i),
            "--config" => {
                // Already loaded by the pre-scan; consume the value.
                let _ = take_value(&mut i);
            }
            "--force-version" => {
                if let Some(v) = take_value(&mut i) {
                    match v.parse::<f64>() {
                        Ok(n) => {
                            config.force_version = n;
                            config.force_il2cpp_version = true;
                        }
                        Err(_) => {
                            eprintln!("ERROR: invalid --force-version value: {v}");
                            std::process::exit(2);
                        }
                    }
                }
            }
            "--force-il2cpp-version" => config.force_il2cpp_version = true,
            "--no-dummy-dll" => config.generate_dummy_dll = false,
            "--no-struct" => config.generate_struct = false,
            "--no-token" => config.dummy_dll_add_token = false,
            "--no-dump-method" => config.dump_method = false,
            "--no-dump-field" => config.dump_field = false,
            "--dump-property" => config.dump_property = true,
            "--dump-attribute" => config.dump_attribute = true,
            "--no-dump-field-offset" => config.dump_field_offset = false,
            "--no-dump-method-offset" => config.dump_method_offset = false,
            "--no-dump-type-def-index" => config.dump_type_def_index = false,
            "--force-dump" => config.force_dump = true,
            "--no-redirected-pointer" => config.no_redirected_pointer = true,
            "--no-require-any-key" => config.require_any_key = false,
            _ => {
                if arg.starts_with('-') {
                    eprintln!("ERROR: unknown argument: {arg}");
                    print_help();
                    std::process::exit(2);
                }
                // Positional: executable / metadata / output directory.
                let path = std::path::Path::new(arg);
                if path.is_dir() {
                    output_dir = Some(arg.clone());
                } else if path.is_file() {
                    use std::io::Read;
                    let mut first4 = [0u8; 4];
                    let is_metadata = std::fs::File::open(arg)
                        .and_then(|mut f| f.read_exact(&mut first4).map(|_| first4))
                        .map(|b| b == [0xAF, 0x1B, 0xB1, 0xFA])
                        .unwrap_or(false);
                    if is_metadata {
                        metadata_path = Some(arg.clone());
                    } else {
                        lib_path = Some(arg.clone());
                    }
                } else {
                    eprintln!("ERROR: file not found: {arg}");
                    std::process::exit(2);
                }
            }
        }
        i += 1;
    }
    let metadata_path = match metadata_path {
        Some(p) => p,
        None => {
            eprintln!("ERROR: --metadata is required");
            print_help();
            std::process::exit(2);
        }
    };
    let lib_path = match lib_path {
        Some(p) => p,
        None => {
            eprintln!("ERROR: --lib is required");
            print_help();
            std::process::exit(2);
        }
    };
    let output_dir = output_dir.unwrap_or_else(|| ".".to_string());
    let logger = StdoutLogger;
    let prompter = StdinPrompter;
    let cancel = AtomicBool::new(false);
    match run(
        &metadata_path,
        &lib_path,
        &output_dir,
        &config,
        &logger,
        &prompter,
        &cancel,
    ) {
        Ok(summary) => {
            println!(
                "Dumped to {}: dump.cs ({} lines), {} DLL(s)",
                summary.output_dir, summary.dump_cs_lines, summary.dll_count
            );
            // Only wait for a key press when stdin is a real terminal:
            // with piped/closed stdin (scripts, tests, Termux runners)
            // waiting here would hang forever after the dump already finished.
            if config.require_any_key && std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                println!("Press any key to exit...");
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
            }
        }
        Err(e) => {
            eprintln!("ERROR: {e:#}");
            std::process::exit(1);
        }
    }
}
