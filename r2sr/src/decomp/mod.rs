//! Lightweight C-like pseudo-code decompiler for RE Studio (`r2sr::decomp`).

pub mod ir;
pub mod lift;
pub mod print;
pub mod prop;
pub mod structure;

use crate::analysis::dataflow::analyze_function_dataflow;
use crate::analysis::functions::find_containing_function;
use crate::analysis::session::AnalysisSession;
use crate::binary::demangle::DemangleScratch;
use crate::decomp::ir::{BlockTerm, CmpFlags, Expr};
use lift::LiftCtx;
use print::render_function;
use prop::propagate_function;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;
use structure::structure_cfg;

#[derive(Debug, Clone)]
pub struct DecompOpts {
    pub addr_comments: bool,
    pub max_insns: usize,
    pub timeout_ms: u64,
}

impl Default for DecompOpts {
    fn default() -> Self {
        Self {
            addr_comments: false,
            max_insns: 4096,
            timeout_ms: 1500,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFilter {
    All,
    NamedOnly,
    Range(u64, u64),
}

pub fn decompile(
    s: &AnalysisSession,
    va: u64,
    o: &DecompOpts,
    cancel: &AtomicBool,
) -> Result<String, String> {
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled".to_string());
    }
    let funcs = s.functions_arc();
    let func_entry = find_containing_function(&funcs, va);
    let func_va = func_entry.map(|f| f.va).unwrap_or(va);
    if s.elf.va_to_offset(func_va).is_none() {
        return Err(format!("Unmapped function address 0x{va:X}"));
    }

    if let Some(cached) = s.get_cached_decomp(func_va, o.addr_comments, o.max_insns) {
        return Ok(cached);
    }

    let start = Instant::now();
    let timed_out = || o.timeout_ms > 0 && start.elapsed().as_millis() as u64 >= o.timeout_ms;

    let cfg = s.get_or_build_cfg(func_va);
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled".to_string());
    }

    let mut scratch = DemangleScratch::default();
    let display_name = func_entry
        .map(|f| f.display_name(&s.mmap, &s.elf, &mut scratch))
        .unwrap_or_else(|| cfg.func_name.clone());

    let total_insns: usize = cfg.blocks.iter().map(|b| b.insns.len()).sum();
    if total_insns == 0 {
        return Ok(format!(
            "// 0x{func_va:X}  {display_name}\n// skipped: empty function body\n"
        ));
    }
    if o.max_insns > 0 && total_insns > o.max_insns {
        return Ok(format!(
            "// 0x{func_va:X}  {display_name}\n// skipped: exceeded max_insns ({total_insns} > {})\n",
            o.max_insns
        ));
    }
    if timed_out() {
        return Ok(format!(
            "// 0x{func_va:X}  {display_name}\n// skipped: decompile timeout\n"
        ));
    }

    let df = analyze_function_dataflow(
        &s.mmap,
        &s.elf,
        &funcs,
        &cfg,
        |v| s.lookup_string_pub(v),
        |v| s.lookup_symbol_pub(v),
    );
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled".to_string());
    }
    if timed_out() {
        return Ok(format!(
            "// 0x{func_va:X}  {display_name}\n// skipped: decompile timeout\n"
        ));
    }

    let lift_ctx = LiftCtx::new(
        &s.mmap,
        &s.elf,
        &funcs,
        &cfg,
        &df,
        |v| s.lookup_string_pub(v),
        |v| s.lookup_symbol_pub(v),
    );
    let mut lifted = Vec::with_capacity(cfg.blocks.len());
    let mut cmp_outs: Vec<Option<CmpFlags>> = vec![None; cfg.blocks.len()];
    for (idx, blk) in cfg.blocks.iter().enumerate() {
        if (idx & 15) == 0 {
            if cancel.load(Ordering::Relaxed) {
                return Err("cancelled".to_string());
            }
            if timed_out() {
                return Ok(format!(
                    "// 0x{func_va:X}  {display_name}\n// skipped: decompile timeout\n"
                ));
            }
        }
        let (lb, out_cmp) = lift_ctx.lift_block(blk, None);
        if blk.id < cmp_outs.len() {
            cmp_outs[blk.id] = out_cmp;
        }
        lifted.push(lb);
    }

    // A conditional branch may consume flags produced in a predecessor
    // block (e.g. a compare before an atomic retry loop whose back-edge
    // carries the flags in). Where every predecessor agrees on the
    // outgoing comparison, re-lift the branch block with those flags as
    // entry state so its condition is built instead of a raw `cond_*`.
    for _pass in 0..2 {
        let mut changed = false;
        for blk in &cfg.blocks {
            if blk.id >= lifted.len() {
                continue;
            }
            let needs = matches!(&lifted[blk.id].term, BlockTerm::CondBranch { cond, .. }
                if matches!(cond, Expr::Raw(s) if s.starts_with("cond_")));
            if !needs {
                continue;
            }
            let mut agreed: Option<CmpFlags> = None;
            let mut ok = true;
            for e in &cfg.edges {
                if e.to_block != Some(blk.id) {
                    continue;
                }
                match cmp_outs.get(e.from_block).cloned().flatten() {
                    Some(c) => match &agreed {
                        None => agreed = Some(c),
                        Some(prev) if format!("{prev:?}") == format!("{c:?}") => {}
                        Some(_) => {
                            ok = false;
                            break;
                        }
                    },
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                if let Some(c) = agreed {
                    let (lb, out_cmp) = lift_ctx.lift_block(blk, Some(&c));
                    if blk.id < cmp_outs.len() {
                        cmp_outs[blk.id] = out_cmp;
                    }
                    lifted[blk.id] = lb;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    let prop_res = propagate_function(&cfg, &mut lifted, s.elf.arch);
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled".to_string());
    }
    if timed_out() {
        return Ok(format!(
            "// 0x{func_va:X}  {display_name}\n// skipped: decompile timeout\n"
        ));
    }

    let structured = structure_cfg(&cfg, &lifted);
    print::set_print_arch(match s.elf.arch {
        crate::binary::elf::Arch::Arm => 1,
        crate::binary::elf::Arch::X86_64 => 2,
        crate::binary::elf::Arch::X86 => 3,
        crate::binary::elf::Arch::Mips32 | crate::binary::elf::Arch::Mips64 => 4,
        _ => 0,
    });
    let code = render_function(
        func_va,
        &display_name,
        &prop_res,
        &structured,
        o.addr_comments,
        cfg.truncated,
    );

    s.put_cached_decomp(func_va, o.addr_comments, o.max_insns, code.clone());
    Ok(code)
}

pub fn export_all<W: Write>(
    s: &AnalysisSession,
    out: &mut W,
    o: &DecompOpts,
    cancel: &AtomicBool,
    progress: &AtomicUsize,
    filter: ExportFilter,
) -> io::Result<()> {
    progress.store(0, Ordering::Release);
    let funcs = s.functions_arc();
    let mut scratch = DemangleScratch::default();

    writeln!(out, "// ZApps RE Studio Pseudo-code Export")?;
    writeln!(
        out,
        "// Arch: {} ({}-bit)  Functions indexed: {}",
        s.elf.arch.display_name(),
        if s.elf.is_64 { 64 } else { 32 },
        funcs.len()
    )?;
    writeln!(out)?;

    let mut exported_count = 0usize;
    for f in funcs.iter() {
        if cancel.load(Ordering::Relaxed) {
            writeln!(out, "// export cancelled by user")?;
            break;
        }
        let matches = match filter {
            ExportFilter::All => true,
            ExportFilter::NamedOnly => f.is_named,
            ExportFilter::Range(start, end) => {
                let (lo, hi) = if start <= end {
                    (start, end)
                } else {
                    (end, start)
                };
                f.va >= lo && f.va <= hi
            }
        };
        if !matches {
            continue;
        }

        exported_count += 1;
        progress.store(exported_count, Ordering::Relaxed);

        match decompile(s, f.va, o, cancel) {
            Ok(code) => {
                out.write_all(code.as_bytes())?;
                if !code.ends_with('\n') {
                    out.write_all(b"\n")?;
                }
                out.write_all(b"\n")?;
            }
            Err(reason) => {
                if reason == "cancelled" {
                    writeln!(out, "// export cancelled by user")?;
                    break;
                }
                let name = f.display_name(&s.mmap, &s.elf, &mut scratch);
                writeln!(out, "// 0x{:X}  {name}", f.va)?;
                writeln!(out, "// skipped: {reason}\n")?;
            }
        }
    }
    out.flush()
}
