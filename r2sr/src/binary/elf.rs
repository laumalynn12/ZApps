//! Custom zero-copy ELF32 & ELF64 parser (sections, segments, symbols, PLT imports, unwind bounds).

use crate::binary::demangle::{demangle_symbol_with_scratch, DemangleScratch};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Arch {
    AArch64,
    Arm,
    X86,
    X86_64,
    Mips32,
    Mips64,
    Ppc32,
    Ppc64,
    RiscV32,
    RiscV64,
    Sparc,
    Sparc64,
    SystemZ,
    SuperH,
    M68k,
    Bpf,
    Unknown(u16),
}

impl Arch {
    pub fn from_elf(e_machine: u16, is_64: bool) -> Self {
        match e_machine {
            0xB7 => Arch::AArch64,
            0x28 => Arch::Arm,
            0x03 => Arch::X86,
            0x3E => Arch::X86_64,
            0x08 | 0x0A => if is_64 { Arch::Mips64 } else { Arch::Mips32 },
            0x14 => Arch::Ppc32,
            0x15 => Arch::Ppc64,
            0xF3 => if is_64 { Arch::RiscV64 } else { Arch::RiscV32 },
            0x02 | 0x12 => Arch::Sparc,
            0x2B => Arch::Sparc64,
            0x16 => Arch::SystemZ,
            0x2A => Arch::SuperH,
            0x04 => Arch::M68k,
            0xF7 => Arch::Bpf,
            other => Arch::Unknown(other),
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Arch::AArch64 => "ARM64 (AArch64)",
            Arch::Arm => "ARM (32-bit)",
            Arch::X86 => "x86",
            Arch::X86_64 => "x86_64",
            Arch::Mips32 => "MIPS32",
            Arch::Mips64 => "MIPS64",
            Arch::Ppc32 => "PowerPC",
            Arch::Ppc64 => "PowerPC64",
            Arch::RiscV32 => "RISC-V 32",
            Arch::RiscV64 => "RISC-V 64",
            Arch::Sparc => "SPARC",
            Arch::Sparc64 => "SPARC64",
            Arch::SystemZ => "SystemZ (s390x)",
            Arch::SuperH => "SuperH",
            Arch::M68k => "Motorola 68k",
            Arch::Bpf => "eBPF",
            Arch::Unknown(_) => "Unknown Arch",
        }
    }

    pub fn default_bits(self) -> u8 {
        match self {
            Arch::AArch64
            | Arch::X86_64
            | Arch::Mips64
            | Arch::Ppc64
            | Arch::RiscV64
            | Arch::Sparc64
            | Arch::SystemZ
            | Arch::Bpf => 64,
            _ => 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmMode {
    Arm,
    Thumb,
    Data,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArmMapEntry {
    pub va: u64,
    pub mode: ArmMode,
    pub priority: u8,
}

#[derive(Debug, Clone)]
pub struct SegmentInfo {
    pub p_type: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
}

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub entsize: u64,
    pub link: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    Import,
    Export,
    Local,
    PltStub,
}

impl SymbolKind {
    pub fn label(self) -> &'static str {
        match self {
            SymbolKind::Import => "Import",
            SymbolKind::Export => "Export",
            SymbolKind::Local => "Local",
            SymbolKind::PltStub => "PLT",
        }
    }
}

pub const OWNED_SYM_FLAG: u64 = 1u64 << 63;

#[derive(Debug, Clone, Copy)]
pub struct SymbolInfo {
    pub va: u64,
    pub size: u64,
    pub name_off: u64,
    pub name_len: u32,
    pub sym_type: u8,
    pub bind: u8,
    pub kind: SymbolKind,
}

impl SymbolInfo {
    #[inline]
    pub fn raw_bytes<'a>(&self, data: &'a [u8], elf: &'a ElfBinary) -> &'a [u8] {
        elf.sym_raw_bytes(data, self)
    }

    #[inline]
    pub fn raw_name<'a>(&self, data: &'a [u8], elf: &'a ElfBinary) -> Cow<'a, str> {
        elf.sym_raw_name(data, self)
    }

    pub fn display_name<'a>(&self, data: &'a [u8], elf: &'a ElfBinary) -> Cow<'a, str> {
        let mut scratch = DemangleScratch::default();
        Cow::Owned(elf.sym_display_name(data, self, &mut scratch).into_owned())
    }

    pub fn display_name_with_scratch<'a>(
        &self,
        data: &'a [u8],
        elf: &'a ElfBinary,
        scratch: &mut DemangleScratch,
    ) -> Cow<'a, str> {
        elf.sym_display_name(data, self, scratch)
    }
}

pub fn demangle_raw_with_scratch<'a>(
    raw: &'a str,
    scratch: &mut DemangleScratch,
) -> Cow<'a, str> {
    if !raw.starts_with("_Z") {
        return Cow::Borrowed(raw);
    }
    if let Some(base) = raw.strip_suffix("@plt") {
        let d = demangle_symbol_with_scratch(base, scratch);
        return Cow::Owned(format!("{d}@plt"));
    }
    Cow::Owned(demangle_symbol_with_scratch(raw, scratch))
}

#[derive(Debug, Clone)]
pub struct UnwindFunc {
    pub va: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RelocTable {
    entries: Vec<(u64, u64)>,
}

impl RelocTable {
    pub fn from_pairs(mut entries: Vec<(u64, u64)>) -> Self {
        entries.sort_unstable();
        Self { entries }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn slots(&self, target_va: u64) -> impl Iterator<Item = u64> + '_ {
        let start = self.entries.partition_point(|&(t, _)| t < target_va);
        self.entries[start..]
            .iter()
            .take_while(move |&&(t, _)| t == target_va)
            .map(|&(_, slot)| slot)
    }

    pub fn get_vec(&self, target_va: u64) -> Vec<u64> {
        self.slots(target_va).collect()
    }
}

impl From<HashMap<u64, Vec<u64>>> for RelocTable {
    fn from(map: HashMap<u64, Vec<u64>>) -> Self {
        let cap: usize = map.values().map(|v| v.len()).sum();
        let mut pairs = Vec::with_capacity(cap);
        for (target, slots) in map {
            for s in slots {
                pairs.push((target, s));
            }
        }
        Self::from_pairs(pairs)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ElfLazyExtras {
    dynsym_vals: Vec<u64>,
    relocs: OnceLock<RelocTable>,
    unwinds: OnceLock<Vec<UnwindFunc>>,
}

#[derive(Debug, Clone)]
pub struct ElfBinary {
    pub is_64: bool,
    pub is_le: bool,
    pub arch: Arch,
    pub e_type: u16,
    pub entry_va: u64,
    pub stripped: bool,
    pub segments: Vec<SegmentInfo>,
    pub sections: Vec<SectionInfo>,
    pub symbols: Vec<SymbolInfo>,
    pub plt_by_va: HashMap<u64, String>,
    pub unwind_funcs: Vec<UnwindFunc>,
    pub arm_map: Vec<ArmMapEntry>,
    pub file_len: usize,
    pub relocs_by_target: RelocTable,
    pub owned_sym_names: Vec<String>,
    pub lazy: ElfLazyExtras,
}

impl ElfBinary {
    #[inline]
    pub fn sym_raw_bytes<'a>(&'a self, data: &'a [u8], sym: &SymbolInfo) -> &'a [u8] {
        if (sym.name_off & OWNED_SYM_FLAG) != 0 {
            let idx = (sym.name_off & !OWNED_SYM_FLAG) as usize;
            return self.owned_sym_names.get(idx).map(|s| s.as_bytes()).unwrap_or(&[]);
        }
        let start = sym.name_off as usize;
        let end = start.saturating_add(sym.name_len as usize);
        data.get(start..end).unwrap_or(&[])
    }

    #[inline]
    pub fn sym_raw_name<'a>(&'a self, data: &'a [u8], sym: &SymbolInfo) -> Cow<'a, str> {
        String::from_utf8_lossy(self.sym_raw_bytes(data, sym))
    }

    pub fn sym_display_name<'a>(
        &'a self,
        data: &'a [u8],
        sym: &SymbolInfo,
        scratch: &mut DemangleScratch,
    ) -> Cow<'a, str> {
        let raw = self.sym_raw_name(data, sym);
        match raw {
            Cow::Borrowed(s) => demangle_raw_with_scratch(s, scratch),
            Cow::Owned(s) => Cow::Owned(demangle_raw_with_scratch(&s, scratch).into_owned()),
        }
    }

    #[inline]
    pub fn relocs<'a>(&'a self, data: &'a [u8]) -> &'a RelocTable {
        if !self.relocs_by_target.is_empty() {
            return &self.relocs_by_target;
        }
        self.lazy
            .relocs
            .get_or_init(|| self.collect_data_relocations(data, &self.lazy.dynsym_vals))
    }

    #[inline]
    pub fn unwinds<'a>(&'a self, data: &'a [u8]) -> &'a [UnwindFunc] {
        if !self.unwind_funcs.is_empty() {
            return &self.unwind_funcs;
        }
        self.lazy
            .unwinds
            .get_or_init(|| self.collect_unwind_tables(data))
            .as_slice()
    }

    pub fn make_owned_symbol(
        &mut self,
        name: impl Into<String>,
        va: u64,
        size: u64,
        sym_type: u8,
        bind: u8,
        kind: SymbolKind,
    ) -> SymbolInfo {
        let idx = self.owned_sym_names.len() as u64;
        let s = name.into();
        let len = s.len() as u32;
        self.owned_sym_names.push(s);
        SymbolInfo {
            va,
            size,
            name_off: OWNED_SYM_FLAG | idx,
            name_len: len,
            sym_type,
            bind,
            kind,
        }
    }
}

const PT_LOAD: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_DYNSYM: u32 = 11;
const SHT_REL: u32 = 9;
const SHT_RELA: u32 = 4;
const SHT_RELR: u32 = 19;
const SHT_ANDROID_REL: u32 = 0x6000_0001;
const SHT_ANDROID_RELA: u32 = 0x6000_0002;
const SHT_ANDROID_RELR: u32 = 0x6FFF_FFEF;

impl ElfBinary {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        Self::parse_with_options(data, true)
    }

    /// Fast startup parse for `AnalysisSession`: defers `.eh_frame` and relocation parsing
    /// until requested via `unwinds()` / `relocs()` or background enrichment.
    pub fn parse_fast(data: &[u8]) -> Result<Self, String> {
        Self::parse_with_options(data, false)
    }

    fn parse_with_options(data: &[u8], eager_unwind: bool) -> Result<Self, String> {
        if data.len() < 52 || &data[0..4] != b"\x7FELF" {
            return Err("Not a valid ELF binary (missing magic bytes).".to_string());
        }
        let ei_class = data[4];
        let is_64 = match ei_class {
            1 => false,
            2 => true,
            _ => return Err(format!("Unsupported ELF class: {ei_class}")),
        };
        let is_le = match data[5] {
            1 => true,
            2 => false,
            d => return Err(format!("Unsupported ELF endianness: {d}")),
        };

        let e_type = read_u16(data, 16, is_le)?;
        let e_machine = read_u16(data, 18, is_le)?;
        let arch = Arch::from_elf(e_machine, is_64);

        let (raw_entry, phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if is_64 {
            if data.len() < 64 {
                return Err("Truncated ELF64 header.".to_string());
            }
            (
                read_u64(data, 24, is_le)?,
                read_u64(data, 32, is_le)?,
                read_u64(data, 40, is_le)?,
                read_u16(data, 54, is_le)? as u64,
                read_u16(data, 56, is_le)? as usize,
                read_u16(data, 58, is_le)? as u64,
                read_u16(data, 60, is_le)? as usize,
                read_u16(data, 62, is_le)? as usize,
            )
        } else {
            (
                read_u32(data, 24, is_le)? as u64,
                read_u32(data, 28, is_le)? as u64,
                read_u32(data, 32, is_le)? as u64,
                read_u16(data, 42, is_le)? as u64,
                read_u16(data, 44, is_le)? as usize,
                read_u16(data, 46, is_le)? as u64,
                read_u16(data, 48, is_le)? as usize,
                read_u16(data, 50, is_le)? as usize,
            )
        };
        let mut arm_map: Vec<ArmMapEntry> = Vec::new();
        let entry_va = if arch == Arch::Arm && raw_entry != 0 {
            let mode = if (raw_entry & 1) != 0 { ArmMode::Thumb } else { ArmMode::Arm };
            arm_map.push(ArmMapEntry { va: raw_entry & !1, mode, priority: 1 });
            raw_entry & !1
        } else {
            raw_entry
        };

        let mut segments = Vec::with_capacity(phnum.min(64));
        if phoff > 0 && phentsize >= if is_64 { 56 } else { 32 } {
            if let Some(esz) = usize::try_from(phentsize).ok() {
                for i in 0..phnum.min(512) {
                    let Some(ph_off_u64) = (i as u64).checked_mul(phentsize).and_then(|d| phoff.checked_add(d)) else {
                        break;
                    };
                    let Ok(off) = usize::try_from(ph_off_u64) else {
                        break;
                    };
                    if off.checked_add(esz).map(|e| e > data.len()).unwrap_or(true) {
                        break;
                    }
                    let seg = if is_64 {
                        SegmentInfo {
                            p_type: read_u32(data, off, is_le)?,
                            flags: read_u32(data, off + 4, is_le)?,
                            offset: read_u64(data, off + 8, is_le)?,
                            vaddr: read_u64(data, off + 16, is_le)?,
                            filesz: read_u64(data, off + 32, is_le)?,
                            memsz: read_u64(data, off + 40, is_le)?,
                        }
                    } else {
                        SegmentInfo {
                            p_type: read_u32(data, off, is_le)?,
                            offset: read_u32(data, off + 4, is_le)? as u64,
                            vaddr: read_u32(data, off + 8, is_le)? as u64,
                            filesz: read_u32(data, off + 16, is_le)? as u64,
                            memsz: read_u32(data, off + 20, is_le)? as u64,
                            flags: read_u32(data, off + 24, is_le)?,
                        }
                    };
                    segments.push(seg);
                }
            }
        }

        let mut raw_sections = Vec::new();
        if shoff > 0 && shentsize >= if is_64 { 64 } else { 40 } && shnum > 0 {
            if let Some(esz) = usize::try_from(shentsize).ok() {
                for i in 0..shnum.min(4096) {
                    let Some(sh_off_u64) = (i as u64).checked_mul(shentsize).and_then(|d| shoff.checked_add(d)) else {
                        break;
                    };
                    let Ok(off) = usize::try_from(sh_off_u64) else {
                        break;
                    };
                    if off.checked_add(esz).map(|e| e > data.len()).unwrap_or(true) {
                        break;
                    }
                    let sec = if is_64 {
                        RawSection {
                            sh_name: read_u32(data, off, is_le)?,
                            sh_type: read_u32(data, off + 4, is_le)?,
                            flags: read_u64(data, off + 8, is_le)?,
                            addr: read_u64(data, off + 16, is_le)?,
                            offset: read_u64(data, off + 24, is_le)?,
                            size: read_u64(data, off + 32, is_le)?,
                            link: read_u32(data, off + 40, is_le)?,
                            entsize: read_u64(data, off + 56, is_le)?,
                        }
                    } else {
                        RawSection {
                            sh_name: read_u32(data, off, is_le)?,
                            sh_type: read_u32(data, off + 4, is_le)?,
                            flags: read_u32(data, off + 8, is_le)? as u64,
                            addr: read_u32(data, off + 12, is_le)? as u64,
                            offset: read_u32(data, off + 16, is_le)? as u64,
                            size: read_u32(data, off + 20, is_le)? as u64,
                            link: read_u32(data, off + 24, is_le)?,
                            entsize: read_u32(data, off + 36, is_le)? as u64,
                        }
                    };
                    raw_sections.push(sec);
                }
            }
        }

        let shstr_slice = raw_sections
            .get(shstrndx)
            .and_then(|s| slice_range(data, s.offset, s.size))
            .unwrap_or(&[]);

        let sections: Vec<SectionInfo> = raw_sections
            .iter()
            .map(|r| SectionInfo {
                name: read_cstr(shstr_slice, r.sh_name as usize),
                sh_type: r.sh_type,
                flags: r.flags,
                addr: r.addr,
                offset: r.offset,
                size: r.size,
                entsize: r.entsize,
                link: r.link,
            })
            .collect();

        let has_symtab = sections.iter().any(|s| s.sh_type == SHT_SYMTAB);
        let mut symbols = Vec::new();
        let mut dynsym_str_bytes: &[u8] = &[];
        let mut dynsym_name_offs: Vec<u32> = Vec::new();
        let mut dynsym_vals: Vec<u64> = Vec::new();

        for sec in &sections {
            if sec.sh_type != SHT_SYMTAB && sec.sh_type != SHT_DYNSYM {
                continue;
            }
            let str_sec = match sections.get(sec.link as usize) {
                Some(s) => s,
                None => continue,
            };
            let str_bytes = slice_range(data, str_sec.offset, str_sec.size).unwrap_or(&[]);
            let str_base_off = str_sec.offset;
            let sym_bytes = slice_range(data, sec.offset, sec.size).unwrap_or(&[]);
            let default_ent = if is_64 { 24 } else { 16 };
            let entsize = if sec.entsize > 0 { sec.entsize as usize } else { default_ent };
            if entsize < default_ent {
                continue;
            }

            let count = sym_bytes.len() / entsize;
            let is_dynsym = sec.sh_type == SHT_DYNSYM;
            if is_dynsym {
                dynsym_str_bytes = str_bytes;
                dynsym_name_offs.reserve(count);
                dynsym_vals.reserve(count);
            }
            symbols.reserve(count);

            let n_threads = if count >= 4096 {
                std::thread::available_parallelism().map(|n| n.get().clamp(1, 4)).unwrap_or(1)
            } else {
                1
            };

            if n_threads <= 1 {
                let chunk = parse_symbol_chunk(
                    sym_bytes,
                    str_bytes,
                    str_base_off,
                    0,
                    count,
                    entsize,
                    is_64,
                    is_le,
                    arch,
                    is_dynsym,
                );
                symbols.extend(chunk.0);
                arm_map.extend(chunk.1);
                if is_dynsym {
                    dynsym_name_offs.extend(chunk.2);
                    dynsym_vals.extend(chunk.3);
                }
            } else {
                let per = count.div_ceil(n_threads);
                let chunks: Vec<_> = std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(n_threads);
                    for tid in 0..n_threads {
                        let start_idx = tid * per;
                        if start_idx >= count {
                            break;
                        }
                        let end_idx = ((tid + 1) * per).min(count);
                        handles.push(scope.spawn(move || {
                            parse_symbol_chunk(
                                sym_bytes,
                                str_bytes,
                                str_base_off,
                                start_idx,
                                end_idx,
                                entsize,
                                is_64,
                                is_le,
                                arch,
                                is_dynsym,
                            )
                        }));
                    }
                    handles.into_iter().map(|h| h.join().unwrap()).collect()
                });
                for chunk in chunks {
                    symbols.extend(chunk.0);
                    arm_map.extend(chunk.1);
                    if is_dynsym {
                        dynsym_name_offs.extend(chunk.2);
                        dynsym_vals.extend(chunk.3);
                    }
                }
            }
        }

        if arch == Arch::Arm {
            if let Some(plt) = sections.iter().find(|s| s.name == ".plt") {
                if plt.addr != 0 {
                    arm_map.push(ArmMapEntry { va: plt.addr, mode: ArmMode::Arm, priority: 1 });
                }
            }
        }
        arm_map.sort_by(|a, b| a.va.cmp(&b.va).then(b.priority.cmp(&a.priority)));
        arm_map.dedup_by_key(|e| e.va);

        let mut bin = ElfBinary {
            is_64,
            is_le,
            arch,
            e_type,
            entry_va,
            stripped: !has_symtab,
            segments,
            sections,
            symbols,
            plt_by_va: HashMap::new(),
            unwind_funcs: Vec::new(),
            arm_map,
            file_len: data.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: Vec::new(),
            lazy: ElfLazyExtras {
                dynsym_vals,
                relocs: OnceLock::new(),
                unwinds: OnceLock::new(),
            },
        };

        if eager_unwind {
            let (plt_map, plt_syms, plt_owned, unwinds) = std::thread::scope(|scope| {
                let b = &bin;
                let doffs = &dynsym_name_offs;
                let unw_h = scope.spawn(move || b.collect_unwind_tables(data));
                let plt_res = b.collect_plt_stubs(data, dynsym_str_bytes, doffs);
                (plt_res.0, plt_res.1, plt_res.2, unw_h.join().unwrap())
            });
            bin.plt_by_va = plt_map;
            bin.owned_sym_names = plt_owned;
            bin.symbols.extend(plt_syms);
            bin.unwind_funcs = unwinds;
        } else {
            let (plt_map, plt_syms, plt_owned) =
                bin.collect_plt_stubs(data, dynsym_str_bytes, &dynsym_name_offs);
            bin.plt_by_va = plt_map;
            bin.owned_sym_names = plt_owned;
            bin.symbols.extend(plt_syms);
        }
        Ok(bin)
    }

    pub fn va_to_offset(&self, va: u64) -> Option<usize> {
        for seg in &self.segments {
            if seg.p_type == PT_LOAD && va >= seg.vaddr {
                let delta = va - seg.vaddr;
                if delta < seg.filesz {
                    let foff = seg.offset.checked_add(delta)?;
                    let idx = usize::try_from(foff).ok()?;
                    if idx < self.file_len {
                        return Some(idx);
                    }
                }
            }
        }
        for sec in &self.sections {
            if sec.addr > 0 && va >= sec.addr && va < sec.addr.saturating_add(sec.size) {
                let foff = sec.offset.checked_add(va - sec.addr)?;
                let idx = usize::try_from(foff).ok()?;
                if idx < self.file_len {
                    return Some(idx);
                }
            }
        }
        None
    }

    pub fn offset_to_va(&self, offset: u64) -> Option<u64> {
        for seg in &self.segments {
            if seg.p_type == PT_LOAD && offset >= seg.offset {
                let delta = offset - seg.offset;
                if delta < seg.filesz {
                    return seg.vaddr.checked_add(delta);
                }
            }
        }
        for sec in &self.sections {
            if sec.addr > 0 && offset >= sec.offset && offset < sec.offset.saturating_add(sec.size) {
                return sec.addr.checked_add(offset - sec.offset);
            }
        }
        None
    }

    pub fn section_by_name(&self, name: &str) -> Option<&SectionInfo> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn arm_mode_at(&self, va: u64) -> ArmMode {
        if self.arm_map.is_empty() || !matches!(self.arch, Arch::Arm | Arch::AArch64) {
            return ArmMode::Arm;
        }
        let idx = self.arm_map.partition_point(|e| e.va <= va);
        if idx == 0 {
            ArmMode::Arm
        } else {
            self.arm_map[idx - 1].mode
        }
    }

    pub fn next_arm_map_va(&self, va: u64) -> Option<u64> {
        if self.arm_map.is_empty() {
            return None;
        }
        let idx = self.arm_map.partition_point(|e| e.va <= va);
        self.arm_map.get(idx).map(|e| e.va)
    }

    pub fn code_regions(
        &self,
        text_va: u64,
        start_off: usize,
        end_off: usize,
    ) -> Vec<(u64, usize, usize, bool)> {
        if end_off <= start_off {
            return Vec::new();
        }
        if !matches!(self.arch, Arch::Arm | Arch::AArch64) || self.arm_map.is_empty() {
            return vec![(text_va, start_off, end_off, false)];
        }
        let text_len = end_off - start_off;
        let text_end_va = text_va.saturating_add(text_len as u64);
        let mut regions = Vec::new();
        let mut cur_va = text_va;
        while cur_va < text_end_va {
            let mode = self.arm_mode_at(cur_va);
            let next_va = self
                .next_arm_map_va(cur_va)
                .unwrap_or(text_end_va)
                .clamp(cur_va.saturating_add(1), text_end_va);
            if mode != ArmMode::Data {
                let s_off = start_off + (cur_va - text_va) as usize;
                let e_off = start_off + (next_va - text_va) as usize;
                if e_off > s_off {
                    let is_thumb = mode == ArmMode::Thumb && self.arch == Arch::Arm;
                    regions.push((cur_va, s_off, e_off, is_thumb));
                }
            }
            cur_va = next_va;
        }
        regions
    }

    pub fn text_range(&self) -> Option<(u64, usize, usize)> {
        if let Some(sec) = self.section_by_name(".text") {
            let start = usize::try_from(sec.offset).ok()?;
            let raw_len = usize::try_from(sec.size).ok()?;
            if start < self.file_len {
                let len = raw_len.min(self.file_len.saturating_sub(start));
                if len > 0 {
                    return Some((sec.addr, start, len));
                }
            }
        }
        // Fallback for sectionless ELF: first executable PT_LOAD segment.
        for seg in &self.segments {
            if seg.p_type == PT_LOAD && (seg.flags & 1) != 0 && seg.filesz > 0 {
                let Ok(start) = usize::try_from(seg.offset) else { continue; };
                let Ok(raw_len) = usize::try_from(seg.filesz) else { continue; };
                if start < self.file_len {
                    let len = raw_len.min(self.file_len.saturating_sub(start));
                    if len > 0 {
                        return Some((seg.vaddr, start, len));
                    }
                }
            }
        }
        None
    }

    fn collect_data_relocations(&self, data: &[u8], dynsym_vals: &[u64]) -> RelocTable {
        let mut approx = 0usize;
        for sec in &self.sections {
            match sec.sh_type {
                SHT_REL | SHT_RELA => {
                    if let Some(bytes) = slice_range(data, sec.offset, sec.size) {
                        let min_ent = if sec.sh_type == SHT_RELA {
                            if self.is_64 { 24 } else { 12 }
                        } else if self.is_64 {
                            16
                        } else {
                            8
                        };
                        let div = usize::try_from(sec.entsize).ok().filter(|&e| e >= min_ent).unwrap_or(min_ent);
                        approx = approx.saturating_add(bytes.len() / div);
                    }
                }
                _ => {}
            }
        }
        let mut out: Vec<(u64, u64)> = Vec::with_capacity(approx);
        for sec in &self.sections {
            let Some(bytes) = slice_range(data, sec.offset, sec.size) else {
                continue;
            };
            match sec.sh_type {
                SHT_REL | SHT_RELA => {
                    let is_rela = sec.sh_type == SHT_RELA;
                    let min_ent = if is_rela {
                        if self.is_64 { 24 } else { 12 }
                    } else if self.is_64 {
                        16
                    } else {
                        8
                    };
                    let stride = usize::try_from(sec.entsize).ok().filter(|&e| e >= min_ent).unwrap_or(min_ent);
                    let mut off = 0usize;
                    while off.checked_add(min_ent).map(|e| e <= bytes.len()).unwrap_or(false) {
                        let (r_offset, sym_idx, r_type, r_addend) = if self.is_64 {
                            let ro = read_u64(bytes, off, self.is_le).unwrap_or(0);
                            let info = read_u64(bytes, off + 8, self.is_le).unwrap_or(0);
                            let add = if is_rela {
                                read_u64(bytes, off + 16, self.is_le).unwrap_or(0) as i64
                            } else {
                                0
                            };
                            (ro, (info >> 32) as usize, (info & 0xFFFF_FFFF) as u32, add)
                        } else {
                            let ro = read_u32(bytes, off, self.is_le).unwrap_or(0) as u64;
                            let info = read_u32(bytes, off + 4, self.is_le).unwrap_or(0);
                            let add = if is_rela {
                                read_u32(bytes, off + 8, self.is_le).unwrap_or(0) as i32 as i64
                            } else {
                                0
                            };
                            (ro, (info >> 8) as usize, info & 0xFF, add)
                        };
                        if let Some(target) = self.eval_reloc_target(
                            data,
                            dynsym_vals,
                            r_offset,
                            sym_idx,
                            r_type,
                            is_rela,
                            r_addend,
                        ) {
                            if target != 0 {
                                out.push((target, r_offset));
                            }
                        }
                        off = off.saturating_add(stride);
                    }
                }
                SHT_RELR | SHT_ANDROID_RELR => {
                    let word_size = if self.is_64 { 8u64 } else { 4u64 };
                    let step_count = if self.is_64 { 63u64 } else { 31u64 };
                    let mut where_va = 0u64;
                    let mut off = 0usize;
                    while off + (word_size as usize) <= bytes.len() {
                        let entry = if self.is_64 {
                            read_u64(bytes, off, self.is_le).unwrap_or(0)
                        } else {
                            read_u32(bytes, off, self.is_le).unwrap_or(0) as u64
                        };
                        if (entry & 1) == 0 {
                            where_va = entry;
                            if let Some(target) = self.read_ptr_at_va(data, where_va) {
                                if target != 0 {
                                    out.push((target, where_va));
                                }
                            }
                            where_va = where_va.wrapping_add(word_size);
                        } else {
                            let mut bitmap = entry >> 1;
                            let mut bit = 0u64;
                            while bitmap != 0 && bit < step_count {
                                if (bitmap & 1) != 0 {
                                    let slot = where_va.wrapping_add(bit * word_size);
                                    if let Some(target) = self.read_ptr_at_va(data, slot) {
                                        if target != 0 {
                                            out.push((target, slot));
                                        }
                                    }
                                }
                                bitmap >>= 1;
                                bit += 1;
                            }
                            where_va = where_va.wrapping_add(step_count * word_size);
                        }
                        off += word_size as usize;
                    }
                }
                SHT_ANDROID_REL | SHT_ANDROID_RELA => {
                    let is_rela = sec.sh_type == SHT_ANDROID_RELA;
                    self.parse_android_packed_relocs(data, bytes, is_rela, dynsym_vals, &mut out);
                }
                _ => {}
            }
        }
        RelocTable::from_pairs(out)
    }

    fn read_ptr_at_va(&self, data: &[u8], va: u64) -> Option<u64> {
        let off = self.va_to_offset(va)?;
        if self.is_64 {
            read_u64(data, off, self.is_le).ok()
        } else {
            read_u32(data, off, self.is_le).ok().map(|v| v as u64)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_reloc_target(
        &self,
        data: &[u8],
        dynsym_vals: &[u64],
        r_offset: u64,
        sym_idx: usize,
        r_type: u32,
        is_rela: bool,
        r_addend: i64,
    ) -> Option<u64> {
        let is_rel = matches!(
            (self.arch, r_type),
            (Arch::AArch64, 1027)
                | (Arch::Arm, 23)
                | (Arch::X86_64, 8)
                | (Arch::X86, 8)
                | (Arch::RiscV32 | Arch::RiscV64, 3)
                | (Arch::Mips32 | Arch::Mips64, 3)
                | (Arch::Ppc32 | Arch::Ppc64, 22)
        );
        let is_abs_or_glob = matches!(
            (self.arch, r_type),
            (Arch::AArch64, 257 | 1025)
                | (Arch::Arm, 2 | 21)
                | (Arch::X86_64, 1 | 6)
                | (Arch::X86, 1 | 6)
                | (Arch::RiscV32 | Arch::RiscV64, 1 | 2)
                | (Arch::Ppc32 | Arch::Ppc64, 1 | 20 | 38)
        );
        let addend = if is_rela {
            r_addend
        } else {
            self.read_ptr_at_va(data, r_offset).unwrap_or(0) as i64
        };
        if is_rel {
            return Some(addend as u64);
        }
        if is_abs_or_glob {
            let sym_val = dynsym_vals.get(sym_idx).copied().unwrap_or(0);
            if sym_val != 0 {
                return Some((sym_val as i64).wrapping_add(addend) as u64);
            }
        }
        None
    }

    fn parse_android_packed_relocs(
        &self,
        data: &[u8],
        bytes: &[u8],
        is_rela: bool,
        dynsym_vals: &[u64],
        out: &mut Vec<(u64, u64)>,
    ) {
        if bytes.len() < 4 || &bytes[0..4] != b"APS2" {
            return;
        }
        let mut pos = 4usize;
        let Some((total_u, p)) = read_sleb128(bytes, pos) else { return; };
        pos = p;
        let Some((base_off, p)) = read_sleb128(bytes, pos) else { return; };
        pos = p;
        let Ok(total) = usize::try_from(total_u.max(0)) else { return; };
        let total = total.min(2_000_000);

        let mut r_offset = base_off as u64;
        let mut r_addend = 0i64;
        let mut processed = 0usize;

        while processed < total && pos < bytes.len() {
            let Some((g_size_i, p)) = read_sleb128(bytes, pos) else { break; };
            pos = p;
            let Some((g_flags, p)) = read_sleb128(bytes, pos) else { break; };
            pos = p;
            let Ok(g_size) = usize::try_from(g_size_i.max(0)) else { break; };
            if g_size == 0 {
                break;
            }
            let grouped_by_info = (g_flags & 1) != 0;
            let grouped_by_delta = (g_flags & 2) != 0;
            let grouped_by_addend = (g_flags & 4) != 0;
            let has_addend = is_rela && ((g_flags & 8) != 0);

            let shared_delta = if grouped_by_delta {
                let Some((d, p)) = read_sleb128(bytes, pos) else { break; };
                pos = p;
                d
            } else {
                0
            };
            let shared_info = if grouped_by_info {
                let Some((inf, p)) = read_sleb128(bytes, pos) else { break; };
                pos = p;
                inf as u64
            } else {
                0
            };
            let shared_addend = if has_addend && grouped_by_addend {
                let Some((a, p)) = read_sleb128(bytes, pos) else { break; };
                pos = p;
                a
            } else {
                0
            };

            for _ in 0..g_size.min(total - processed) {
                let delta = if grouped_by_delta {
                    shared_delta
                } else {
                    let Some((d, p)) = read_sleb128(bytes, pos) else { return; };
                    pos = p;
                    d
                };
                r_offset = (r_offset as i64).wrapping_add(delta) as u64;

                let r_info = if grouped_by_info {
                    shared_info
                } else {
                    let Some((inf, p)) = read_sleb128(bytes, pos) else { return; };
                    pos = p;
                    inf as u64
                };

                if has_addend {
                    let ad = if grouped_by_addend {
                        shared_addend
                    } else {
                        let Some((a, p)) = read_sleb128(bytes, pos) else { return; };
                        pos = p;
                        a
                    };
                    r_addend = r_addend.wrapping_add(ad);
                }

                let (sym_idx, r_type) = if self.is_64 {
                    ((r_info >> 32) as usize, (r_info & 0xFFFF_FFFF) as u32)
                } else {
                    ((r_info >> 8) as usize, (r_info & 0xFF) as u32)
                };
                if let Some(target) = self.eval_reloc_target(
                    data,
                    dynsym_vals,
                    r_offset,
                    sym_idx,
                    r_type,
                    is_rela,
                    if has_addend { r_addend } else { 0 },
                ) {
                    if target != 0 {
                        out.push((target, r_offset));
                    }
                }
                processed += 1;
            }
        }
    }

    fn collect_plt_stubs(
        &self,
        data: &[u8],
        dynsym_str_bytes: &[u8],
        dynsym_name_offs: &[u32],
    ) -> (HashMap<u64, String>, Vec<SymbolInfo>, Vec<String>) {
        let mut plt_by_va = HashMap::new();
        let mut plt_syms = Vec::new();
        let mut plt_owned = Vec::new();
        if dynsym_name_offs.is_empty() {
            return (plt_by_va, plt_syms, plt_owned);
        }

        let Some(plt) = self.section_by_name(".plt") else {
            return (plt_by_va, plt_syms, plt_owned);
        };
        let Some(plt_bytes) = slice_range(data, plt.offset, plt.size) else {
            return (plt_by_va, plt_syms, plt_owned);
        };

        // Scan `.plt` first (usually a few KB) to find exact GOT VAs before scanning relocation tables.
        let mut got_to_stub: HashMap<u64, (u64, u64)> = HashMap::new();
        match self.arch {
            Arch::AArch64 => {
                let mut pos = 0usize;
                while pos + 12 <= plt_bytes.len() {
                    let w0 = read_u32(plt_bytes, pos, self.is_le).unwrap_or(0);
                    let w1 = read_u32(plt_bytes, pos + 4, self.is_le).unwrap_or(0);
                    if let Some(page) = decode_a64_adrp(plt.addr + pos as u64, w0, 16) {
                        if let Some(lo12) = decode_a64_ldr_uimm64(w1, 16) {
                            got_to_stub.insert(page.wrapping_add(lo12), (plt.addr + pos as u64, 16));
                        }
                    }
                    pos += 4;
                }
            }
            Arch::Arm => {
                let mut pos = 0usize;
                while pos + 12 <= plt_bytes.len() {
                    let w0 = read_u32(plt_bytes, pos, self.is_le).unwrap_or(0);
                    let w1 = read_u32(plt_bytes, pos + 4, self.is_le).unwrap_or(0);
                    let w2 = read_u32(plt_bytes, pos + 8, self.is_le).unwrap_or(0);
                    if let (Some(imm0), Some(imm1), Some(imm2)) = (
                        decode_arm32_add_pc_ip(w0),
                        decode_arm32_add_ip_ip(w1),
                        decode_arm32_ldr_pc_ip(w2),
                    ) {
                        let got_va = (plt.addr + pos as u64 + 8)
                            .wrapping_add(imm0)
                            .wrapping_add(imm1)
                            .wrapping_add(imm2);
                        got_to_stub.insert(got_va, (plt.addr + pos as u64, 12));
                    }
                    pos += 4;
                }
            }
            _ => {}
        }

        if got_to_stub.is_empty() {
            return (plt_by_va, plt_syms, plt_owned);
        }

        for sec in &self.sections {
            if sec.sh_type != SHT_RELA && sec.sh_type != SHT_REL {
                continue;
            }
            if !sec.name.contains("plt") && !sec.name.contains("dyn") {
                continue;
            }
            let rel_bytes = slice_range(data, sec.offset, sec.size).unwrap_or(&[]);
            let entsize = if sec.sh_type == SHT_RELA {
                if self.is_64 { 24 } else { 12 }
            } else if self.is_64 {
                16
            } else {
                8
            };
            let stride = if sec.entsize > 0 { sec.entsize as usize } else { entsize };
            if stride < entsize {
                continue;
            }
            for i in 0..(rel_bytes.len() / stride) {
                let off = i * stride;
                let (r_offset, sym_idx) = if self.is_64 {
                    let ro = read_u64(rel_bytes, off, self.is_le).unwrap_or(0);
                    if !got_to_stub.contains_key(&ro) {
                        continue;
                    }
                    let info = read_u64(rel_bytes, off + 8, self.is_le).unwrap_or(0);
                    (ro, (info >> 32) as usize)
                } else {
                    let ro = read_u32(rel_bytes, off, self.is_le).unwrap_or(0) as u64;
                    if !got_to_stub.contains_key(&ro) {
                        continue;
                    }
                    let info = read_u32(rel_bytes, off + 4, self.is_le).unwrap_or(0);
                    (ro, (info >> 8) as usize)
                };
                if let Some(&(stub_va, stub_size)) = got_to_stub.get(&r_offset) {
                    if let Some(&str_off) = dynsym_name_offs.get(sym_idx) {
                        let sym_name = read_cstr_cow(dynsym_str_bytes, str_off as usize);
                        if !sym_name.is_empty() {
                            let label = format!("{sym_name}@plt");
                            let owned_idx = plt_owned.len() as u64;
                            let name_len = label.len() as u32;
                            plt_by_va.insert(stub_va, label.clone());
                            plt_owned.push(label);
                            plt_syms.push(SymbolInfo {
                                va: stub_va,
                                size: stub_size,
                                name_off: OWNED_SYM_FLAG | owned_idx,
                                name_len,
                                sym_type: 2,
                                bind: 1,
                                kind: SymbolKind::PltStub,
                            });
                        }
                    }
                }
            }
        }
        (plt_by_va, plt_syms, plt_owned)
    }

    fn collect_unwind_tables(&self, data: &[u8]) -> Vec<UnwindFunc> {
        let mut out = Vec::new();
        if let Some(exidx) = self.section_by_name(".ARM.exidx") {
            if let Some(bytes) = slice_range(data, exidx.offset, exidx.size) {
                let mut items = Vec::with_capacity(bytes.len() / 8);
                let mut off = 0usize;
                while off + 8 <= bytes.len() {
                    let w0 = read_u32(bytes, off, self.is_le).unwrap_or(0);
                    if let Some(va) = decode_prel31(exidx.addr + off as u64, w0) {
                        items.push(va & !1);
                    }
                    off += 8;
                }
                items.sort_unstable();
                items.dedup();
                for i in 0..items.len() {
                    let start = items[i];
                    let size = items
                        .get(i + 1)
                        .map(|next| next.saturating_sub(start))
                        .unwrap_or(0);
                    out.push(UnwindFunc { va: start, size });
                }
            }
        }

        if let Some(eh) = self.section_by_name(".eh_frame") {
            if let Some(bytes) = slice_range(data, eh.offset, eh.size) {
                self.parse_eh_frame(eh.addr, bytes, &mut out);
            }
        }
        out
    }

    fn parse_eh_frame(&self, sec_va: u64, bytes: &[u8], out: &mut Vec<UnwindFunc>) {
        let mut cie_ptr_encs: HashMap<usize, u8> = HashMap::new();
        let mut pos = 0usize;
        while pos + 4 <= bytes.len() {
            let len32 = read_u32(bytes, pos, self.is_le).unwrap_or(0);
            if len32 == 0 {
                break;
            }
            let (rec_len, hdr_len) = if len32 == 0xFFFF_FFFF {
                if pos + 12 > bytes.len() {
                    break;
                }
                (read_u64(bytes, pos + 4, self.is_le).unwrap_or(0) as usize, 12usize)
            } else {
                (len32 as usize, 4usize)
            };
            let body_start = pos + hdr_len;
            let rec_end = match body_start.checked_add(rec_len) {
                Some(e) if e <= bytes.len() && rec_len >= 4 => e,
                _ => break,
            };

            let cie_id = read_u32(bytes, body_start, self.is_le).unwrap_or(0);
            if cie_id == 0 {
                // CIE record: extract augmentation string and 'R' pointer encoding.
                let enc = parse_cie_fde_encoding(bytes, body_start + 4, rec_end).unwrap_or(0x00);
                cie_ptr_encs.insert(pos, enc);
            } else {
                // FDE record: cie_id is backward offset from body_start.
                let cie_pos = body_start.saturating_sub(cie_id as usize);
                let ptr_enc = cie_ptr_encs.get(&cie_pos).copied().unwrap_or(0x1B);
                let field_off = body_start + 4;
                if let Some((start_va, fde_size)) =
                    decode_eh_ptr_pair(bytes, field_off, sec_va, ptr_enc, self.is_64, self.is_le)
                {
                    if start_va > 0 {
                        out.push(UnwindFunc { va: start_va, size: fde_size });
                    }
                }
            }
            pos = rec_end;
        }
    }
}

struct RawSection {
    sh_name: u32,
    sh_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

fn slice_range(data: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    data.get(start..end)
}

fn read_cstr(bytes: &[u8], off: usize) -> String {
    read_cstr_cow(bytes, off).into_owned()
}

#[inline]
fn read_cstr_cow(bytes: &[u8], off: usize) -> Cow<'_, str> {
    if off >= bytes.len() {
        return Cow::Borrowed("");
    }
    let slice = &bytes[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end])
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn parse_symbol_chunk(
    sym_bytes: &[u8],
    str_bytes: &[u8],
    str_base_off: u64,
    start_idx: usize,
    end_idx: usize,
    entsize: usize,
    is_64: bool,
    is_le: bool,
    arch: Arch,
    is_dynsym: bool,
) -> (Vec<SymbolInfo>, Vec<ArmMapEntry>, Vec<u32>, Vec<u64>) {
    let chunk_len = end_idx.saturating_sub(start_idx);
    let mut syms = Vec::with_capacity(chunk_len);
    let mut arm_map = Vec::new();
    let mut dyn_offs = if is_dynsym { Vec::with_capacity(chunk_len) } else { Vec::new() };
    let mut dyn_vals = if is_dynsym { Vec::with_capacity(chunk_len) } else { Vec::new() };

    for idx in start_idx..end_idx {
        let base = idx * entsize;
        let (st_name, info, shndx, value, size) = if is_64 {
            (
                read_u32(sym_bytes, base, is_le).unwrap_or(0),
                sym_bytes[base + 4],
                read_u16(sym_bytes, base + 6, is_le).unwrap_or(0),
                read_u64(sym_bytes, base + 8, is_le).unwrap_or(0),
                read_u64(sym_bytes, base + 16, is_le).unwrap_or(0),
            )
        } else {
            (
                read_u32(sym_bytes, base, is_le).unwrap_or(0),
                sym_bytes[base + 12],
                read_u16(sym_bytes, base + 14, is_le).unwrap_or(0),
                read_u32(sym_bytes, base + 4, is_le).unwrap_or(0) as u64,
                read_u32(sym_bytes, base + 8, is_le).unwrap_or(0) as u64,
            )
        };

        let slice_off = st_name as usize;
        let name_len = if slice_off < str_bytes.len() {
            let sub = &str_bytes[slice_off..];
            sub.iter().position(|&b| b == 0).unwrap_or(sub.len())
        } else {
            0
        };
        if is_dynsym {
            dyn_offs.push(st_name);
            let rel_val = if arch == Arch::Arm && (info & 0x0F) == 2 { value & !1 } else { value };
            dyn_vals.push(if shndx != 0 { rel_val } else { 0 });
        }
        if name_len == 0 {
            continue;
        }
        let raw_b = &str_bytes[slice_off..slice_off + name_len];
        if let Some(mode) = mapping_symbol_mode_bytes(arch, raw_b) {
            if shndx != 0 && value != 0 {
                arm_map.push(ArmMapEntry { va: value & !1, mode, priority: 3 });
            }
            continue;
        }
        let sym_type = info & 0x0F;
        let bind = info >> 4;
        if sym_type == 3 || sym_type == 4 {
            continue;
        }

        let kind = if is_dynsym && shndx == 0 {
            SymbolKind::Import
        } else if bind == 0 {
            SymbolKind::Local
        } else {
            SymbolKind::Export
        };

        let norm_va = if arch == Arch::Arm && matches!(sym_type, 2 | 10) && shndx != 0 && value != 0 {
            let mode = if (value & 1) != 0 { ArmMode::Thumb } else { ArmMode::Arm };
            arm_map.push(ArmMapEntry { va: value & !1, mode, priority: 2 });
            value & !1
        } else {
            value
        };

        syms.push(SymbolInfo {
            va: norm_va,
            size,
            name_off: str_base_off.saturating_add(slice_off as u64),
            name_len: name_len as u32,
            sym_type,
            bind,
            kind,
        });
    }

    (syms, arm_map, dyn_offs, dyn_vals)
}

#[inline]
fn mapping_symbol_mode_bytes(arch: Arch, name: &[u8]) -> Option<ArmMode> {
    if name.first().copied() != Some(b'$') {
        return None;
    }
    let second = name.get(1).copied()?;
    if matches!(name.get(2), Some(&b) if b != b'.') {
        return None;
    }
    match (arch, second) {
        (Arch::Arm, b'a') => Some(ArmMode::Arm),
        (Arch::Arm, b't') => Some(ArmMode::Thumb),
        (Arch::Arm | Arch::AArch64, b'd') => Some(ArmMode::Data),
        (Arch::AArch64, b'x') => Some(ArmMode::Arm),
        _ => None,
    }
}

pub fn read_u16(data: &[u8], off: usize, is_le: bool) -> Result<u16, String> {
    let end = off.checked_add(2).ok_or_else(|| "Offset overflow (u16)".to_string())?;
    let b = data.get(off..end).ok_or_else(|| "Unexpected EOF (u16)".to_string())?;
    Ok(if is_le {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    })
}

pub fn read_u32(data: &[u8], off: usize, is_le: bool) -> Result<u32, String> {
    let end = off.checked_add(4).ok_or_else(|| "Offset overflow (u32)".to_string())?;
    let b = data.get(off..end).ok_or_else(|| "Unexpected EOF (u32)".to_string())?;
    Ok(if is_le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    })
}

pub fn read_u64(data: &[u8], off: usize, is_le: bool) -> Result<u64, String> {
    let end = off.checked_add(8).ok_or_else(|| "Offset overflow (u64)".to_string())?;
    let b = data.get(off..end).ok_or_else(|| "Unexpected EOF (u64)".to_string())?;
    Ok(if is_le {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    } else {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    })
}

fn read_sleb128(bytes: &[u8], mut pos: usize) -> Option<(i64, usize)> {
    let mut val = 0i64;
    let mut shift = 0u32;
    while pos < bytes.len() {
        let b = bytes[pos];
        pos += 1;
        if shift < 63 {
            val |= ((b & 0x7F) as i64) << shift;
        }
        shift += 7;
        if (b & 0x80) == 0 {
            if shift < 64 && (b & 0x40) != 0 {
                val |= !0i64 << shift;
            }
            return Some((val, pos));
        }
        if shift > 70 {
            return None;
        }
    }
    None
}

fn decode_a64_adrp(pc: u64, w: u32, expected_rd: u32) -> Option<u64> {
    if (w & 0x9F00_0000) != 0x9000_0000 {
        return None;
    }
    if (w & 0x1F) != expected_rd {
        return None;
    }
    let immlo = ((w >> 29) & 0x3) as i64;
    let immhi = ((w >> 5) & 0x7_FFFF) as i64;
    let mut imm = (immhi << 2) | immlo;
    if (imm & (1 << 20)) != 0 {
        imm |= !((1 << 21) - 1);
    }
    let page = (pc & !0xFFF) as i64;
    Some((page.wrapping_add(imm << 12)) as u64)
}

fn decode_a64_ldr_uimm64(w: u32, expected_rn: u32) -> Option<u64> {
    // LDR Xt, [Xn, #pimm] (64-bit unsigned offset: bits 31..22 = 1111100101)
    if (w & 0xFFC0_0000) != 0xF940_0000 {
        return None;
    }
    let rn = (w >> 5) & 0x1F;
    if rn != expected_rn {
        return None;
    }
    let imm12 = ((w >> 10) & 0xFFF) as u64;
    Some(imm12 * 8)
}

fn decode_arm32_add_pc_ip(w: u32) -> Option<u64> {
    if (w & 0xFFFF_F000) != 0xE28F_C000 {
        return None;
    }
    Some(expand_arm_imm12(w & 0xFFF) as u64)
}

fn decode_arm32_add_ip_ip(w: u32) -> Option<u64> {
    if (w & 0xFFFF_F000) != 0xE28C_C000 {
        return None;
    }
    Some(expand_arm_imm12(w & 0xFFF) as u64)
}

fn decode_arm32_ldr_pc_ip(w: u32) -> Option<u64> {
    if (w & 0xFFFF_F000) != 0xE5BC_F000 && (w & 0xFFFF_F000) != 0xE59C_F000 {
        return None;
    }
    Some((w & 0xFFF) as u64)
}

fn expand_arm_imm12(imm12: u32) -> u32 {
    let rot = ((imm12 >> 8) & 0xF) * 2;
    (imm12 & 0xFF).rotate_right(rot)
}

fn decode_prel31(entry_va: u64, word: u32) -> Option<u64> {
    if word == 0 {
        return None;
    }
    let signed = ((word as i32) << 1) >> 1;
    Some((entry_va as i64).wrapping_add(signed as i64) as u64)
}

fn parse_cie_fde_encoding(bytes: &[u8], start: usize, end: usize) -> Option<u8> {
    if start >= end {
        return None;
    }
    let version = bytes[start];
    let mut pos = start + 1;
    let aug_start = pos;
    while pos < end && bytes[pos] != 0 {
        pos += 1;
    }
    let aug = std::str::from_utf8(bytes.get(aug_start..pos)?).ok()?;
    pos += 1;
    // Skip extended version fields & code/data alignment factor + return address reg.
    if version >= 4 {
        pos = pos.checked_add(2)?;
    }
    pos = skip_uleb128(bytes, pos, end)?;
    pos = skip_uleb128(bytes, pos, end)?;
    if version == 1 {
        pos = pos.checked_add(1)?;
    } else {
        pos = skip_uleb128(bytes, pos, end)?;
    }
    if !aug.starts_with('z') {
        return Some(0x00);
    }
    let (_, next_pos) = read_uleb128(bytes, pos, end)?;
    pos = next_pos;
    for ch in aug[1..].bytes() {
        match ch {
            b'L' => pos = pos.checked_add(1)?,
            b'P' => {
                let penc = *bytes.get(pos)?;
                pos = skip_eh_value(bytes, pos + 1, end, penc)?;
            }
            b'R' => return bytes.get(pos).copied(),
            _ => {}
        }
    }
    None
}

fn decode_eh_ptr_pair(
    bytes: &[u8],
    pos: usize,
    sec_va: u64,
    enc: u8,
    is_64: bool,
    is_le: bool,
) -> Option<(u64, u64)> {
    let base_va = sec_va + pos as u64;
    let (raw_start, val_size) = read_eh_raw(bytes, pos, enc, is_64, is_le)?;
    let size_pos = pos + val_size;
    // FDE address range always uses absolute encoding width matching lower 4 bits.
    let (range_val, _) = read_eh_raw(bytes, size_pos, enc & 0x0F, is_64, is_le)?;
    let start_va = match enc & 0x70 {
        0x00 => raw_start as u64,
        0x10 => (base_va as i64).wrapping_add(raw_start) as u64,
        0x30 => (sec_va as i64).wrapping_add(raw_start) as u64,
        _ => return None,
    };
    Some((start_va, range_val.max(0) as u64))
}

fn read_eh_raw(bytes: &[u8], pos: usize, enc: u8, is_64: bool, is_le: bool) -> Option<(i64, usize)> {
    let fmt = enc & 0x0F;
    let actual = if fmt == 0x00 { if is_64 { 0x0C } else { 0x0B } } else { fmt };
    match actual {
        0x02 | 0x0A => Some((read_u16(bytes, pos, is_le).ok()? as i16 as i64, 2)),
        0x03 => Some((read_u32(bytes, pos, is_le).ok()? as i64, 4)),
        0x0B => Some((read_u32(bytes, pos, is_le).ok()? as i32 as i64, 4)),
        0x04 | 0x0C => Some((read_u64(bytes, pos, is_le).ok()? as i64, 8)),
        _ => None,
    }
}

fn skip_eh_value(_bytes: &[u8], pos: usize, end: usize, enc: u8) -> Option<usize> {
    let sz = match enc & 0x0F {
        0x02 | 0x0A => 2,
        0x03 | 0x0B => 4,
        0x04 | 0x0C => 8,
        _ => return None,
    };
    let next = pos.checked_add(sz)?;
    if next <= end { Some(next) } else { None }
}

fn skip_uleb128(bytes: &[u8], pos: usize, end: usize) -> Option<usize> {
    read_uleb128(bytes, pos, end).map(|(_, p)| p)
}

fn read_uleb128(bytes: &[u8], mut pos: usize, end: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while pos < end {
        let b = bytes[pos];
        pos += 1;
        val |= ((b & 0x7F) as u64) << shift.min(56);
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift += 7;
    }
    None
}

#[cfg(test)]
mod tests {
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
        // Layout: EHDR (52B) + SHDR[0..4] (4*40 = 160B at off 64) + .shstrtab + .strtab + .symtab.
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
        let write_shdr = |buf: &mut [u8], idx: usize, name: u32, ty: u32, off: u32, size: u32, link: u32, ent: u32| {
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

        let write_sym = |buf: &mut [u8], idx: usize, name: u32, val: u32, size: u32, info: u8, shndx: u16| {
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
        // ELF64 LE AArch64 with PT_LOAD(0..512 -> 0x1000..0x1200) + .relr.dyn pointing at 0x1100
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

        let write_shdr64 = |b: &mut [u8], idx: usize, name: u32, ty: u32, off: u64, sz: u64, ent: u64| {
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

        // Base valid minimal ELF64 AArch64 fixture with .text and .rodata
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
                    let syms_ref: HashMap<u64, &str> = syms.iter().map(|(&k, v)| (k, v.as_str())).collect();
                    let str_map: HashMap<u64, _> = strings.iter().map(|s| (s.va, s)).collect();
                    if let Some(f) = funcs.first() {
                        let _ = inspect_function_flow(&mutated, &elf, &funcs, &str_map, &syms_ref, f.va);
                        let _ = find_xrefs_to(&mutated, &elf, &funcs, f.va);
                    }
                    let _ = decode_instruction_ex(elf.arch, 0x1000, &mutated[..mutated.len().min(16)], elf.is_le, false);
                }
            }));
            assert!(res.is_ok(), "panic on mutation iter {iter}");
        }
    }
}
