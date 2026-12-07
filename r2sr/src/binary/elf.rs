//! Custom zero-copy ELF32 & ELF64 parser (sections, segments, symbols, PLT imports, unwind bounds).

use crate::binary::demangle::{demangle_symbol_with_scratch, DemangleScratch};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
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
            0x08 | 0x0A => {
                if is_64 {
                    Arch::Mips64
                } else {
                    Arch::Mips32
                }
            }
            0x14 => Arch::Ppc32,
            0x15 => Arch::Ppc64,
            0xF3 => {
                if is_64 {
                    Arch::RiscV64
                } else {
                    Arch::RiscV32
                }
            }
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

pub fn demangle_raw_with_scratch<'a>(raw: &'a str, scratch: &mut DemangleScratch) -> Cow<'a, str> {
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
    got_imports: Vec<(u64, u32)>,
    str_off: usize,
    str_len: usize,
    /// Slot -> relocated-value index, built lazily from `entries` on first
    /// use. `entries` is sorted by (target, slot) for `slots(target)`; this
    /// mirror is sorted by (slot, target) so a vtable/data slot can be
    /// resolved to the value the loader would write there (e.g. the
    /// `R_AARCH64_RELATIVE` addend, which is the only copy of the target
    /// when the raw qword in `.data.rel.ro` is 0).
    by_slot: std::sync::OnceLock<Vec<(u64, u64)>>,
}

/// Class name of a simply-mangled vtable symbol (`_ZTV4AMan` -> `AMan`):
/// the raw name is exactly `_ZTV` + decimal length + name. Returns `None`
/// for complex spellings (namespaces `_ZTVN...`, templates,...) — those
/// need the demangler.
fn simple_vtable_class(raw: &[u8]) -> Option<&str> {
    let rest = raw.strip_prefix(b"_ZTV")?;
    let mut i = 0;
    while i < rest.len() && rest[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let len: usize = std::str::from_utf8(&rest[..i]).ok()?.parse().ok()?;
    let name = rest.get(i..)?;
    if name.len() != len {
        return None;
    }
    std::str::from_utf8(name).ok()
}

/// LSD radix sort for `(u64, u64)` pairs by the lexicographic
/// `(first, second)` order — the same total order `sort_unstable()` gives
/// on the tuple, so it is a drop-in replacement for sorting relocation
/// tables. Comparison sorts dominated the first-use cost of
/// `RelocTable::relocated_value` on libUE4.so (~573k entries: ~35 ms per
/// sort in release, ~510 ms in debug, two sorts per first lookup); eight
/// 16-bit digit passes (digits 0..=3 are `second`, low to high, then
/// 4..=7 are `first`) run in linear time with no comparator calls.
/// Small inputs fall back to `sort_unstable` (no scratch allocation).
pub(crate) fn radix_sort_u64_pairs(v: &mut Vec<(u64, u64)>) {
    let n = v.len();
    if n < 4096 {
        v.sort_unstable();
        return;
    }
    let mut buf: Vec<(u64, u64)> = vec![(0, 0); n];
    let mut counts = [0usize; 65536];
    // `cur`/`nxt` alternate each pass; after 8 (even) passes the sorted
    // data is back in `v`.
    let mut cur: &mut [(u64, u64)] = v.as_mut_slice();
    let mut nxt: &mut [(u64, u64)] = buf.as_mut_slice();
    for digit in 0..8 {
        let shift = 16 * (digit % 4);
        let use_first = digit >= 4;
        counts.fill(0);
        for &(a, b) in cur.iter() {
            let k = if use_first { a } else { b };
            counts[((k >> shift) & 0xFFFF) as usize] += 1;
        }
        let mut sum = 0usize;
        for c in counts.iter_mut() {
            let t = *c;
            *c = sum;
            sum += t;
        }
        for &(a, b) in cur.iter() {
            let k = if use_first { a } else { b };
            let d = ((k >> shift) & 0xFFFF) as usize;
            nxt[counts[d]] = (a, b);
            counts[d] += 1;
        }
        std::mem::swap(&mut cur, &mut nxt);
    }
}

impl RelocTable {
    pub fn from_pairs(mut entries: Vec<(u64, u64)>) -> Self {
        radix_sort_u64_pairs(&mut entries);
        Self {
            entries,
            got_imports: Vec::new(),
            str_off: 0,
            str_len: 0,
            by_slot: std::sync::OnceLock::new(),
        }
    }

    pub fn with_got_imports(
        mut entries: Vec<(u64, u64)>,
        mut got_imports: Vec<(u64, u32)>,
        str_off: usize,
        str_len: usize,
    ) -> Self {
        radix_sort_u64_pairs(&mut entries);
        got_imports.sort_unstable_by_key(|&(slot, _)| slot);
        got_imports.dedup_by_key(|e| e.0);
        Self {
            entries,
            got_imports,
            str_off,
            str_len,
            by_slot: std::sync::OnceLock::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.got_imports.is_empty()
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

    /// Relocated value for a slot VA: the value the dynamic loader would
    /// write at `slot_va` (the relocation addend/target, e.g. the
    /// `R_AARCH64_RELATIVE` target for a vtable slot whose raw qword in
    /// `.data.rel.ro` is 0). Built from the already-parsed `.rela.dyn` /
    /// `.rela.plt` / packed relocs; `None` when no relocation covers the
    /// slot. If several relocations cover one slot, the smallest target
    /// wins (the index is sorted by (slot, target)).
    pub fn relocated_value(&self, slot_va: u64) -> Option<u64> {
        let by_slot = self.by_slot.get_or_init(|| {
            let mut v: Vec<(u64, u64)> = self
                .entries
                .iter()
                .map(|&(target, slot)| (slot, target))
                .collect();
            radix_sort_u64_pairs(&mut v);
            v
        });
        let start = by_slot.partition_point(|&(slot, _)| slot < slot_va);
        by_slot
            .get(start)
            .filter(|&&(slot, _)| slot == slot_va)
            .map(|&(_, target)| target)
    }

    pub fn got_import<'a>(&self, data: &'a [u8], slot_va: u64) -> Option<Cow<'a, str>> {
        if self.got_imports.is_empty() || self.str_len == 0 {
            return None;
        }
        let pos = self
            .got_imports
            .binary_search_by_key(&slot_va, |&(s, _)| s)
            .ok()?;
        let (_, name_off) = self.got_imports[pos];
        let str_end = self.str_off.checked_add(self.str_len)?;
        let str_bytes = data.get(self.str_off..str_end)?;
        let s = read_cstr_cow(str_bytes, name_off as usize);
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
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
pub struct DynamicInfo {
    pub strtab_va: u64,
    pub strsz: u64,
    pub symtab_va: u64,
    pub syment: u64,
    pub hash_va: u64,
    pub gnu_hash_va: u64,
    pub rela_va: u64,
    pub relasz: u64,
    pub relaent: u64,
    pub rel_va: u64,
    pub relsz: u64,
    pub relent: u64,
    pub jmprel_va: u64,
    pub pltrelsz: u64,
    pub pltrel_is_rela: bool,
    pub pltgot_va: u64,
    /// DT_AARCH64_PAC_PLT (0x70000003): set when PLT entries use the
    /// 24-byte PAC form instead of the 16-byte form.
    pub pac_plt: bool,
    pub relr_va: u64,
    pub relrsz: u64,
    pub android_rel_va: u64,
    pub android_relsz: u64,
    pub android_rela_va: u64,
    pub android_relasz: u64,
    pub init_va: u64,
    pub init_array_va: u64,
    pub init_arraysz: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ElfLazyExtras {
    dynsym_vals: Vec<u64>,
    dynsym_name_offs: Vec<u32>,
    dynsym_str_off: usize,
    dynsym_str_len: usize,
    dyn_info: OnceLock<Option<DynamicInfo>>,
    relocs: OnceLock<RelocTable>,
    unwinds: OnceLock<Vec<UnwindFunc>>,
    init_funcs: OnceLock<Vec<u64>>,
    /// Demangled class name -> vtable VA (`AMan` -> `_ZTV4AMan`), built
    /// once from the `_ZTV*` symbols.
    vtable_by_class: OnceLock<HashMap<String, u64>>,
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
    pub init_funcs: Vec<u64>,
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
            return self
                .owned_sym_names
                .get(idx)
                .map(|s| s.as_bytes())
                .unwrap_or(&[]);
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
    pub fn lookup_got_import<'a>(&'a self, data: &'a [u8], slot_va: u64) -> Option<Cow<'a, str>> {
        self.relocs(data).got_import(data, slot_va)
    }

    /// Vtable address for a class name (`AMan` -> the VA of `_ZTV4AMan`),
    /// from a lazily built, once-per-binary map over the `_ZTV*` symbols.
    /// Replaces the old per-call linear scan plus full demangle fallback,
    /// which cost ~28 ms per function for classes without a vtable (e.g.
    /// `FAppEventManager::Tick`) and ~0.5 ms for late-alphabet classes.
    /// The map is keyed by the demangled class name, so it resolves
    /// exactly the classes the old scan could (top-level classes;
    /// namespaced classes never resolved there either — the class is
    /// extracted as the first `::` segment, as before). Warmed during
    /// `AnalysisSession::open`.
    pub fn vtable_va_for_class(&self, data: &[u8], class: &str) -> Option<u64> {
        if class.is_empty() {
            return None;
        }
        let map = self.lazy.vtable_by_class.get_or_init(|| {
            let mut out: HashMap<String, u64> = HashMap::new();
            let mut scratch = DemangleScratch::default();
            for sym in &self.symbols {
                let raw = self.sym_raw_bytes(data, sym);
                if !raw.starts_with(b"_ZTV") {
                    continue;
                }
                // Fast path: a top-level non-template class `C` mangles
                // its vtable as `_ZTV<len>C` — the class name follows
                // without demangling. Only complex names (namespaces,
                // templates,...) pay the demangler.
                if let Some(cls) = simple_vtable_class(raw) {
                    out.entry(cls.to_string()).or_insert(sym.va);
                    continue;
                }
                let Ok(raw_str) = std::str::from_utf8(raw) else {
                    continue;
                };
                let dem = demangle_raw_with_scratch(raw_str, &mut scratch);
                if let Some(cls) = dem.strip_prefix("vtable for ") {
                    out.entry(cls.to_string()).or_insert(sym.va);
                }
            }
            out
        });
        map.get(class).copied()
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

    #[inline]
    pub fn dyn_info(&self, data: &[u8]) -> Option<&DynamicInfo> {
        self.lazy
            .dyn_info
            .get_or_init(|| parse_dynamic_segment(data, &self.segments, self.is_64, self.is_le))
            .as_ref()
    }

    #[inline]
    pub fn init_functions<'a>(&'a self, data: &'a [u8]) -> &'a [u64] {
        if !self.init_funcs.is_empty() {
            return &self.init_funcs;
        }
        self.lazy
            .init_funcs
            .get_or_init(|| {
                collect_init_functions(
                    data,
                    &self.segments,
                    &self.sections,
                    self.dyn_info(data),
                    self.arch,
                    self.is_64,
                    self.is_le,
                )
            })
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
const PT_DYNAMIC: u32 = 2;
const PT_GNU_EH_FRAME: u32 = 0x6474_E550;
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
        let mut bin = Self::parse_header(data)?;
        bin.complete_symbols(data, eager_unwind);
        Ok(bin)
    }

    /// First parse phase: ELF header, segments and sections only. The
    /// returned binary has no symbols, PLT stubs or unwind tables yet;
    /// `complete_symbols` fills those in. A header-only binary is enough
    /// for work that only needs sections/segments, so that work can run
    /// while the symbol phase runs.
    pub(crate) fn parse_header(data: &[u8]) -> Result<Self, String> {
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

        let (raw_entry, phoff, shoff, phentsize, mut phnum, shentsize, mut shnum, mut shstrndx) =
            if is_64 {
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
        // Extended ELF numbering: e_shnum == 0 means the real section count
        // is in section header 0's sh_size, e_phnum == 0xffff (PN_XNUM)
        // means the real phdr count is in section header 0's sh_info, and
        // e_shstrndx == 0xffff (SHN_XINDEX) means the real string-table
        // section index is in section header 0's sh_link.
        if (shnum == 0 || phnum == 0xffff || shstrndx == 0xffff) && shoff > 0 {
            if let Ok(sh0) = usize::try_from(shoff) {
                let shdr_len = if is_64 { 64 } else { 40 };
                if sh0
                    .checked_add(shdr_len)
                    .map(|e| e <= data.len())
                    .unwrap_or(false)
                {
                    if is_64 {
                        if shnum == 0 {
                            shnum = read_u64(data, sh0 + 32, is_le).unwrap_or(0) as usize;
                        }
                        if phnum == 0xffff {
                            phnum = read_u32(data, sh0 + 44, is_le).unwrap_or(0) as usize;
                        }
                        if shstrndx == 0xffff {
                            shstrndx = read_u32(data, sh0 + 40, is_le).unwrap_or(0) as usize;
                        }
                    } else {
                        if shnum == 0 {
                            shnum = read_u32(data, sh0 + 20, is_le).unwrap_or(0) as usize;
                        }
                        if phnum == 0xffff {
                            phnum = read_u32(data, sh0 + 28, is_le).unwrap_or(0) as usize;
                        }
                        if shstrndx == 0xffff {
                            shstrndx = read_u32(data, sh0 + 24, is_le).unwrap_or(0) as usize;
                        }
                    }
                }
            }
        }

        let mut arm_map: Vec<ArmMapEntry> = Vec::new();
        let entry_va = if arch == Arch::Arm && raw_entry != 0 {
            let mode = if (raw_entry & 1) != 0 {
                ArmMode::Thumb
            } else {
                ArmMode::Arm
            };
            arm_map.push(ArmMapEntry {
                va: raw_entry & !1,
                mode,
                priority: 1,
            });
            raw_entry & !1
        } else {
            raw_entry
        };

        let mut segments = Vec::with_capacity(phnum.min(64));
        if phoff > 0 && phentsize >= if is_64 { 56 } else { 32 } {
            if let Ok(esz) = usize::try_from(phentsize) {
                for i in 0..phnum.min(512) {
                    let Some(ph_off_u64) = (i as u64)
                        .checked_mul(phentsize)
                        .and_then(|d| phoff.checked_add(d))
                    else {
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
            if let Ok(esz) = usize::try_from(shentsize) {
                for i in 0..shnum.min(4096) {
                    let Some(sh_off_u64) = (i as u64)
                        .checked_mul(shentsize)
                        .and_then(|d| shoff.checked_add(d))
                    else {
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
        Ok(Self {
            is_64,
            is_le,
            arch,
            e_type,
            entry_va,
            stripped: !has_symtab,
            segments,
            sections,
            symbols: Vec::new(),
            plt_by_va: HashMap::new(),
            unwind_funcs: Vec::new(),
            init_funcs: Vec::new(),
            arm_map,
            file_len: data.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: Vec::new(),
            lazy: ElfLazyExtras::default(),
        })
    }

    /// Second parse phase: symbols, PLT stubs and, when `eager_unwind`,
    /// unwind tables. Runs after `parse_header`; the binary is complete
    /// once this returns.
    pub(crate) fn complete_symbols(&mut self, data: &[u8], eager_unwind: bool) {
        let is_64 = self.is_64;
        let is_le = self.is_le;
        let arch = self.arch;
        let mut symbols = Vec::new();
        let mut dynsym_str_bytes: &[u8] = &[];
        let mut dynsym_str_off: usize = 0;
        let mut dynsym_name_offs: Vec<u32> = Vec::new();
        let mut dynsym_vals: Vec<u64> = Vec::new();

        for sec in &self.sections {
            if sec.sh_type != SHT_SYMTAB && sec.sh_type != SHT_DYNSYM {
                continue;
            }
            let str_sec = match self.sections.get(sec.link as usize) {
                Some(s) => s,
                None => continue,
            };
            let str_bytes = slice_range(data, str_sec.offset, str_sec.size).unwrap_or(&[]);
            let str_base_off = str_sec.offset;
            let sym_bytes = slice_range(data, sec.offset, sec.size).unwrap_or(&[]);
            let default_ent = if is_64 { 24 } else { 16 };
            let entsize = if sec.entsize > 0 {
                sec.entsize as usize
            } else {
                default_ent
            };
            if entsize < default_ent {
                continue;
            }

            let count = sym_bytes.len() / entsize;
            let is_dynsym = sec.sh_type == SHT_DYNSYM;
            if is_dynsym {
                dynsym_str_bytes = str_bytes;
                dynsym_str_off = usize::try_from(str_base_off).unwrap_or(0);
                dynsym_name_offs.reserve(count);
                dynsym_vals.reserve(count);
            }
            symbols.reserve(count);

            let n_threads = if count >= 4096 {
                std::thread::available_parallelism()
                    .map(|n| n.get().clamp(1, 4))
                    .unwrap_or(1)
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
                self.arm_map.extend(chunk.1);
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
                    self.arm_map.extend(chunk.1);
                    if is_dynsym {
                        dynsym_name_offs.extend(chunk.2);
                        dynsym_vals.extend(chunk.3);
                    }
                }
            }
        }

        let mut eager_dyn_info: Option<DynamicInfo> = None;
        if dynsym_name_offs.is_empty() {
            eager_dyn_info = parse_dynamic_segment(data, &self.segments, is_64, is_le);
            if let Some(ref di) = eager_dyn_info {
                if di.symtab_va != 0 && di.strtab_va != 0 {
                    if let (Some(sym_off), Some(str_off)) = (
                        va_to_off_segments(
                            &self.segments,
                            &self.sections,
                            data.len(),
                            di.symtab_va,
                        ),
                        va_to_off_segments(
                            &self.segments,
                            &self.sections,
                            data.len(),
                            di.strtab_va,
                        ),
                    ) {
                        let default_ent = if is_64 { 24usize } else { 16usize };
                        let entsize = usize::try_from(di.syment)
                            .ok()
                            .filter(|&e| e >= default_ent)
                            .unwrap_or(default_ent);
                        let str_len = usize::try_from(di.strsz)
                            .ok()
                            .filter(|&l| l > 0)
                            .unwrap_or_else(|| data.len().saturating_sub(str_off))
                            .min(data.len().saturating_sub(str_off));
                        let str_bytes = data.get(str_off..str_off + str_len).unwrap_or(&[]);
                        let count = estimate_dynsym_count(
                            data,
                            &self.segments,
                            &self.sections,
                            di,
                            sym_off,
                            str_off,
                            entsize,
                            is_64,
                            is_le,
                        );
                        if count > 0 {
                            let sym_end = sym_off.saturating_add(count * entsize).min(data.len());
                            let sym_bytes = data.get(sym_off..sym_end).unwrap_or(&[]);
                            let real_cnt = sym_bytes.len() / entsize;
                            let chunk = parse_symbol_chunk(
                                sym_bytes,
                                str_bytes,
                                str_off as u64,
                                0,
                                real_cnt,
                                entsize,
                                is_64,
                                is_le,
                                arch,
                                true,
                            );
                            dynsym_str_bytes = str_bytes;
                            dynsym_str_off = str_off;
                            symbols.extend(chunk.0);
                            self.arm_map.extend(chunk.1);
                            dynsym_name_offs = chunk.2;
                            dynsym_vals = chunk.3;
                        }
                    }
                }
            }
        }

        let init_funcs = if eager_unwind {
            collect_init_functions(
                data,
                &self.segments,
                &self.sections,
                eager_dyn_info.as_ref(),
                arch,
                is_64,
                is_le,
            )
        } else {
            Vec::new()
        };

        if arch == Arch::Arm {
            let plt_va = self
                .sections
                .iter()
                .find(|s| s.name == ".plt")
                .map(|s| s.addr);
            if let Some(va) = plt_va {
                if va != 0 {
                    self.arm_map.push(ArmMapEntry {
                        va,
                        mode: ArmMode::Arm,
                        priority: 1,
                    });
                }
            }
            // Stripped libs have no mapping symbols left; probe each
            // exidx function's prologue to recover its mode.
            let exidx_range = self
                .section_by_name(".ARM.exidx")
                .map(|s| (s.addr, s.offset, s.size));
            let mut seeded_thumb = false;
            if let Some((exidx_addr, exidx_off, exidx_size)) = exidx_range {
                if let Some(bytes) = slice_range(data, exidx_off, exidx_size) {
                    for raw_va in exidx_entry_vas(bytes, exidx_addr, is_le) {
                        let va = raw_va & !1;
                        let thumb = looks_like_thumb(data, self, va);
                        let mode = if thumb {
                            seeded_thumb = true;
                            ArmMode::Thumb
                        } else {
                            ArmMode::Arm
                        };
                        self.arm_map.push(ArmMapEntry {
                            va,
                            mode,
                            priority: 1,
                        });
                    }
                }
            }
            if !seeded_thumb {
                let text_addr = self
                    .section_by_name(".text")
                    .filter(|s| s.addr != 0 && s.size >= 4)
                    .map(|s| s.addr);
                if let Some(text_addr) = text_addr {
                    if looks_like_thumb(data, self, text_addr) {
                        self.arm_map.push(ArmMapEntry {
                            va: text_addr,
                            mode: ArmMode::Thumb,
                            priority: 1,
                        });
                    }
                }
            }
        }
        self.arm_map
            .sort_by(|a, b| a.va.cmp(&b.va).then(b.priority.cmp(&a.priority)));
        self.arm_map.dedup_by_key(|e| e.va);

        if let Some(di) = eager_dyn_info {
            let _ = self.lazy.dyn_info.set(Some(di));
        }
        self.symbols = symbols;
        self.init_funcs = init_funcs;
        self.lazy.dynsym_vals = dynsym_vals;
        self.lazy.dynsym_name_offs = dynsym_name_offs;
        self.lazy.dynsym_str_off = dynsym_str_off;
        self.lazy.dynsym_str_len = dynsym_str_bytes.len();

        if eager_unwind {
            let (plt_map, plt_syms, plt_owned, unwinds) = std::thread::scope(|scope| {
                let b = &*self;
                let unw_h = scope.spawn(move || b.collect_unwind_tables(data));
                let plt_res = b.collect_plt_stubs(data, dynsym_str_bytes, &b.lazy.dynsym_name_offs);
                (plt_res.0, plt_res.1, plt_res.2, unw_h.join().unwrap())
            });
            self.plt_by_va = plt_map;
            self.owned_sym_names = plt_owned;
            self.symbols.extend(plt_syms);
            self.unwind_funcs = unwinds;
        } else {
            let (plt_map, plt_syms, plt_owned) =
                self.collect_plt_stubs(data, dynsym_str_bytes, &self.lazy.dynsym_name_offs);
            self.plt_by_va = plt_map;
            self.owned_sym_names = plt_owned;
            self.symbols.extend(plt_syms);
        }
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
            if sec.addr > 0 && offset >= sec.offset && offset < sec.offset.saturating_add(sec.size)
            {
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
                let Ok(start) = usize::try_from(seg.offset) else {
                    continue;
                };
                let Ok(raw_len) = usize::try_from(seg.filesz) else {
                    continue;
                };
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
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut got_imports: Vec<(u64, u32)> = Vec::new();
        let name_offs = &self.lazy.dynsym_name_offs;
        let mut had_reloc_sections = false;

        for sec in &self.sections {
            let Some(bytes) = slice_range(data, sec.offset, sec.size) else {
                continue;
            };
            match sec.sh_type {
                SHT_REL | SHT_RELA => {
                    had_reloc_sections = true;
                    let is_rela = sec.sh_type == SHT_RELA;
                    self.scan_reloc_entries(
                        data,
                        bytes,
                        sec.entsize,
                        is_rela,
                        dynsym_vals,
                        name_offs,
                        &mut out,
                        &mut got_imports,
                    );
                }
                SHT_RELR | SHT_ANDROID_RELR => {
                    had_reloc_sections = true;
                    self.scan_relr_bytes(data, bytes, &mut out);
                }
                SHT_ANDROID_REL | SHT_ANDROID_RELA => {
                    had_reloc_sections = true;
                    let is_rela = sec.sh_type == SHT_ANDROID_RELA;
                    self.parse_android_packed_relocs(
                        data,
                        bytes,
                        is_rela,
                        dynsym_vals,
                        name_offs,
                        &mut out,
                        &mut got_imports,
                    );
                }
                _ => {}
            }
        }

        if !had_reloc_sections {
            if let Some(di) = self.dyn_info(data) {
                if di.rela_va != 0 && di.relasz > 0 {
                    if let Some(bytes) = self.slice_va(data, di.rela_va, di.relasz) {
                        self.scan_reloc_entries(
                            data,
                            bytes,
                            di.relaent,
                            true,
                            dynsym_vals,
                            name_offs,
                            &mut out,
                            &mut got_imports,
                        );
                    }
                }
                if di.rel_va != 0 && di.relsz > 0 {
                    if let Some(bytes) = self.slice_va(data, di.rel_va, di.relsz) {
                        self.scan_reloc_entries(
                            data,
                            bytes,
                            di.relent,
                            false,
                            dynsym_vals,
                            name_offs,
                            &mut out,
                            &mut got_imports,
                        );
                    }
                }
                if di.jmprel_va != 0 && di.pltrelsz > 0 {
                    if let Some(bytes) = self.slice_va(data, di.jmprel_va, di.pltrelsz) {
                        self.scan_reloc_entries(
                            data,
                            bytes,
                            0,
                            di.pltrel_is_rela,
                            dynsym_vals,
                            name_offs,
                            &mut out,
                            &mut got_imports,
                        );
                    }
                }
                if di.relr_va != 0 && di.relrsz > 0 {
                    if let Some(bytes) = self.slice_va(data, di.relr_va, di.relrsz) {
                        self.scan_relr_bytes(data, bytes, &mut out);
                    }
                }
                if di.android_rela_va != 0 && di.android_relasz > 0 {
                    if let Some(bytes) = self.slice_va(data, di.android_rela_va, di.android_relasz)
                    {
                        self.parse_android_packed_relocs(
                            data,
                            bytes,
                            true,
                            dynsym_vals,
                            name_offs,
                            &mut out,
                            &mut got_imports,
                        );
                    }
                }
                if di.android_rel_va != 0 && di.android_relsz > 0 {
                    if let Some(bytes) = self.slice_va(data, di.android_rel_va, di.android_relsz) {
                        self.parse_android_packed_relocs(
                            data,
                            bytes,
                            false,
                            dynsym_vals,
                            name_offs,
                            &mut out,
                            &mut got_imports,
                        );
                    }
                }
            }
        }

        RelocTable::with_got_imports(
            out,
            got_imports,
            self.lazy.dynsym_str_off,
            self.lazy.dynsym_str_len,
        )
    }

    fn slice_va<'a>(&self, data: &'a [u8], va: u64, size: u64) -> Option<&'a [u8]> {
        let off = self.va_to_offset(va)?;
        let len = usize::try_from(size).ok()?;
        let end = off.checked_add(len)?.min(data.len());
        data.get(off..end)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_reloc_entries(
        &self,
        data: &[u8],
        bytes: &[u8],
        raw_entsize: u64,
        is_rela: bool,
        dynsym_vals: &[u64],
        dynsym_name_offs: &[u32],
        out: &mut Vec<(u64, u64)>,
        got_imports: &mut Vec<(u64, u32)>,
    ) {
        let min_ent = if is_rela {
            if self.is_64 {
                24
            } else {
                12
            }
        } else if self.is_64 {
            16
        } else {
            8
        };
        let stride = usize::try_from(raw_entsize)
            .ok()
            .filter(|&e| e >= min_ent)
            .unwrap_or(min_ent);
        out.reserve(bytes.len() / stride);
        let mut off = 0usize;
        while off
            .checked_add(min_ent)
            .map(|e| e <= bytes.len())
            .unwrap_or(false)
        {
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
            self.record_reloc_item(
                data,
                dynsym_vals,
                dynsym_name_offs,
                r_offset,
                sym_idx,
                r_type,
                is_rela,
                r_addend,
                out,
                got_imports,
            );
            off = off.saturating_add(stride);
        }
    }

    fn scan_relr_bytes(&self, data: &[u8], bytes: &[u8], out: &mut Vec<(u64, u64)>) {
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

    #[allow(clippy::too_many_arguments)]
    fn record_reloc_item(
        &self,
        data: &[u8],
        dynsym_vals: &[u64],
        dynsym_name_offs: &[u32],
        r_offset: u64,
        sym_idx: usize,
        r_type: u32,
        is_rela: bool,
        r_addend: i64,
        out: &mut Vec<(u64, u64)>,
        got_imports: &mut Vec<(u64, u32)>,
    ) {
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
                return;
            }
        }
        if r_offset != 0
            && sym_idx > 0
            && is_got_import_reloc(self.arch, r_type)
            && dynsym_vals.get(sym_idx).copied() == Some(0)
        {
            if let Some(&name_off) = dynsym_name_offs.get(sym_idx) {
                if name_off != 0 {
                    got_imports.push((r_offset, name_off));
                }
            }
        }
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
        let is_jump_slot = matches!(
            (self.arch, r_type),
            (Arch::AArch64, 1026)
                | (Arch::Arm, 22)
                | (Arch::X86_64, 7)
                | (Arch::X86, 7)
                | (Arch::RiscV32 | Arch::RiscV64, 5)
                | (Arch::Ppc32 | Arch::Ppc64, 21)
        );
        let is_abs_or_glob = matches!(
            (self.arch, r_type),
            (Arch::AArch64, 257 | 1025)
                | (Arch::Arm, 2 | 21)
                | (Arch::X86_64, 1 | 6)
                | (Arch::X86, 1 | 6)
                | (Arch::RiscV32 | Arch::RiscV64, 1 | 2)
                | (Arch::Ppc32 | Arch::Ppc64, 1 | 20 | 38)
        ) || is_jump_slot;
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
            // ABS64/GLOB_DAT with no symbol at all (sym_idx == 0): the
            // relocated value is the addend alone (S == 0). A JUMP_SLOT
            // without a symbol has no meaning, so it stays unresolved and
            // falls through to the got_imports fallback.
            if sym_idx == 0 && !is_jump_slot {
                return Some(addend as u64);
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_android_packed_relocs(
        &self,
        data: &[u8],
        bytes: &[u8],
        is_rela: bool,
        dynsym_vals: &[u64],
        dynsym_name_offs: &[u32],
        out: &mut Vec<(u64, u64)>,
        got_imports: &mut Vec<(u64, u32)>,
    ) {
        if bytes.len() < 4 || &bytes[0..4] != b"APS2" {
            return;
        }
        let mut pos = 4usize;
        let Some((total_u, p)) = read_sleb128(bytes, pos) else {
            return;
        };
        pos = p;
        let Some((base_off, p)) = read_sleb128(bytes, pos) else {
            return;
        };
        pos = p;
        let Ok(total) = usize::try_from(total_u.max(0)) else {
            return;
        };
        let total = total.min(2_000_000);

        let mut r_offset = base_off as u64;
        let mut r_addend = 0i64;
        let mut processed = 0usize;

        while processed < total && pos < bytes.len() {
            let Some((g_size_i, p)) = read_sleb128(bytes, pos) else {
                break;
            };
            pos = p;
            let Some((g_flags, p)) = read_sleb128(bytes, pos) else {
                break;
            };
            pos = p;
            let Ok(g_size) = usize::try_from(g_size_i.max(0)) else {
                break;
            };
            if g_size == 0 {
                break;
            }
            let grouped_by_info = (g_flags & 1) != 0;
            let grouped_by_delta = (g_flags & 2) != 0;
            let grouped_by_addend = (g_flags & 4) != 0;
            let has_addend = is_rela && ((g_flags & 8) != 0);

            let shared_delta = if grouped_by_delta {
                let Some((d, p)) = read_sleb128(bytes, pos) else {
                    break;
                };
                pos = p;
                d
            } else {
                0
            };
            let shared_info = if grouped_by_info {
                let Some((inf, p)) = read_sleb128(bytes, pos) else {
                    break;
                };
                pos = p;
                inf as u64
            } else {
                0
            };
            let shared_addend = if has_addend && grouped_by_addend {
                let Some((a, p)) = read_sleb128(bytes, pos) else {
                    break;
                };
                pos = p;
                a
            } else {
                0
            };

            for _ in 0..g_size.min(total - processed) {
                let delta = if grouped_by_delta {
                    shared_delta
                } else {
                    let Some((d, p)) = read_sleb128(bytes, pos) else {
                        return;
                    };
                    pos = p;
                    d
                };
                r_offset = (r_offset as i64).wrapping_add(delta) as u64;

                let r_info = if grouped_by_info {
                    shared_info
                } else {
                    let Some((inf, p)) = read_sleb128(bytes, pos) else {
                        return;
                    };
                    pos = p;
                    inf as u64
                };

                if has_addend {
                    let ad = if grouped_by_addend {
                        shared_addend
                    } else {
                        let Some((a, p)) = read_sleb128(bytes, pos) else {
                            return;
                        };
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
                self.record_reloc_item(
                    data,
                    dynsym_vals,
                    dynsym_name_offs,
                    r_offset,
                    sym_idx,
                    r_type,
                    is_rela,
                    if has_addend { r_addend } else { 0 },
                    out,
                    got_imports,
                );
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

        let mut got_to_stub: HashMap<u64, (u64, u64)> = HashMap::new();
        let pac_plt = self.dyn_info(data).map(|di| di.pac_plt).unwrap_or(false);
        for plt_name in [".plt.sec", ".plt"] {
            let Some(plt) = self.section_by_name(plt_name) else {
                continue;
            };
            let Some(plt_bytes) = slice_range(data, plt.offset, plt.size) else {
                continue;
            };
            self.scan_plt_bytes(plt_bytes, plt.addr, pac_plt, true, None, &mut got_to_stub);
        }

        if got_to_stub.is_empty() {
            // No.plt/.plt.sec section (e.g. section headers stripped):
            // derive the PLT from DT_JMPREL + DT_PLTRELSZ / DT_PLTGOT and
            // scan the stubs out of the executable PT_LOAD segments.
            self.scan_plt_from_load_segments(data, pac_plt, &mut got_to_stub);
        }

        if got_to_stub.is_empty() {
            return (plt_by_va, plt_syms, plt_owned);
        }

        // Prefer.rela.plt/.rel.plt: scanning all of.rela.dyn (580k
        // entries in libUE4.so) just to label the 540 PLT stubs is
        // wasteful. Fall back to.rela.dyn only when no PLT reloc section
        // exists, or when the PLT relocs yielded no stub at all.
        let mut scanned_relocs = false;
        for want_plt in [true, false] {
            for sec in &self.sections {
                if sec.sh_type != SHT_RELA && sec.sh_type != SHT_REL {
                    continue;
                }
                let is_plt = sec.name.contains("plt");
                if want_plt && !is_plt {
                    continue;
                }
                if !want_plt && is_plt {
                    continue;
                }
                if !want_plt && !sec.name.contains("dyn") {
                    continue;
                }
                scanned_relocs = true;
                let rel_bytes = slice_range(data, sec.offset, sec.size).unwrap_or(&[]);
                self.map_plt_relocs(
                    rel_bytes,
                    sec.entsize,
                    sec.sh_type == SHT_RELA,
                    &got_to_stub,
                    dynsym_str_bytes,
                    dynsym_name_offs,
                    &mut plt_by_va,
                    &mut plt_syms,
                    &mut plt_owned,
                );
            }
            if scanned_relocs && !plt_by_va.is_empty() {
                break;
            }
        }
        if !scanned_relocs {
            if let Some(di) = self.dyn_info(data) {
                if di.jmprel_va != 0 && di.pltrelsz > 0 {
                    if let Some(rel_bytes) = self.slice_va(data, di.jmprel_va, di.pltrelsz) {
                        self.map_plt_relocs(
                            rel_bytes,
                            0,
                            di.pltrel_is_rela,
                            &got_to_stub,
                            dynsym_str_bytes,
                            dynsym_name_offs,
                            &mut plt_by_va,
                            &mut plt_syms,
                            &mut plt_owned,
                        );
                    }
                }
            }
        }
        (plt_by_va, plt_syms, plt_owned)
    }

    /// Scan `bytes` (a `.plt`/`.plt.sec` section when `contiguous` is true,
    /// otherwise an executable PT_LOAD slice) for PLT stubs and record
    /// GOT-slot VA -> (stub VA, stub size). When `got_filter` is set, only
    /// stubs loading from a slot in the set are kept.
    fn scan_plt_bytes(
        &self,
        bytes: &[u8],
        base_va: u64,
        pac_plt: bool,
        contiguous: bool,
        got_filter: Option<&HashSet<u64>>,
        got_to_stub: &mut HashMap<u64, (u64, u64)>,
    ) {
        let keep = |got_va: u64| got_filter.map(|f| f.contains(&got_va)).unwrap_or(true);
        match self.arch {
            Arch::AArch64 => {
                // Collect entry starts first so the stride can be measured
                // from the distance between the first two entries.
                let mut starts: Vec<(u64, u64)> = Vec::new();
                let mut pos = 0usize;
                while pos + 12 <= bytes.len() {
                    let w0 = read_u32(bytes, pos, self.is_le).unwrap_or(0);
                    let w1 = read_u32(bytes, pos + 4, self.is_le).unwrap_or(0);
                    if let Some(page) = decode_a64_adrp(base_va + pos as u64, w0, 16) {
                        if let Some(lo12) = decode_a64_ldr_uimm64(w1, 16) {
                            // A `.plt.sec` entry guarded by `bti c` starts
                            // at the BTI, 4 bytes before the ADRP (mirrors
                            // the x86_64 endbr64 correction below).
                            let mut stub_va = base_va + pos as u64;
                            if pos >= 4 {
                                let prev = read_u32(bytes, pos - 4, self.is_le).unwrap_or(0);
                                if prev == 0xd503_245f {
                                    stub_va = stub_va.wrapping_sub(4);
                                }
                            }
                            starts.push((stub_va, page.wrapping_add(lo12)));
                        }
                    }
                    pos += 4;
                }
                // Entry stride: DT_AARCH64_PAC_PLT pins 24 bytes; otherwise
                // measure it from the first two entries.
                // The PLT0 -> first-entry gap is 32 and is skipped.
                let mut stride: u64 = 16;
                if pac_plt {
                    stride = 24;
                } else if contiguous {
                    for w in starts.windows(2) {
                        let gap = w[1].0.wrapping_sub(w[0].0);
                        if gap == 16 || gap == 24 {
                            stride = gap;
                            break;
                        }
                    }
                }
                for (stub_va, got_va) in starts {
                    if keep(got_va) {
                        got_to_stub.insert(got_va, (stub_va, stride));
                    }
                }
            }
            Arch::Arm => {
                let mut pos = 0usize;
                while pos + 12 <= bytes.len() {
                    let w0 = read_u32(bytes, pos, self.is_le).unwrap_or(0);
                    let w1 = read_u32(bytes, pos + 4, self.is_le).unwrap_or(0);
                    let w2 = read_u32(bytes, pos + 8, self.is_le).unwrap_or(0);
                    if let (Some(imm0), Some(imm1), Some(imm2)) = (
                        decode_arm32_add_pc_ip(w0),
                        decode_arm32_add_ip_ip(w1),
                        decode_arm32_ldr_pc_ip(w2),
                    ) {
                        let got_va = (base_va + pos as u64 + 8)
                            .wrapping_add(imm0)
                            .wrapping_add(imm1)
                            .wrapping_add(imm2);
                        if keep(got_va) {
                            got_to_stub.insert(got_va, (base_va + pos as u64, 12));
                        }
                    }
                    pos += 4;
                }
            }
            Arch::X86_64 => {
                let mut pos = 0usize;
                while pos + 6 <= bytes.len() {
                    if bytes[pos] == 0xFF && bytes[pos + 1] == 0x25 {
                        let disp = read_u32(bytes, pos + 2, true).unwrap_or(0) as i32 as i64;
                        let insn_va = base_va + pos as u64;
                        let got_va = insn_va.wrapping_add(6).wrapping_add_signed(disp);
                        let stub_off =
                            if pos >= 4 && bytes[pos - 4..pos] == [0xF3, 0x0F, 0x1E, 0xFA] {
                                pos - 4
                            } else if pos >= 1 && bytes[pos - 1] == 0xF2 {
                                pos - 1
                            } else {
                                pos
                            };
                        if keep(got_va) {
                            got_to_stub
                                .entry(got_va)
                                .or_insert((base_va + stub_off as u64, 16));
                        }
                        pos += 6;
                        continue;
                    }
                    pos += 1;
                }
            }
            Arch::X86 => {
                let mut pos = 0usize;
                while pos + 6 <= bytes.len() {
                    if bytes[pos] == 0xFF && bytes[pos + 1] == 0x25 {
                        let got_va = read_u32(bytes, pos + 2, true).unwrap_or(0) as u64;
                        let stub_off =
                            if pos >= 4 && bytes[pos - 4..pos] == [0xF3, 0x0F, 0x1E, 0xFB] {
                                pos - 4
                            } else {
                                pos
                            };
                        if keep(got_va) {
                            got_to_stub
                                .entry(got_va)
                                .or_insert((base_va + stub_off as u64, 16));
                        }
                        pos += 6;
                        continue;
                    }
                    pos += 1;
                }
            }
            _ => {}
        }
    }

    /// A4 fallback: no `.plt`/`.plt.sec` section. Build the set of PLT GOT
    /// slots from DT_JMPREL + DT_PLTRELSZ (or, when JMPREL is absent, from
    /// the DT_PLTGOT range: two reserved entries followed by one slot per
    /// PLT reloc) and scan the executable PT_LOAD segments for stubs that
    /// load from one of those slots.
    fn scan_plt_from_load_segments(
        &self,
        data: &[u8],
        pac_plt: bool,
        got_to_stub: &mut HashMap<u64, (u64, u64)>,
    ) {
        let Some(di) = self.dyn_info(data) else {
            return;
        };
        let (jmprel_va, pltrelsz, pltrel_is_rela, pltgot_va) =
            (di.jmprel_va, di.pltrelsz, di.pltrel_is_rela, di.pltgot_va);
        if pltrelsz == 0 {
            return;
        }
        let ent = if self.is_64 {
            if pltrel_is_rela {
                24
            } else {
                16
            }
        } else if pltrel_is_rela {
            12
        } else {
            8
        };
        let mut slots: HashSet<u64> = HashSet::new();
        if jmprel_va != 0 {
            if let Some(rel_bytes) = self.slice_va(data, jmprel_va, pltrelsz) {
                let mut off = 0usize;
                while off + ent <= rel_bytes.len() {
                    let ro = if self.is_64 {
                        read_u64(rel_bytes, off, self.is_le).unwrap_or(0)
                    } else {
                        read_u32(rel_bytes, off, self.is_le).unwrap_or(0) as u64
                    };
                    if ro != 0 {
                        slots.insert(ro);
                    }
                    off += ent;
                }
            }
        }
        if slots.is_empty() && pltgot_va != 0 {
            // .got.plt = [link_map, resolver, slot0, slot1,...]
            let ptr_sz = if self.is_64 { 8u64 } else { 4u64 };
            let n = pltrelsz / ent as u64;
            for i in 0..n {
                slots.insert(pltgot_va + 2 * ptr_sz + i * ptr_sz);
            }
        }
        if slots.is_empty() {
            return;
        }
        for seg in &self.segments {
            if seg.p_type == PT_LOAD && (seg.flags & 1) != 0 && seg.filesz > 0 {
                if let Some(bytes) = slice_range(data, seg.offset, seg.filesz) {
                    self.scan_plt_bytes(
                        bytes,
                        seg.vaddr,
                        pac_plt,
                        false,
                        Some(&slots),
                        got_to_stub,
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn map_plt_relocs(
        &self,
        rel_bytes: &[u8],
        raw_entsize: u64,
        is_rela: bool,
        got_to_stub: &HashMap<u64, (u64, u64)>,
        dynsym_str_bytes: &[u8],
        dynsym_name_offs: &[u32],
        plt_by_va: &mut HashMap<u64, String>,
        plt_syms: &mut Vec<SymbolInfo>,
        plt_owned: &mut Vec<String>,
    ) {
        let entsize = if is_rela {
            if self.is_64 {
                24
            } else {
                12
            }
        } else if self.is_64 {
            16
        } else {
            8
        };
        let stride = usize::try_from(raw_entsize)
            .ok()
            .filter(|&s| s >= entsize)
            .unwrap_or(entsize);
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
                if plt_by_va.contains_key(&stub_va) {
                    continue;
                }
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

    /// VA just past the end of `.text` (or the first executable segment),
    /// used to size the last function in unwind tables that carry no
    /// explicit size.
    fn text_end_va(&self) -> Option<u64> {
        self.text_range()
            .map(|(va, _, len)| va.saturating_add(len as u64))
    }

    /// Base address for DW_EH_PE_textrel values: the vaddr of the PT_LOAD
    /// segment holding `sec_va` (the text segment), falling back to the
    /// first executable segment, then `.text`, then the section itself.
    fn eh_text_base(&self, sec_va: u64) -> u64 {
        for seg in &self.segments {
            if seg.p_type == PT_LOAD
                && (seg.flags & 1) != 0
                && sec_va >= seg.vaddr
                && sec_va < seg.vaddr.saturating_add(seg.memsz.max(seg.filesz))
            {
                return seg.vaddr;
            }
        }
        for seg in &self.segments {
            if seg.p_type == PT_LOAD && (seg.flags & 1) != 0 {
                return seg.vaddr;
            }
        }
        if let Some(sec) = self.section_by_name(".text") {
            if sec.addr != 0 {
                return sec.addr;
            }
        }
        sec_va
    }

    fn collect_unwind_tables(&self, data: &[u8]) -> Vec<UnwindFunc> {
        let mut out = Vec::new();
        let text_end = self.text_end_va();
        if let Some(exidx) = self.section_by_name(".ARM.exidx") {
            if let Some(bytes) = slice_range(data, exidx.offset, exidx.size) {
                let mut items: Vec<u64> = exidx_entry_vas(bytes, exidx.addr, self.is_le)
                    .into_iter()
                    .map(|va| va & !1)
                    .collect();
                items.sort_unstable();
                items.dedup();
                for i in 0..items.len() {
                    let start = items[i];
                    let size = items
                        .get(i + 1)
                        .map(|next| next.saturating_sub(start))
                        .unwrap_or_else(|| {
                            text_end.map(|end| end.saturating_sub(start)).unwrap_or(0)
                        });
                    out.push(UnwindFunc { va: start, size });
                }
            }
        }

        if let Some(eh) = self.section_by_name(".eh_frame") {
            if let Some(bytes) = slice_range(data, eh.offset, eh.size) {
                self.parse_eh_frame(data, eh.addr, bytes, &mut out);
            }
        }
        // `.eh_frame_hdr` complements the main parse, not just a fallback
        // for a totally empty result: FDEs the main parse skipped (a
        // corrupt/truncated record aborts `parse_eh_frame` mid-section)
        // are filled in from the header table. Entries already present
        // keep the main parse's exact FDE size.
        let mut hdr_only = Vec::new();
        self.collect_eh_frame_hdr(data, &mut hdr_only);
        if !hdr_only.is_empty() {
            let known: HashSet<u64> = out.iter().map(|f| f.va).collect();
            out.extend(hdr_only.into_iter().filter(|f| !known.contains(&f.va)));
        }
        out
    }

    fn collect_eh_frame_hdr(&self, data: &[u8], out: &mut Vec<UnwindFunc>) {
        let (hdr_va, hdr_bytes) =
            if let Some(seg) = self.segments.iter().find(|s| s.p_type == PT_GNU_EH_FRAME) {
                let off = self
                    .va_to_offset(seg.vaddr)
                    .or_else(|| usize::try_from(seg.offset).ok());
                let Some(off) = off else {
                    return;
                };
                let len = usize::try_from(seg.filesz.max(seg.memsz))
                    .unwrap_or(0)
                    .min(data.len().saturating_sub(off));
                if len < 8 {
                    return;
                }
                (seg.vaddr, &data[off..off + len])
            } else if let Some(sec) = self.section_by_name(".eh_frame_hdr") {
                let Some(bytes) = slice_range(data, sec.offset, sec.size) else {
                    return;
                };
                (sec.addr, bytes)
            } else {
                return;
            };

        if hdr_bytes.len() < 4 || hdr_bytes[0] != 1 {
            return;
        }
        let eh_ptr_enc = hdr_bytes[1];
        let fde_cnt_enc = hdr_bytes[2];
        let table_enc = hdr_bytes[3];
        if fde_cnt_enc == 0xFF || table_enc == 0xFF {
            return;
        }
        let mut pos = 4usize;
        if eh_ptr_enc != 0xFF {
            let Some((_, adv)) =
                read_eh_raw_enc(hdr_bytes, pos, eh_ptr_enc, self.is_64, self.is_le)
            else {
                return;
            };
            pos += adv;
        }
        let Some((fde_count_raw, adv)) =
            read_eh_raw_enc(hdr_bytes, pos, fde_cnt_enc, self.is_64, self.is_le)
        else {
            return;
        };
        pos += adv;
        if fde_count_raw <= 0 {
            return;
        }

        let elem_sz = eh_enc_size(table_enc, self.is_64);
        let is_leb_table = matches!(table_enc & 0x0F, 0x01 | 0x09);
        if elem_sz == 0 && !is_leb_table {
            return;
        }
        let text_base = self.eh_text_base(hdr_va);
        let deref = |va: u64| self.read_ptr_at_va(data, va);
        // Cap the pair count by what the remaining bytes can hold.
        let count = if is_leb_table {
            usize::try_from(fde_count_raw)
                .unwrap_or(usize::MAX)
                .min(hdr_bytes.len().saturating_sub(pos))
        } else {
            let pair_sz = elem_sz * 2;
            let max_pairs = hdr_bytes.len().saturating_sub(pos) / pair_sz;
            usize::try_from(fde_count_raw)
                .unwrap_or(max_pairs)
                .min(max_pairs)
        };
        let mut vas = Vec::with_capacity(count);
        if is_leb_table {
            // Variable-length table: walk it sequentially instead of by a
            // fixed stride. Only the first value of each pair (the FDE's
            // initial location) is kept; the second (the FDE pointer) is
            // decoded just to advance past it.
            let mut p = pos;
            for _ in 0..count {
                let Some((va, adv)) =
                    read_eh_raw_enc(hdr_bytes, p, table_enc, self.is_64, self.is_le)
                        .and_then(|(raw, adv)| {
                            apply_eh_application(
                                raw,
                                hdr_va + p as u64,
                                hdr_va,
                                text_base,
                                0,
                                table_enc,
                            )
                            .map(|v| (v, adv))
                        })
                        .and_then(|(mut v, adv)| {
                            if table_enc & 0x80 != 0 {
                                v = deref(v)?;
                            }
                            Some((v, adv))
                        })
                else {
                    break;
                };
                if va > 0 {
                    vas.push(if self.arch == Arch::Arm { va & !1 } else { va });
                }
                p += adv;
                let Some((_, adv2)) =
                    read_eh_raw_enc(hdr_bytes, p, table_enc, self.is_64, self.is_le)
                else {
                    break;
                };
                p += adv2;
                if p > hdr_bytes.len() {
                    break;
                }
            }
        } else {
            let pair_sz = elem_sz * 2;
            for i in 0..count {
                let eoff = pos + i * pair_sz;
                if let Some(va) = decode_eh_hdr_val(
                    hdr_bytes, eoff, hdr_va, table_enc, self.is_64, self.is_le, text_base, &deref,
                ) {
                    if va > 0 {
                        vas.push(if self.arch == Arch::Arm { va & !1 } else { va });
                    }
                }
            }
        }
        vas.sort_unstable();
        vas.dedup();
        let text_end = self.text_end_va();
        for i in 0..vas.len() {
            let start = vas[i];
            // No 64 KiB cap: real functions exceed it (max FDE range in
            // libUE4.so is 0x166c4). The last entry runs to the end of
            // .text instead of getting size 0.
            let size = vas
                .get(i + 1)
                .map(|n| n.saturating_sub(start))
                .unwrap_or_else(|| text_end.map(|end| end.saturating_sub(start)).unwrap_or(0));
            out.push(UnwindFunc { va: start, size });
        }
    }

    fn parse_eh_frame(&self, data: &[u8], sec_va: u64, bytes: &[u8], out: &mut Vec<UnwindFunc>) {
        let mut cie_ptr_encs: HashMap<usize, u8> = HashMap::new();
        let text_base = self.eh_text_base(sec_va);
        let deref = |va: u64| self.read_ptr_at_va(data, va);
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
                (
                    read_u64(bytes, pos + 4, self.is_le).unwrap_or(0) as usize,
                    12usize,
                )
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
                if let Some((start_va, fde_size)) = decode_eh_ptr_pair(
                    bytes, field_off, sec_va, ptr_enc, self.is_64, self.is_le, text_base, 0, &deref,
                ) {
                    if start_va > 0 {
                        out.push(UnwindFunc {
                            va: start_va,
                            size: fde_size,
                        });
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

#[inline]
fn field_u16<const N: usize>(ent: &[u8; N], off: usize, is_le: bool) -> u16 {
    let b = [ent[off], ent[off + 1]];
    if is_le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    }
}

#[inline]
fn field_u32<const N: usize>(ent: &[u8; N], off: usize, is_le: bool) -> u32 {
    let b = [ent[off], ent[off + 1], ent[off + 2], ent[off + 3]];
    if is_le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    }
}

#[inline]
fn field_u64<const N: usize>(ent: &[u8; N], off: usize, is_le: bool) -> u64 {
    let b = [
        ent[off],
        ent[off + 1],
        ent[off + 2],
        ent[off + 3],
        ent[off + 4],
        ent[off + 5],
        ent[off + 6],
        ent[off + 7],
    ];
    if is_le {
        u64::from_le_bytes(b)
    } else {
        u64::from_be_bytes(b)
    }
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
    let mut dyn_offs = if is_dynsym {
        Vec::with_capacity(chunk_len)
    } else {
        Vec::new()
    };
    let mut dyn_vals = if is_dynsym {
        Vec::with_capacity(chunk_len)
    } else {
        Vec::new()
    };

    for idx in start_idx..end_idx {
        let base = idx * entsize;
        // One bounds check per entry: callers guarantee base + entsize is
        // inside sym_bytes and entsize covers every field read below, so
        // the fixed-size entry makes the field reads check-free.
        let (st_name, info, shndx, value, size) = if is_64 {
            let Some(ent) = sym_bytes
                .get(base..base + 24)
                .and_then(|s| <&[u8; 24]>::try_from(s).ok())
            else {
                continue;
            };
            (
                field_u32(ent, 0, is_le),
                ent[4],
                field_u16(ent, 6, is_le),
                field_u64(ent, 8, is_le),
                field_u64(ent, 16, is_le),
            )
        } else {
            let Some(ent) = sym_bytes
                .get(base..base + 16)
                .and_then(|s| <&[u8; 16]>::try_from(s).ok())
            else {
                continue;
            };
            (
                field_u32(ent, 0, is_le),
                ent[12],
                field_u16(ent, 14, is_le),
                field_u32(ent, 4, is_le) as u64,
                field_u32(ent, 8, is_le) as u64,
            )
        };

        let slice_off = st_name as usize;
        let tail: &[u8] = str_bytes.get(slice_off..).unwrap_or(&[]);
        let name_len = memchr::memchr(0, tail).unwrap_or(tail.len());
        if is_dynsym {
            dyn_offs.push(st_name);
            let rel_val = if arch == Arch::Arm && (info & 0x0F) == 2 {
                value & !1
            } else {
                value
            };
            dyn_vals.push(if shndx != 0 { rel_val } else { 0 });
        }
        if name_len == 0 {
            continue;
        }
        let raw_b = &tail[..name_len];
        if let Some(mode) = mapping_symbol_mode_bytes(arch, raw_b) {
            if shndx != 0 && value != 0 {
                arm_map.push(ArmMapEntry {
                    va: value & !1,
                    mode,
                    priority: 3,
                });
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

        let norm_va = if arch == Arch::Arm && matches!(sym_type, 2 | 10) && shndx != 0 && value != 0
        {
            let mode = if (value & 1) != 0 {
                ArmMode::Thumb
            } else {
                ArmMode::Arm
            };
            arm_map.push(ArmMapEntry {
                va: value & !1,
                mode,
                priority: 2,
            });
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
    let end = off
        .checked_add(2)
        .ok_or_else(|| "Offset overflow (u16)".to_string())?;
    let b = data
        .get(off..end)
        .ok_or_else(|| "Unexpected EOF (u16)".to_string())?;
    Ok(if is_le {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    })
}

pub fn read_u32(data: &[u8], off: usize, is_le: bool) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| "Offset overflow (u32)".to_string())?;
    let b = data
        .get(off..end)
        .ok_or_else(|| "Unexpected EOF (u32)".to_string())?;
    Ok(if is_le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    })
}

pub fn read_u64(data: &[u8], off: usize, is_le: bool) -> Result<u64, String> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| "Offset overflow (u64)".to_string())?;
    let b = data
        .get(off..end)
        .ok_or_else(|| "Unexpected EOF (u64)".to_string())?;
    Ok(if is_le {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    } else {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    })
}

fn read_sleb128(bytes: &[u8], pos: usize) -> Option<(i64, usize)> {
    read_sleb128_bounded(bytes, pos, bytes.len())
}

fn read_sleb128_bounded(bytes: &[u8], mut pos: usize, end: usize) -> Option<(i64, usize)> {
    let mut val = 0i64;
    let mut shift = 0u32;
    while pos < end {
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

fn looks_like_thumb(data: &[u8], elf: &ElfBinary, va: u64) -> bool {
    let Some(mut pos) = elf.va_to_offset(va) else {
        return false;
    };
    let mut cur = va;
    for _ in 0..24 {
        let Some(slice) = data.get(pos..) else {
            return false;
        };
        if crate::arch::is_prologue_bytes(Arch::Arm, elf.is_le, true, slice) {
            return true;
        }
        let dec = crate::arch::decode_instruction_ex(Arch::Arm, cur, slice, elf.is_le, true);
        if dec.decode_failed || dec.len == 0 {
            return false;
        }
        pos += dec.len as usize;
        cur = cur.saturating_add(dec.len as u64);
    }
    false
}

fn exidx_entry_vas(bytes: &[u8], base_va: u64, is_le: bool) -> Vec<u64> {
    let mut out = Vec::with_capacity(bytes.len() / 8);
    let mut off = 0usize;
    while off + 8 <= bytes.len() {
        let w0 = read_u32(bytes, off, is_le).unwrap_or(0);
        if let Some(va) = decode_prel31(base_va + off as u64, w0) {
            out.push(va);
        }
        off += 8;
    }
    out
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

/// Apply the DW_EH_PE application bits (0x70) to a raw encoded value.
/// `field_va` is the VA of the encoded field itself (pcrel base), `sec_va`
/// the VA of the containing section (datarel base), `text_base` the
/// text-segment base (textrel), `func_base` the enclosing function's
/// address (funcrel; 0 when unknown, e.g. while decoding an FDE's own
/// initial_location, whose value is what funcrel would be relative to).
fn apply_eh_application(
    raw: i64,
    field_va: u64,
    sec_va: u64,
    text_base: u64,
    func_base: u64,
    enc: u8,
) -> Option<u64> {
    match enc & 0x70 {
        0x00 => Some(raw as u64),
        0x10 => Some((field_va as i64).wrapping_add(raw) as u64),
        0x20 => Some((text_base as i64).wrapping_add(raw) as u64),
        0x30 => Some((sec_va as i64).wrapping_add(raw) as u64),
        0x40 => Some((func_base as i64).wrapping_add(raw) as u64),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_eh_ptr_pair(
    bytes: &[u8],
    pos: usize,
    sec_va: u64,
    enc: u8,
    is_64: bool,
    is_le: bool,
    text_base: u64,
    func_base: u64,
    deref: &dyn Fn(u64) -> Option<u64>,
) -> Option<(u64, u64)> {
    let base_va = sec_va + pos as u64;
    let (raw_start, val_size) = read_eh_raw(bytes, pos, enc, is_64, is_le)?;
    let size_pos = pos + val_size;
    // FDE address range always uses absolute encoding width matching lower 4 bits.
    let (range_val, _) = read_eh_raw(bytes, size_pos, enc & 0x0F, is_64, is_le)?;
    let mut start_va = apply_eh_application(raw_start, base_va, sec_va, text_base, func_base, enc)?;
    // DW_EH_PE_indirect (0x80): the computed value is a pointer to the
    // real value. That cannot be resolved from section bytes alone;
    // here the whole file is reachable through `deref`.
    if enc & 0x80 != 0 {
        start_va = deref(start_va)?;
    }
    Some((start_va, range_val.max(0) as u64))
}

fn read_eh_raw(
    bytes: &[u8],
    pos: usize,
    enc: u8,
    is_64: bool,
    is_le: bool,
) -> Option<(i64, usize)> {
    read_eh_raw_enc(bytes, pos, enc, is_64, is_le)
}

fn eh_enc_size(enc: u8, is_64: bool) -> usize {
    match enc & 0x0F {
        0x00 => {
            if is_64 {
                8
            } else {
                4
            }
        }
        0x02 | 0x0A => 2,
        0x03 | 0x0B => 4,
        0x04 | 0x0C => 8,
        _ => 0,
    }
}

fn read_eh_raw_enc(
    bytes: &[u8],
    pos: usize,
    enc: u8,
    is_64: bool,
    is_le: bool,
) -> Option<(i64, usize)> {
    let fmt = enc & 0x0F;
    let actual = if fmt == 0x00 {
        if is_64 {
            0x0C
        } else {
            0x0B
        }
    } else {
        fmt
    };
    match actual {
        0x01 => {
            let (v, next) = read_uleb128(bytes, pos, bytes.len())?;
            Some((v as i64, next - pos))
        }
        0x09 => {
            let (v, next) = read_sleb128(bytes, pos)?;
            Some((v, next - pos))
        }
        0x02 | 0x0A => Some((read_u16(bytes, pos, is_le).ok()? as i16 as i64, 2)),
        0x03 => Some((read_u32(bytes, pos, is_le).ok()? as i64, 4)),
        0x0B => Some((read_u32(bytes, pos, is_le).ok()? as i32 as i64, 4)),
        0x04 | 0x0C => Some((read_u64(bytes, pos, is_le).ok()? as i64, 8)),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_eh_hdr_val(
    bytes: &[u8],
    pos: usize,
    hdr_va: u64,
    enc: u8,
    is_64: bool,
    is_le: bool,
    text_base: u64,
    deref: &dyn Fn(u64) -> Option<u64>,
) -> Option<u64> {
    let (raw, _) = read_eh_raw_enc(bytes, pos, enc, is_64, is_le)?;
    let mut v = apply_eh_application(raw, hdr_va + pos as u64, hdr_va, text_base, 0, enc)?;
    if enc & 0x80 != 0 {
        v = deref(v)?;
    }
    Some(v)
}

#[inline]
fn is_got_import_reloc(arch: Arch, r_type: u32) -> bool {
    match arch {
        Arch::AArch64 => matches!(r_type, 257 | 1025 | 1026),
        Arch::Arm => matches!(r_type, 2 | 21 | 22),
        Arch::X86_64 => matches!(r_type, 1 | 6 | 7),
        Arch::X86 => matches!(r_type, 1 | 6 | 7),
        Arch::RiscV32 | Arch::RiscV64 => matches!(r_type, 1 | 2 | 5),
        Arch::Ppc32 | Arch::Ppc64 => matches!(r_type, 1 | 20 | 21 | 38),
        _ => false,
    }
}

fn va_to_off_segments(
    segments: &[SegmentInfo],
    sections: &[SectionInfo],
    file_len: usize,
    va: u64,
) -> Option<usize> {
    for seg in segments {
        if seg.p_type == PT_LOAD && va >= seg.vaddr {
            let delta = va - seg.vaddr;
            if delta < seg.filesz {
                let idx = usize::try_from(seg.offset.checked_add(delta)?).ok()?;
                if idx < file_len {
                    return Some(idx);
                }
            }
        }
    }
    for sec in sections {
        if sec.sh_type != 8
            && sec.addr > 0
            && va >= sec.addr
            && va < sec.addr.saturating_add(sec.size)
        {
            let idx = usize::try_from(sec.offset.checked_add(va - sec.addr)?).ok()?;
            if idx < file_len {
                return Some(idx);
            }
        }
    }
    None
}

fn parse_dynamic_segment(
    data: &[u8],
    segments: &[SegmentInfo],
    is_64: bool,
    is_le: bool,
) -> Option<DynamicInfo> {
    let seg = segments.iter().find(|s| s.p_type == PT_DYNAMIC)?;
    let start = usize::try_from(seg.offset).ok()?;
    let bytes = slice_range(data, start as u64, seg.filesz)?;
    let step = if is_64 { 16usize } else { 8usize };
    let mut di = DynamicInfo::default();
    let max_entries = (bytes.len() / step).min(512);
    for i in 0..max_entries {
        let off = i * step;
        let (tag, val) = if is_64 {
            (
                read_u64(bytes, off, is_le).unwrap_or(0),
                read_u64(bytes, off + 8, is_le).unwrap_or(0),
            )
        } else {
            (
                read_u32(bytes, off, is_le).unwrap_or(0) as u64,
                read_u32(bytes, off + 4, is_le).unwrap_or(0) as u64,
            )
        };
        match tag {
            0 => break,                              // DT_NULL
            2 => di.pltrelsz = val,                  // DT_PLTRELSZ
            3 => di.pltgot_va = val,                 // DT_PLTGOT
            4 => di.hash_va = val,                   // DT_HASH
            5 => di.strtab_va = val,                 // DT_STRTAB
            6 => di.symtab_va = val,                 // DT_SYMTAB
            7 => di.rela_va = val,                   // DT_RELA
            8 => di.relasz = val,                    // DT_RELASZ
            9 => di.relaent = val,                   // DT_RELAENT
            10 => di.strsz = val,                    // DT_STRSZ
            11 => di.syment = val,                   // DT_SYMENT
            12 => di.init_va = val,                  // DT_INIT
            17 => di.rel_va = val,                   // DT_REL
            18 => di.relsz = val,                    // DT_RELSZ
            19 => di.relent = val,                   // DT_RELENT
            20 => di.pltrel_is_rela = val == 7,      // DT_PLTREL (7 == DT_RELA)
            23 => di.jmprel_va = val,                // DT_JMPREL
            25 => di.init_array_va = val,            // DT_INIT_ARRAY
            27 => di.init_arraysz = val,             // DT_INIT_ARRAYSZ
            35 => di.relrsz = val,                   // DT_RELRSZ
            36 => di.relr_va = val,                  // DT_RELR
            0x6FFF_FEF5 => di.gnu_hash_va = val,     // DT_GNU_HASH
            0x7000_0003 => di.pac_plt = val != 0,    // DT_AARCH64_PAC_PLT
            0x6000_000F => di.android_rel_va = val,  // DT_ANDROID_REL
            0x6000_0010 => di.android_relsz = val,   // DT_ANDROID_RELSZ
            0x6000_0011 => di.android_rela_va = val, // DT_ANDROID_RELA
            0x6000_0012 => di.android_relasz = val,  // DT_ANDROID_RELASZ
            _ => {}
        }
    }
    Some(di)
}

#[allow(clippy::too_many_arguments)]
fn estimate_dynsym_count(
    data: &[u8],
    segments: &[SegmentInfo],
    sections: &[SectionInfo],
    di: &DynamicInfo,
    sym_off: usize,
    str_off: usize,
    entsize: usize,
    is_64: bool,
    is_le: bool,
) -> usize {
    if di.hash_va != 0 {
        if let Some(hoff) = va_to_off_segments(segments, sections, data.len(), di.hash_va) {
            if let Ok(nchain) = read_u32(data, hoff + 4, is_le) {
                let n = (nchain as usize).min(data.len().saturating_sub(sym_off) / entsize);
                if n > 0 {
                    return n;
                }
            }
        }
    }
    if di.gnu_hash_va != 0 {
        if let Some(goff) = va_to_off_segments(segments, sections, data.len(), di.gnu_hash_va) {
            if let (Ok(nbuckets), Ok(symoffset), Ok(bloom_size)) = (
                read_u32(data, goff, is_le),
                read_u32(data, goff + 4, is_le),
                read_u32(data, goff + 8, is_le),
            ) {
                let word_sz = if is_64 { 8usize } else { 4usize };
                let buckets_off = goff
                    .saturating_add(16)
                    .saturating_add((bloom_size as usize).saturating_mul(word_sz));
                let chains_off = buckets_off.saturating_add((nbuckets as usize).saturating_mul(4));
                let mut max_idx = symoffset;
                for i in 0..(nbuckets as usize).min(262_144) {
                    let b = read_u32(data, buckets_off + i * 4, is_le).unwrap_or(0);
                    if b > max_idx {
                        max_idx = b;
                    }
                }
                if max_idx >= symoffset && chains_off < data.len() {
                    let mut idx = max_idx;
                    while idx >= symoffset {
                        let c_off = chains_off
                            .saturating_add(((idx - symoffset) as usize).saturating_mul(4));
                        if c_off + 4 > data.len() {
                            break;
                        }
                        let w = read_u32(data, c_off, is_le).unwrap_or(1);
                        idx = idx.saturating_add(1);
                        if (w & 1) != 0 {
                            break;
                        }
                    }
                    let n = (idx as usize).min(data.len().saturating_sub(sym_off) / entsize);
                    if n > 0 {
                        return n;
                    }
                }
            }
        }
    }
    if str_off > sym_off {
        return ((str_off - sym_off) / entsize).min(250_000);
    }
    0
}

fn collect_init_functions(
    data: &[u8],
    segments: &[SegmentInfo],
    sections: &[SectionInfo],
    dyn_info: Option<&DynamicInfo>,
    arch: Arch,
    is_64: bool,
    is_le: bool,
) -> Vec<u64> {
    let mut out = Vec::new();
    let push_va = |v: u64, dst: &mut Vec<u64>| {
        if v == 0 || v == u64::MAX || (!is_64 && v == u32::MAX as u64) {
            return;
        }
        let norm = if arch == Arch::Arm { v & !1 } else { v };
        if va_to_off_segments(segments, sections, data.len(), norm).is_some() {
            dst.push(norm);
        }
    };

    if let Some(init_sec) = sections.iter().find(|s| s.name == ".init" && s.addr != 0) {
        push_va(init_sec.addr, &mut out);
    } else if let Some(di) = dyn_info {
        if di.init_va != 0 {
            push_va(di.init_va, &mut out);
        }
    }

    let ptr_sz = if is_64 { 8usize } else { 4usize };
    let mut saw_sec_array = false;
    for sec in sections {
        if sec.name == ".init_array"
            || sec.name == ".preinit_array"
            || sec.sh_type == 14
            || sec.sh_type == 16
        {
            saw_sec_array = true;
            if let Some(bytes) = slice_range(data, sec.offset, sec.size) {
                for off in (0..bytes.len().saturating_sub(ptr_sz - 1))
                    .step_by(ptr_sz)
                    .take(4096)
                {
                    let v = if is_64 {
                        read_u64(bytes, off, is_le).unwrap_or(0)
                    } else {
                        read_u32(bytes, off, is_le).unwrap_or(0) as u64
                    };
                    push_va(v, &mut out);
                }
            }
        }
    }
    if !saw_sec_array {
        if let Some(di) = dyn_info {
            if di.init_array_va != 0 && di.init_arraysz > 0 {
                if let Some(off) =
                    va_to_off_segments(segments, sections, data.len(), di.init_array_va)
                {
                    let len = usize::try_from(di.init_arraysz)
                        .unwrap_or(0)
                        .min(data.len().saturating_sub(off));
                    let bytes = &data[off..off + len];
                    for p in (0..bytes.len().saturating_sub(ptr_sz - 1))
                        .step_by(ptr_sz)
                        .take(4096)
                    {
                        let v = if is_64 {
                            read_u64(bytes, p, is_le).unwrap_or(0)
                        } else {
                            read_u32(bytes, p, is_le).unwrap_or(0) as u64
                        };
                        push_va(v, &mut out);
                    }
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn skip_eh_value(bytes: &[u8], pos: usize, end: usize, enc: u8) -> Option<usize> {
    let sz = match enc & 0x0F {
        // Variable-length encodings: scan to the terminator byte.
        0x01 => return read_uleb128(bytes, pos, end).map(|(_, p)| p),
        0x09 => return read_sleb128_bounded(bytes, pos, end).map(|(_, p)| p),
        0x02 | 0x0A => 2,
        0x03 | 0x0B => 4,
        0x04 | 0x0C => 8,
        _ => return None,
    };
    let next = pos.checked_add(sz)?;
    if next <= end {
        Some(next)
    } else {
        None
    }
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
}
