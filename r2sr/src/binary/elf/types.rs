use super::*;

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

    pub fn entries(&self) -> &[(u64, u64)] {
        &self.entries
    }

    pub fn got_imports(&self) -> &[(u64, u32)] {
        &self.got_imports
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
    pub(super) dynsym_vals: Vec<u64>,
    pub(super) dynsym_name_offs: Vec<u32>,
    pub(super) dynsym_str_off: usize,
    pub(super) dynsym_str_len: usize,
    pub(super) dyn_info: OnceLock<Option<DynamicInfo>>,
    pub(super) relocs: OnceLock<RelocTable>,
    pub(super) unwinds: OnceLock<Vec<UnwindFunc>>,
    pub(super) init_funcs: OnceLock<Vec<u64>>,
    /// Demangled class name -> vtable VA (`AMan` -> `_ZTV4AMan`), built
    /// once from the `_ZTV*` symbols.
    pub(super) vtable_by_class: OnceLock<HashMap<String, u64>>,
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
