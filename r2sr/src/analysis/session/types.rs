use super::*;

pub struct AnalysisSession {
    pub mmap: Mmap,
    pub file_size: u64,
    pub elf: ElfBinary,
    /// Filesystem path when opened by name (fd-opened sessions have
    /// none); used to locate split-DWARF `.dwo` siblings.
    pub source_path: Option<String>,
    pub strings: Vec<StringEntry>,
    pub(super) functions: RwLock<Arc<Vec<FunctionEntry>>>,
    // Lazily built on first use: the index is a pure cache over
    // `elf.symbols` (only `lookup_symbol_raw` /
    // `lookup_symbol_aliases` read it), and building it in open() costs
    // ~15 ms of CPU against the <100 ms open budget.
    pub(super) symbol_va_index: OnceLock<Vec<(u64, u32)>>,
    // Lazily parsed on first DWARF query (absent on stripped binaries, then cheap).
    pub(super) dwarf: OnceLock<DwarfInfo>,
    pub(super) is_enriched: AtomicBool,
    pub(super) enrich_started: AtomicBool,
    pub(super) cfg_cache: Mutex<VecDeque<(u64, Arc<FunctionCfg>)>>,
    pub(super) decomp_cache: Mutex<VecDeque<(DecompCacheKey, String)>>,
    pub(super) export_cancel: AtomicBool,
    pub(super) export_progress: AtomicUsize,
    /// Shared cancel flag for `decompile_function`. The
    /// previous code created a throwaway `AtomicBool` per call that no
    /// caller could ever set, so the only guard was the 1500 ms default
    /// timeout in `DecompOpts`. One decompile at a time is assumed (as with
    /// `export_cancel`); `cancel_decompile()` sets this flag.
    pub(super) decomp_cancel: AtomicBool,
}

