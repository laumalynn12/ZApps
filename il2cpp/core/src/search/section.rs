//! Registration search.
//!
//! Data-section bytes are read once per scan and inspected as slices,
//! which is much faster on 100MB+ libs.

use crate::binary::engine::Engine;
use crate::bmh;
use crate::model::registration::{read_code_registration, size_code_registration};
use anyhow::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchSectionType {
    Exec,
    Data,
    Bss,
}

#[derive(Debug, Clone)]
pub struct SearchSection {
    pub offset: u64,
    pub offset_end: u64,
    pub address: u64,
    pub address_end: u64,
}

pub struct SectionHelper {
    pub exec: Vec<SearchSection>,
    pub data: Vec<SearchSection>,
    pub bss: Vec<SearchSection>,
    pub method_count: i32,
    pub type_definitions_count: i32,
    pub metadata_usages_count: i64,
    pub image_count: i32,
    pub pointer_in_exec: bool,
}

const FEATURE_BYTES: &[u8] = b"mscorlib.dll\0";

impl SectionHelper {
    pub fn new(
        method_count: i32,
        type_definitions_count: i32,
        metadata_usages_count: i64,
        image_count: i32,
    ) -> SectionHelper {
        SectionHelper {
            exec: Vec::new(),
            data: Vec::new(),
            bss: Vec::new(),
            method_count,
            type_definitions_count,
            metadata_usages_count,
            image_count,
            pointer_in_exec: false,
        }
    }

    pub fn set_section(&mut self, ty: SearchSectionType, secs: Vec<SearchSection>) {
        match ty {
            SearchSectionType::Exec => self.exec = secs,
            SearchSectionType::Data => self.data = secs,
            SearchSectionType::Bss => self.bss = secs,
        }
    }

    fn section_bytes<'a>(e: &'a Engine, sec: &SearchSection) -> &'a [u8] {
        let start = sec.offset as usize;
        let end = (sec.offset_end as usize).min(e.data.len());
        if start >= end {
            return &[];
        }
        &e.data[start..end]
    }

    fn read_uptr_slice(bytes: &[u8], off: usize, is32: bool) -> u64 {
        if is32 {
            if off + 4 <= bytes.len() {
                u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as u64
            } else {
                0
            }
        } else if off + 8 <= bytes.len() {
            u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
        } else {
            0
        }
    }
    fn read_iptr_slice(bytes: &[u8], off: usize, is32: bool) -> i64 {
        if is32 {
            if off + 4 <= bytes.len() {
                i32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as i64
            } else {
                0
            }
        } else if off + 8 <= bytes.len() {
            i64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
        } else {
            0
        }
    }

    pub fn find_code_registration(&mut self, e: &Engine) -> u64 {
        if e.version >= 24.2 {
            let mut code_registration;
            if e.kind.is_elf() {
                code_registration = self.find_code_registration_exec(e);
                if code_registration == 0 {
                    code_registration = self.find_code_registration_data(e);
                } else {
                    self.pointer_in_exec = true;
                }
            } else {
                code_registration = self.find_code_registration_data(e);
                if code_registration == 0 {
                    code_registration = self.find_code_registration_exec(e);
                    self.pointer_in_exec = true;
                }
            }
            if code_registration == 0 {
                // Binaries whose assembly-name strings are stripped or
                // obfuscated (observed: an EA v27 build with no ".dll"
                // strings at all in the file) have no "mscorlib.dll"
                // anchor for the 2019 search above. Fall back to the
                // registration struct itself (see
                // find_code_registration_structural).
                code_registration = self.find_code_registration_structural(e);
            }
            code_registration
        } else {
            self.find_code_registration_old(e)
        }
    }

    /// Structural fallback for [`Self::find_code_registration`], used
    /// only when the "mscorlib.dll"-anchored 2019 search finds nothing.
    ///
    /// Il2CppCodeRegistration always ends with the pair
    /// `[codeGenModulesCount, codeGenModules]`, and the count equals
    /// imageCount. The modules array it points at is validated
    /// strictly: imageCount pointers into data, each a CodeGenModule
    /// whose methodPointerCounts sum to exactly methodCount. The
    /// struct start is derived from the layout size for the current
    /// version — and, for versions `Init()` promotes (27.0 -> 27.1,
    /// 24.4 -> 24.5, 24.2 -> 24.3), the promoted layout too — and
    /// the candidate is validated field-by-field before it is
    /// accepted. No addresses are hardcoded.
    fn find_code_registration_structural(&self, e: &Engine) -> u64 {
        if self.image_count <= 0 || self.method_count <= 0 {
            return 0;
        }
        let ps = e.pointer_size() as usize;
        for section in &self.data {
            let bytes = Self::section_bytes(e, section);
            let mut off = 0usize;
            while off + ps * 2 <= bytes.len() {
                if Self::read_iptr_slice(&bytes, off, e.is32) == self.image_count as i64 {
                    let modules_ptr = Self::read_uptr_slice(&bytes, off + ps, e.is32);
                    if modules_ptr != 0 {
                        let pair_va = section.address + off as u64;
                        if let Some(start) = self.try_structural_at(e, pair_va, modules_ptr) {
                            return start;
                        }
                    }
                }
                off += ps;
            }
        }
        0
    }

    fn try_structural_at(&self, e: &Engine, pair_va: u64, modules_ptr: u64) -> Option<u64> {
        // The modules array must hold imageCount data pointers to
        // CodeGenModules whose methodPointerCounts sum to exactly
        // methodCount (a Unity invariant, verified on the v29
        // control: every module's count equals its image's method
        // count).
        let modules = e
            .map_vatr_u64_array(modules_ptr, self.image_count as u64)
            .ok()?;
        if modules.len() != self.image_count as usize {
            return None;
        }
        let mut sum: i64 = 0;
        for m in &modules {
            if !self
                .data
                .iter()
                .any(|s| *m >= s.address && *m < s.address_end)
            {
                return None;
            }
            let count = e.map_vatr_read(*m + 8, |c| c.read_iptr()).ok()?;
            if count < 0 || count > self.method_count as i64 {
                return None;
            }
            sum += count;
        }
        if sum != self.method_count as i64 {
            return None;
        }
        let ps = e.pointer_size();
        let mut versions = vec![e.version];
        let promoted = match e.version {
            27.0 => Some(27.1),
            24.4 => Some(24.5),
            24.2 => Some(24.3),
            _ => None,
        };
        if let Some(p) = promoted {
            versions.push(p);
        }
        for v in versions {
            let total_slots = size_code_registration(v, e.is32) / ps;
            if total_slots < 2 {
                continue;
            }
            let start = pair_va.wrapping_sub((total_slots - 2) * ps);
            if self.validate_code_registration_at(e, start, modules_ptr, v) {
                return Some(start);
            }
        }
        None
    }

    fn validate_code_registration_at(
        &self,
        e: &Engine,
        start: u64,
        modules_ptr: u64,
        version: f64,
    ) -> bool {
        let pcr = match e.map_vatr_read(start, |c| read_code_registration(c, version)) {
            Ok(p) => p,
            Err(_) => return false,
        };
        if pcr.code_gen_modules_count != self.image_count as u64
            || pcr.code_gen_modules != modules_ptr
        {
            return false;
        }
        // Invoker pointers are the core method table: a real array of
        // code addresses, no larger than the method count.
        if pcr.invoker_pointers_count == 0
            || pcr.invoker_pointers_count > 0x50000
            || pcr.invoker_pointers_count > self.method_count as u64
        {
            return false;
        }
        if !self.array_all_in_exec(e, pcr.invoker_pointers, pcr.invoker_pointers_count) {
            return false;
        }
        if pcr.generic_method_pointers_count > self.method_count as u64 {
            return false;
        }
        if pcr.generic_method_pointers_count > 0
            && !self.array_all_in_exec(
                e,
                pcr.generic_method_pointers,
                pcr.generic_method_pointers_count,
            )
        {
            return false;
        }
        if pcr.reverse_pinvoke_wrapper_count > 100_000 {
            return false;
        }
        if pcr.reverse_pinvoke_wrapper_count > 0
            && !self.array_all_in_exec(
                e,
                pcr.reverse_pinvoke_wrappers,
                pcr.reverse_pinvoke_wrapper_count,
            )
        {
            return false;
        }
        if pcr.unresolved_virtual_call_count > 100_000 {
            return false;
        }
        if pcr.unresolved_virtual_call_count > 0
            && !self.array_all_in_exec(
                e,
                pcr.unresolved_virtual_call_pointers,
                pcr.unresolved_virtual_call_count,
            )
        {
            return false;
        }
        if pcr.interop_data_count > 100_000 || pcr.windows_runtime_factory_count > 100_000 {
            return false;
        }
        true
    }

    fn array_all_in_exec(&self, e: &Engine, addr: u64, count: u64) -> bool {
        match e.map_vatr_u64_array(addr, count) {
            Ok(ptrs) => ptrs.iter().all(|x| {
                self.exec
                    .iter()
                    .any(|y| *x >= y.address && *x <= y.address_end)
            }),
            Err(_) => false,
        }
    }

    pub fn find_metadata_registration(&mut self, e: &Engine) -> u64 {
        if e.version < 19.0 {
            return 0;
        }
        if e.version >= 27.0 {
            self.find_metadata_registration_v21(e)
        } else {
            self.find_metadata_registration_old(e)
        }
    }

    fn find_code_registration_old(&self, e: &Engine) -> u64 {
        let ps = e.pointer_size() as usize;
        for section in &self.data {
            let bytes = Self::section_bytes(e, section);
            let mut off = 0usize;
            while off + ps <= bytes.len() {
                if Self::read_iptr_slice(&bytes, off, e.is32) == self.method_count as i64 {
                    if let Ok(Some(p)) = self.try_old_code(e, section, &bytes, off) {
                        return p;
                    }
                }
                off += ps;
            }
        }
        0
    }

    fn try_old_code(
        &self,
        e: &Engine,
        section: &SearchSection,
        bytes: &[u8],
        off: usize,
    ) -> Result<Option<u64>> {
        let ps = e.pointer_size() as usize;
        let ptr_val = Self::read_uptr_slice(bytes, off + ps, e.is32);
        // From here on `pointer` is a FILE OFFSET, and the array is read
        // at that offset directly. It must NOT be passed through
        // map_vatr_* again: that would treat the file offset as a VA and
        // read the array from a wrong location (delta = the segment's
        // vaddr - p_offset). On binaries whose pointers only exist as
        // RELATIVE relocation addends (e.g. metadata v39) the wrongly-read
        // array fails validation and the registration is missed entirely.
        let pointer = e.map_vatr(ptr_val)?;
        if !self.check_pointer_range_data_ra(pointer) {
            return Ok(None);
        }
        let pointers = e.read_array_at(pointer, self.method_count as u64, |c| c.read_uptr())?;
        if self.check_pointer_range_exec_va(&pointers) {
            let addr = section.offset + off as u64;
            return Ok(Some(addr - section.offset + section.address));
        }
        Ok(None)
    }

    fn find_metadata_registration_old(&self, e: &Engine) -> u64 {
        let ps = e.pointer_size() as usize;
        for section in &self.data {
            let bytes = Self::section_bytes(e, section);
            let end = bytes.len().saturating_sub(ps);
            let mut off = 0usize;
            while off < end {
                if Self::read_iptr_slice(&bytes, off, e.is32) == self.type_definitions_count as i64
                {
                    let addr = section.offset + off as u64;
                    let ptr_val = Self::read_uptr_slice(&bytes, off + ps * 3, e.is32);
                    if let Ok(pointer) = e.map_vatr(ptr_val) {
                        if self.check_pointer_range_data_ra(pointer) {
                            // `pointer` is already a file offset (see
                            // try_old_code): read the array at it directly,
                            // do not map it a second time.
                            if let Ok(pointers) = e.read_array_at(
                                pointer,
                                self.metadata_usages_count.max(0) as u64,
                                |c| c.read_uptr(),
                            ) {
                                if self.check_pointer_range_bss_va(&pointers) {
                                    return addr
                                        .wrapping_sub(ps as u64 * 12)
                                        .wrapping_sub(section.offset)
                                        .wrapping_add(section.address);
                                }
                            }
                        }
                    }
                }
                off += ps;
            }
        }
        0
    }

    fn find_metadata_registration_v21(&self, e: &Engine) -> u64 {
        let ps = e.pointer_size() as usize;
        for section in &self.data {
            let bytes = Self::section_bytes(e, section);
            let end = bytes.len().saturating_sub(ps);
            let mut off = 0usize;
            while off < end {
                if Self::read_iptr_slice(&bytes, off, e.is32) == self.type_definitions_count as i64
                {
                    let addr = section.offset + off as u64;
                    if Self::read_iptr_slice(&bytes, off + ps * 2, e.is32)
                        == self.type_definitions_count as i64
                    {
                        // The pointer sits at addr+3*ps.
                        let ptr_val = Self::read_uptr_slice(&bytes, off + ps * 3, e.is32);
                        if let Ok(pointer) = e.map_vatr(ptr_val) {
                            if self.check_pointer_range_data_ra(pointer) {
                                // `pointer` is already a file offset (see
                                // try_old_code): read the array at it
                                // directly, do not map it a second time.
                                if let Ok(pointers) = e.read_array_at(
                                    pointer,
                                    self.type_definitions_count as u64,
                                    |c| c.read_uptr(),
                                ) {
                                    // The validated array
                                    // (typeDefinitionsSizes) is a table
                                    // of pointers into .rodata in some
                                    // binaries (observed: v29, and a v27
                                    // build with obfuscated strings), so
                                    // requiring it to live in the data
                                    // segment rejects genuine
                                    // registrations whenever
                                    // CodeRegistration was not found via
                                    // the exec search. Accept pointers
                                    // into either segment of the image.
                                    let flag = self.check_pointer_range_data_va(&pointers)
                                        || self.check_pointer_range_exec_va(&pointers);
                                    if flag {
                                        let slot = if e.version >= 108.0 { 6u64 } else { 10u64 };
                                        return addr
                                            .wrapping_sub(ps as u64 * slot)
                                            .wrapping_sub(section.offset)
                                            .wrapping_add(section.address);
                                    }
                                }
                            }
                        }
                    }
                }
                off += ps;
            }
        }
        0
    }

    fn check_pointer_range_data_ra(&self, pointer: u64) -> bool {
        self.data
            .iter()
            .any(|x| pointer >= x.offset && pointer <= x.offset_end)
    }
    fn check_pointer_range_exec_va(&self, pointers: &[u64]) -> bool {
        pointers.iter().all(|x| {
            self.exec
                .iter()
                .any(|y| *x >= y.address && *x <= y.address_end)
        })
    }
    fn check_pointer_range_data_va(&self, pointers: &[u64]) -> bool {
        pointers.iter().all(|x| {
            self.data
                .iter()
                .any(|y| *x >= y.address && *x <= y.address_end)
        })
    }
    fn check_pointer_range_bss_va(&self, pointers: &[u64]) -> bool {
        pointers.iter().all(|x| {
            self.bss
                .iter()
                .any(|y| *x >= y.address && *x <= y.address_end)
        })
    }

    fn find_code_registration_data(&self, e: &Engine) -> u64 {
        self.find_code_registration_2019(e, &self.data)
    }
    fn find_code_registration_exec(&self, e: &Engine) -> u64 {
        self.find_code_registration_2019(e, &self.exec)
    }

    fn find_code_registration_2019(&self, e: &Engine, secs: &[SearchSection]) -> u64 {
        let ps = e.pointer_size();
        for sec in secs {
            let buff = Self::section_bytes(e, sec);
            for index in bmh::search_bytes(&buff, FEATURE_BYTES) {
                let dllva = index as u64 + sec.address;
                for refva in self.find_reference(e, dllva) {
                    for refva2 in self.find_reference(e, refva) {
                        // One scan collects the references to every
                        // `refva2 - i * ps`; they are then visited in the
                        // same order as one scan per `i` would be.
                        let by_index = self.find_reference_series(e, refva2);
                        if e.version >= 27.0 {
                            for i in (0..self.image_count).rev() {
                                for &refva3 in &by_index[i as usize] {
                                    if let Ok(v) =
                                        e.map_vatr_read(refva3.wrapping_sub(ps), |c| c.read_iptr())
                                    {
                                        if v == self.image_count as i64 {
                                            if e.version >= 35.0 {
                                                return refva3.wrapping_sub(ps * 16);
                                            } else if e.version >= 29.0 {
                                                return refva3.wrapping_sub(ps * 14);
                                            }
                                            return refva3.wrapping_sub(ps * 13);
                                        }
                                    }
                                }
                            }
                        } else {
                            for hits in &by_index {
                                if let Some(&refva3) = hits.first() {
                                    return refva3.wrapping_sub(ps * 13);
                                }
                            }
                        }
                    }
                }
            }
        }
        0
    }

    fn find_reference(&self, e: &Engine, addr: u64) -> Vec<u64> {
        let ps = e.pointer_size() as usize;
        let mut out = Vec::new();
        for sec in &self.data {
            let bytes = Self::section_bytes(e, sec);
            let end = bytes.len().saturating_sub(ps);
            let mut off = 0usize;
            while off < end {
                if Self::read_uptr_slice(bytes, off, e.is32) == addr {
                    out.push(sec.address + off as u64);
                }
                off += ps;
            }
        }
        out
    }

    /// For each `i` in `0..image_count`, the addresses (in scan order) of
    /// the pointer slots holding `base - i * pointer_size`. Same result
    /// as calling [`Self::find_reference`] once per `i`, in one scan.
    fn find_reference_series(&self, e: &Engine, base: u64) -> Vec<Vec<u64>> {
        let ps = e.pointer_size();
        let count = self.image_count.max(0) as u64;
        let mut out: Vec<Vec<u64>> = vec![Vec::new(); count as usize];
        let span = count.wrapping_mul(ps);
        let step = ps as usize;
        for sec in &self.data {
            let bytes = Self::section_bytes(e, sec);
            let end = bytes.len().saturating_sub(step);
            let mut off = 0usize;
            while off < end {
                // slot == base - i * ps  <=>  base - slot == i * ps (mod 2^64)
                let delta = base.wrapping_sub(Self::read_uptr_slice(bytes, off, e.is32));
                if delta < span && delta % ps == 0 {
                    out[(delta / ps) as usize].push(sec.address + off as u64);
                }
                off += step;
            }
        }
        out
    }
}
