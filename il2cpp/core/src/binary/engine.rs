//! Il2Cpp binary engine.
//!
//! One `Engine` owns the (mutable — relocations write into it) lib bytes and
//! a `Kind` holding the parsed format-specific headers/sections. The cursor
//! position lives in a Cell so executor/output code can read through `&Engine`.

use super::{
    elf::{Elf32Phdr, Elf32State, Elf64State, DT_PLTGOT, DT_STRTAB, EM_ARM, PF_X, PT_LOAD},
    macho::{Macho64State, MachoState},
    nso::{NsoSegmentHeader, NsoState},
    pe::PeState,
    wasm::WasmState,
};
use crate::binary::arm::*;
use crate::bmh;
use crate::cursor::Cursor;
use crate::metadata::{tables::*, Metadata};
use crate::model::{registration::*, types::*};
use crate::search::section::{SearchSection, SearchSectionType, SectionHelper};
use anyhow::{anyhow, Result};
use std::cell::Cell;
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub enum Kind {
    Elf32(Elf32State),
    Elf64(Elf64State),
    Macho(MachoState),
    Macho64(Macho64State),
    Pe(PeState),
    Nso(NsoState),
    Wasm(WasmState),
}

impl Kind {
    pub fn is_elf(&self) -> bool {
        matches!(self, Kind::Elf32(_) | Kind::Elf64(_))
    }
    pub fn is_wasm(&self) -> bool {
        matches!(self, Kind::Wasm(_))
    }
}

pub struct Engine {
    pub data: Vec<u8>,
    pub pos: Cell<u64>,
    pub is32: bool,
    pub version: f64,
    pub image_base: u64,
    pub is_dumped: bool,
    pub kind: Kind,
    pub metadata_usages_count: i64,
    pub p_metadata_registration: Option<Il2CppMetadataRegistration>,
    pub p_code_registration: Option<Il2CppCodeRegistration>,
    pub method_pointers: Vec<u64>,
    pub generic_method_pointers: Vec<u64>,
    pub invoker_pointers: Vec<u64>,
    pub custom_attribute_generators: Vec<u64>,
    pub reverse_pinvoke_wrappers: Vec<u64>,
    pub unresolved_virtual_call_pointers: Vec<u64>,
    pub field_offsets: Vec<u64>,
    pub field_offsets_are_pointers: bool,
    pub types: Vec<Il2CppType>,
    pub type_ptrs: Vec<u64>,
    /// `type_ptrs` value -> index of its first occurrence.
    pub type_ptr_index: HashMap<u64, usize>,
    pub metadata_usages: Vec<u64>,
    pub generic_inst_pointers: Vec<u64>,
    pub generic_insts: Vec<Il2CppGenericInst>,
    pub generic_method_table: Vec<Il2CppGenericMethodFunctionsDefinitions>,
    pub method_specs: Vec<Il2CppMethodSpec>,
    pub method_definition_method_specs: HashMap<i32, Vec<Il2CppMethodSpec>>,
    pub method_spec_generic_method_pointers: HashMap<Il2CppMethodSpec, u64>,
    pub code_gen_modules: HashMap<String, Il2CppCodeGenModule>,
    pub code_gen_module_method_pointers: HashMap<String, Vec<u64>>,
    pub rgctxs_dictionary: HashMap<String, HashMap<u32, Vec<Il2CppRGCTXDefinition>>>,
    /// Set when Macho64 reports an encrypted binary (message only).
    pub encrypted_warning: bool,
}

pub(crate) fn cur<'a>(data: &'a [u8], is32: bool, pos: u64) -> Cursor<'a> {
    let c = Cursor::new(data, is32);
    c.set_position(pos);
    c
}

/// Validity check for one `Il2CppMethodSpec` (free function so the
/// sanitizer in `build_generic_method_maps` can hold a mutable borrow on
/// the tables while validating). `method_definition_index` can only be
/// range-checked against the metadata's method count by callers that
/// have it; here it must at least be non-negative, and the generic-inst
/// indices must resolve into `generic_insts`.
fn method_spec_valid(spec: &Il2CppMethodSpec, generic_insts_len: usize) -> bool {
    if spec.method_definition_index < 0 {
        return false;
    }
    if spec.class_index_index != -1
        && (spec.class_index_index < 0 || spec.class_index_index as usize >= generic_insts_len)
    {
        return false;
    }
    if spec.method_index_index != -1
        && (spec.method_index_index < 0 || spec.method_index_index as usize >= generic_insts_len)
    {
        return false;
    }
    true
}

/// Validity check for one `Il2CppGenericMethodFunctionsDefinitions` row.
fn generic_method_table_entry_valid(
    entry: &Il2CppGenericMethodFunctionsDefinitions,
    method_specs_len: usize,
    generic_method_pointers_len: usize,
) -> bool {
    if entry.generic_method_index < 0 || entry.generic_method_index as usize >= method_specs_len {
        return false;
    }
    if entry.indices.method_index < 0
        || entry.indices.method_index as usize >= generic_method_pointers_len
    {
        return false;
    }
    if entry.indices.invoker_index < -1 {
        return false;
    }
    true
}

impl Engine {
    pub fn get_section_helper(
        &self,
        method_count: i32,
        type_definitions_count: i32,
        image_count: i32,
    ) -> SectionHelper {
        let mut helper = SectionHelper::new(
            method_count,
            type_definitions_count,
            self.metadata_usages_count,
            image_count,
        );
        match &self.kind {
            Kind::Elf32(st) => {
                let mut data = Vec::new();
                let mut exec = Vec::new();
                for phdr in &st.phdrs {
                    if phdr.p_memsz != 0 {
                        match phdr.p_flags {
                            1 | 3 | 5 | 7 => exec.push(SearchSection {
                                offset: phdr.p_offset as u64,
                                offset_end: phdr.p_offset as u64 + phdr.p_filesz as u64,
                                address: phdr.p_vaddr as u64,
                                address_end: phdr.p_vaddr as u64 + phdr.p_memsz as u64,
                            }),
                            2 | 4 | 6 => data.push(SearchSection {
                                offset: phdr.p_offset as u64,
                                offset_end: phdr.p_offset as u64 + phdr.p_filesz as u64,
                                address: phdr.p_vaddr as u64,
                                address_end: phdr.p_vaddr as u64 + phdr.p_memsz as u64,
                            }),
                            _ => {}
                        }
                    }
                }
                helper.set_section(SearchSectionType::Exec, exec);
                helper.set_section(SearchSectionType::Data, data.clone());
                helper.set_section(SearchSectionType::Bss, data);
            }
            Kind::Elf64(st) => {
                let mut data = Vec::new();
                let mut exec = Vec::new();
                for phdr in &st.phdrs {
                    if phdr.p_memsz != 0 {
                        match phdr.p_flags {
                            1 | 3 | 5 | 7 => exec.push(SearchSection {
                                offset: phdr.p_offset,
                                offset_end: phdr.p_offset + phdr.p_filesz,
                                address: phdr.p_vaddr,
                                address_end: phdr.p_vaddr + phdr.p_memsz,
                            }),
                            2 | 4 | 6 => data.push(SearchSection {
                                offset: phdr.p_offset,
                                offset_end: phdr.p_offset + phdr.p_filesz,
                                address: phdr.p_vaddr,
                                address_end: phdr.p_vaddr + phdr.p_memsz,
                            }),
                            _ => {}
                        }
                    }
                }
                helper.set_section(SearchSectionType::Exec, exec);
                helper.set_section(SearchSectionType::Data, data.clone());
                helper.set_section(SearchSectionType::Bss, data);
            }
            Kind::Macho(st) => {
                let data: Vec<SearchSection> = st
                    .sections
                    .iter()
                    .filter(|x| x.sectname == "__const")
                    .map(|s| SearchSection {
                        offset: s.offset as u64,
                        offset_end: s.offset as u64 + s.size as u64,
                        address: s.addr as u64,
                        address_end: s.addr as u64 + s.size as u64,
                    })
                    .collect();
                let code: Vec<SearchSection> = st
                    .sections
                    .iter()
                    .filter(|x| x.flags == 0x80000400)
                    .map(|s| SearchSection {
                        offset: s.offset as u64,
                        offset_end: s.offset as u64 + s.size as u64,
                        address: s.addr as u64,
                        address_end: s.addr as u64 + s.size as u64,
                    })
                    .collect();
                let bss: Vec<SearchSection> = st
                    .sections
                    .iter()
                    .filter(|x| x.flags == 1)
                    .map(|s| SearchSection {
                        offset: s.offset as u64,
                        offset_end: s.offset as u64 + s.size as u64,
                        address: s.addr as u64,
                        address_end: s.addr as u64 + s.size as u64,
                    })
                    .collect();
                helper.set_section(SearchSectionType::Exec, code);
                helper.set_section(SearchSectionType::Data, data);
                helper.set_section(SearchSectionType::Bss, bss);
            }
            Kind::Macho64(st) => {
                let data: Vec<SearchSection> = st
                    .sections
                    .iter()
                    .filter(|x| {
                        x.sectname == "__const"
                            || x.sectname == "__cstring"
                            || x.sectname == "__data"
                    })
                    .map(|s| SearchSection {
                        offset: s.offset as u64,
                        offset_end: s.offset as u64 + s.size,
                        address: s.addr,
                        address_end: s.addr + s.size,
                    })
                    .collect();
                let code: Vec<SearchSection> = st
                    .sections
                    .iter()
                    .filter(|x| x.flags == 0x80000400)
                    .map(|s| SearchSection {
                        offset: s.offset as u64,
                        offset_end: s.offset as u64 + s.size,
                        address: s.addr,
                        address_end: s.addr + s.size,
                    })
                    .collect();
                let bss: Vec<SearchSection> = st
                    .sections
                    .iter()
                    .filter(|x| x.flags == 1)
                    .map(|s| SearchSection {
                        offset: s.offset as u64,
                        offset_end: s.offset as u64 + s.size,
                        address: s.addr,
                        address_end: s.addr + s.size,
                    })
                    .collect();
                helper.set_section(SearchSectionType::Exec, code);
                helper.set_section(SearchSectionType::Data, data);
                helper.set_section(SearchSectionType::Bss, bss);
            }
            Kind::Pe(st) => {
                let mut exec = Vec::new();
                let mut data = Vec::new();
                for s in &st.sections {
                    match s.characteristics {
                        0x60000020 => exec.push(SearchSection {
                            offset: s.pointer_to_raw_data as u64,
                            offset_end: s.pointer_to_raw_data as u64 + s.size_of_raw_data as u64,
                            address: s.virtual_address as u64 + self.image_base,
                            address_end: s.virtual_address as u64
                                + s.virtual_size as u64
                                + self.image_base,
                        }),
                        0x40000040 | 0xC0000040 => data.push(SearchSection {
                            offset: s.pointer_to_raw_data as u64,
                            offset_end: s.pointer_to_raw_data as u64 + s.size_of_raw_data as u64,
                            address: s.virtual_address as u64 + self.image_base,
                            address_end: s.virtual_address as u64
                                + s.virtual_size as u64
                                + self.image_base,
                        }),
                        _ => {}
                    }
                }
                helper.set_section(SearchSectionType::Exec, exec);
                helper.set_section(SearchSectionType::Data, data.clone());
                helper.set_section(SearchSectionType::Bss, data);
            }
            Kind::Nso(st) => {
                let seg = |s: &NsoSegmentHeader| SearchSection {
                    offset: s.file_offset as u64,
                    offset_end: s.file_offset as u64 + s.decompressed_size as u64,
                    address: s.memory_offset as u64,
                    address_end: s.memory_offset as u64 + s.decompressed_size as u64,
                };
                helper.set_section(SearchSectionType::Exec, vec![seg(&st.text)]);
                helper.set_section(
                    SearchSectionType::Data,
                    vec![seg(&st.data), seg(&st.rodata)],
                );
                helper.set_section(SearchSectionType::Bss, vec![seg(&st.bss)]);
            }
            Kind::Wasm(st) => {
                let exec = SearchSection {
                    offset: 0,
                    offset_end: method_count as u64,
                    address: 0,
                    address_end: method_count as u64,
                };
                let data = SearchSection {
                    offset: 1024,
                    offset_end: self.len(),
                    address: 1024,
                    address_end: self.len(),
                };
                let bss = SearchSection {
                    offset: st.bss_start,
                    offset_end: i64::MAX as u64,
                    address: st.bss_start,
                    address_end: i64::MAX as u64,
                };
                helper.set_section(SearchSectionType::Exec, vec![exec]);
                helper.set_section(SearchSectionType::Data, vec![data]);
                helper.set_section(SearchSectionType::Bss, vec![bss]);
            }
        }
        helper
    }

    pub fn auto_plus_init(
        &mut self,
        mut code_registration: u64,
        metadata_registration: u64,
        log: &dyn Fn(&str),
    ) -> bool {
        if code_registration != 0 {
            let limit: u64 = if self.kind.is_wasm() {
                0x35000
            } else {
                0x50000
            };
            if self.version >= 24.2 {
                let pcr = match self.map_vatr_read(code_registration, |c| {
                    read_code_registration(c, self.version)
                }) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                if self.version == 31.0 {
                    if pcr.generic_method_pointers_count > limit {
                        code_registration = code_registration.wrapping_sub(self.pointer_size() * 2);
                    } else {
                        self.version = 29.0;
                        log(&format!("Change il2cpp version to: {}", self.version));
                    }
                }
                if self.version == 29.0 && pcr.generic_method_pointers_count > limit {
                    self.version = 29.1;
                    code_registration = code_registration.wrapping_sub(self.pointer_size() * 2);
                    log(&format!("Change il2cpp version to: {}", self.version));
                }
                if self.version == 27.0 && pcr.reverse_pinvoke_wrapper_count > limit {
                    self.version = 27.1;
                    code_registration = code_registration.wrapping_sub(self.pointer_size());
                    log(&format!("Change il2cpp version to: {}", self.version));
                }
                if self.version == 24.4 {
                    code_registration = code_registration.wrapping_sub(self.pointer_size() * 2);
                    if pcr.reverse_pinvoke_wrapper_count > limit {
                        self.version = 24.5;
                        code_registration = code_registration.wrapping_sub(self.pointer_size());
                        log(&format!("Change il2cpp version to: {}", self.version));
                    }
                }
                if self.version == 24.2 && pcr.interop_data_count == 0 {
                    self.version = 24.3;
                    code_registration = code_registration.wrapping_sub(self.pointer_size() * 2);
                    log(&format!("Change il2cpp version to: {}", self.version));
                }
            }
        }
        log(&format!("CodeRegistration : {code_registration:x}"));
        log(&format!("MetadataRegistration : {metadata_registration:x}"));
        if code_registration != 0 && metadata_registration != 0 {
            match self.init(code_registration, metadata_registration, log) {
                Ok(()) => true,
                Err(_) => false,
            }
        } else {
            false
        }
    }

    pub fn init(
        &mut self,
        code_registration: u64,
        metadata_registration: u64,
        log: &dyn Fn(&str),
    ) -> Result<()> {
        let mut pcr = self.map_vatr_read(code_registration, |c| {
            read_code_registration(c, self.version)
        })?;
        let limit: u64 = if self.kind.is_wasm() {
            0x35000
        } else {
            0x50000
        };
        if self.version == 27.0 && pcr.invoker_pointers_count > limit {
            self.version = 27.1;
            log(&format!("Change il2cpp version to: {}", self.version));
            pcr = self.map_vatr_read(code_registration, |c| {
                read_code_registration(c, self.version)
            })?;
        }
        if self.version == 27.1 {
            let p_code_gen_modules =
                self.map_vatr_u64_array(pcr.code_gen_modules, pcr.code_gen_modules_count)?;
            for p in p_code_gen_modules {
                let module = self.map_vatr_read(p, |c| read_code_gen_module(c, self.version))?;
                if module.rgctxs_count > 0 {
                    let rgctxs =
                        self.map_vatr_array(module.rgctxs, module.rgctxs_count as u64, |c| {
                            read_rgctx_definition(
                                c,
                                self.version,
                                &crate::metadata::tables::default_index_sizes(),
                            )
                        })?;
                    // Every rgctx entry's data must be above the limit.
                    if rgctxs.iter().all(|x| {
                        x.data
                            .as_ref()
                            .map(|d| d.rgctx_data_dummy as u64)
                            .unwrap_or(0)
                            > limit
                    }) {
                        self.version = 27.2;
                        log(&format!("Change il2cpp version to: {}", self.version));
                    }
                    break;
                }
            }
        }
        if self.version == 24.4 && pcr.invoker_pointers_count > limit {
            self.version = 24.5;
            log(&format!("Change il2cpp version to: {}", self.version));
            pcr = self.map_vatr_read(code_registration, |c| {
                read_code_registration(c, self.version)
            })?;
        }
        if self.version == 24.2 && pcr.code_gen_modules == 0 {
            self.version = 24.3;
            log(&format!("Change il2cpp version to: {}", self.version));
            pcr = self.map_vatr_read(code_registration, |c| {
                read_code_registration(c, self.version)
            })?;
        }
        let pmr = self.map_vatr_read(metadata_registration, |c| {
            read_metadata_registration(c, self.version)
        })?;
        self.p_metadata_registration = Some(pmr.clone());
        self.p_code_registration = Some(pcr.clone());
        self.generic_method_pointers = self.map_vatr_u64_array(
            pcr.generic_method_pointers,
            pcr.generic_method_pointers_count,
        )?;
        self.invoker_pointers =
            self.map_vatr_u64_array(pcr.invoker_pointers, pcr.invoker_pointers_count)?;
        if self.version < 27.0 {
            self.custom_attribute_generators = self
                .map_vatr_u64_array(pcr.custom_attribute_generators, pcr.custom_attribute_count)?;
        }
        if self.version > 16.0 && self.version < 27.0 {
            self.metadata_usages =
                self.map_vatr_u64_array(pmr.metadata_usages, self.metadata_usages_count as u64)?;
        }
        if self.version >= 22.0 {
            if pcr.reverse_pinvoke_wrapper_count != 0 {
                self.reverse_pinvoke_wrappers = self.map_vatr_u64_array(
                    pcr.reverse_pinvoke_wrappers,
                    pcr.reverse_pinvoke_wrapper_count,
                )?;
            }
            if pcr.unresolved_virtual_call_count != 0 {
                self.unresolved_virtual_call_pointers = self.map_vatr_u64_array(
                    pcr.unresolved_virtual_call_pointers,
                    pcr.unresolved_virtual_call_count,
                )?;
            }
        }
        self.generic_inst_pointers =
            self.map_vatr_u64_array(pmr.generic_insts, pmr.generic_insts_count as u64)?;
        self.generic_insts = Vec::with_capacity(self.generic_inst_pointers.len());
        for p in &self.generic_inst_pointers {
            let g = self.map_vatr_read(*p, read_generic_inst)?;
            self.generic_insts.push(g);
        }
        self.field_offsets_are_pointers = self.version > 21.0;
        if self.version == 21.0 {
            let field_test = self.map_vatr_u32_array(pmr.field_offsets, 6)?;
            self.field_offsets_are_pointers = field_test.len() == 6
                && field_test[0] == 0
                && field_test[1] == 0
                && field_test[2] == 0
                && field_test[3] == 0
                && field_test[4] == 0
                && field_test[5] > 0;
        }
        if self.field_offsets_are_pointers {
            self.field_offsets =
                self.map_vatr_u64_array(pmr.field_offsets, pmr.field_offsets_count as u64)?;
        } else {
            let u32s =
                self.map_vatr_u32_array(pmr.field_offsets, pmr.field_offsets_count as u64)?;
            self.field_offsets = u32s.into_iter().map(|x| x as u64).collect();
        }
        let p_types = self.map_vatr_u64_array(pmr.types, pmr.types_count as u64)?;
        self.type_ptrs = p_types.clone();
        self.type_ptr_index = HashMap::with_capacity(p_types.len());
        for (i, p) in p_types.iter().enumerate() {
            self.type_ptr_index.entry(*p).or_insert(i);
        }
        self.types = Vec::with_capacity(p_types.len());
        for p in &p_types {
            let mut t = self.map_vatr_read(*p, |c| read_il2cpp_type(c, self.version))?;
            t.init(self.version);
            self.types.push(t);
        }
        if self.version >= 24.2 {
            let p_code_gen_modules =
                self.map_vatr_u64_array(pcr.code_gen_modules, pcr.code_gen_modules_count)?;
            for p in p_code_gen_modules {
                let module = self.map_vatr_read(p, |c| read_code_gen_module(c, self.version))?;
                let module_name = self.read_string_to_null(self.map_vatr(module.module_name)?)?;
                self.code_gen_modules
                    .insert(module_name.clone(), module.clone());
                let method_pointers = match self
                    .map_vatr_u64_array(module.method_pointers, module.method_pointer_count as u64)
                {
                    Ok(v) => v,
                    Err(_) => vec![0u64; module.method_pointer_count.max(0) as usize],
                };
                self.code_gen_module_method_pointers
                    .insert(module_name.clone(), method_pointers);
                let mut rgctx_dict: HashMap<u32, Vec<Il2CppRGCTXDefinition>> = HashMap::new();
                if module.rgctxs_count > 0 {
                    let rgctxs =
                        self.map_vatr_array(module.rgctxs, module.rgctxs_count as u64, |c| {
                            read_rgctx_definition(
                                c,
                                self.version,
                                &crate::metadata::tables::default_index_sizes(),
                            )
                        })?;
                    let rgctx_ranges = self.map_vatr_array(
                        module.rgctx_ranges,
                        module.rgctx_ranges_count as u64,
                        read_token_range_pair,
                    )?;
                    for range in rgctx_ranges {
                        let defs: Vec<Il2CppRGCTXDefinition> = rgctxs
                            .iter()
                            .skip(range.range.start as usize)
                            .take(range.range.length as usize)
                            .cloned()
                            .collect();
                        rgctx_dict.insert(range.token, defs);
                    }
                }
                self.rgctxs_dictionary.insert(module_name, rgctx_dict);
            }
        } else {
            self.method_pointers =
                self.map_vatr_u64_array(pcr.method_pointers, pcr.method_pointers_count)?;
        }
        if self.version >= 108.0 {
            // generic method tables and rgctxs come from the metadata (InitFromMetadata)
            if matches!(self.kind, Kind::Macho(_)) {
                self.apply_macho32_init_fixup();
            }
            return Ok(());
        }
        self.generic_method_table = self.map_vatr_array(
            pmr.generic_method_table,
            pmr.generic_method_table_count as u64,
            |c| read_generic_method_functions_definitions(c, self.version),
        )?;
        self.method_specs =
            self.map_vatr_array(pmr.method_specs, pmr.method_specs_count as u64, |c| {
                read_method_spec(c, self.version)
            })?;
        self.build_generic_method_maps();
        if matches!(self.kind, Kind::Macho(_)) {
            self.apply_macho32_init_fixup();
        }
        Ok(())
    }

    fn apply_macho32_init_fixup(&mut self) {
        // Macho.Init override: methodPointers/customAttributeGenerators are Thumb addresses (-1).
        if !self.method_pointers.is_empty() {
            self.method_pointers = self
                .method_pointers
                .iter()
                .map(|x| x.wrapping_sub(1))
                .collect();
        }
        if !self.custom_attribute_generators.is_empty() {
            self.custom_attribute_generators = self
                .custom_attribute_generators
                .iter()
                .map(|x| x.wrapping_sub(1))
                .collect();
        }
    }

    pub fn init_from_metadata(&mut self, metadata: &mut Metadata) -> Result<()> {
        self.remap_orphan_code_gen_modules(metadata);
        if self.version < 108.0 {
            return Ok(());
        }
        let pcr = self
            .p_code_registration
            .clone()
            .ok_or_else(|| anyhow!("InitFromMetadata: no code registration"))?;
        let (method_specs, table) = metadata.read_generic_tables(
            pcr.generic_method_pointers_count as i64,
            pcr.invoker_pointers_count as i64,
        )?;
        self.method_specs = method_specs;
        self.generic_method_table = table;
        self.build_generic_method_maps();
        for image_def in &metadata.image_defs {
            let name = metadata.get_string_from_index(image_def.name_index);
            let rgctxs = metadata.get_image_rgctxs(image_def);
            self.rgctxs_dictionary.insert(name, rgctxs);
        }
        Ok(())
    }

    /// Match CodeGenModules to images when the module name strings
    /// are unreadable.
    ///
    /// Some binaries (observed: an EA v27 build whose .data strings
    /// are obfuscated) store garbage in every CodeGenModule's
    /// moduleName, so the modules cannot be matched to images by
    /// name and most method pointers resolve to zero. A module's methodPointerCount always equals
    /// its image's method count — the sum of method_count over the
    /// image's types — so an unmatched module can be assigned to the
    /// unmatched image with the same count, but only when the count
    /// is unique on both sides; ambiguous or zero counts are left
    /// unmatched. This is a no-op when every module name matches an
    /// image name, i.e. for all ordinary binaries.
    fn remap_orphan_code_gen_modules(&mut self, metadata: &Metadata) {
        if self.version < 24.2 || self.code_gen_modules.is_empty() {
            return;
        }
        let image_names: std::collections::HashSet<String> = metadata
            .image_defs
            .iter()
            .map(|img| metadata.get_string_from_index(img.name_index))
            .collect();
        // Per-image method counts from the metadata.
        let mut image_method_counts: Vec<(String, i64)> = Vec::new();
        for img in &metadata.image_defs {
            let name = metadata.get_string_from_index(img.name_index);
            let start = img.type_start.max(0) as usize;
            let count = img.type_count as usize;
            let mut methods: i64 = 0;
            for td in metadata.type_defs.iter().skip(start).take(count) {
                methods += td.method_count as i64;
            }
            image_method_counts.push((name, methods));
        }
        // Modules whose name matches no image.
        let orphans: Vec<(Il2CppCodeGenModule, Vec<u64>)> = self
            .code_gen_modules
            .iter()
            .filter(|(name, _)| !image_names.contains(*name))
            .filter_map(|(name, m)| {
                self.code_gen_module_method_pointers
                    .get(name)
                    .map(|ptrs| (m.clone(), ptrs.clone()))
            })
            .collect();
        if orphans.is_empty() {
            return;
        }
        let unmatched_images: Vec<(String, i64)> = image_method_counts
            .into_iter()
            .filter(|(name, _)| !self.code_gen_modules.contains_key(name))
            .collect();
        if unmatched_images.is_empty() {
            return;
        }
        for (module, ptrs) in &orphans {
            let count = module.method_pointer_count;
            if count <= 0 {
                continue;
            }
            // Unique on both sides, or leave it unmatched: exactly one
            // orphan module and exactly one unmatched image may carry
            // this count (matched modules are irrelevant — their images
            // are already assigned).
            let orphan_sharing = orphans
                .iter()
                .filter(|(m, _)| m.method_pointer_count == count)
                .count();
            if orphan_sharing != 1 {
                continue;
            }
            let matches: Vec<&(String, i64)> = unmatched_images
                .iter()
                .filter(|(_, c)| *c == count)
                .collect();
            if matches.len() == 1 {
                let image_name = matches[0].0.clone();
                self.code_gen_modules
                    .insert(image_name.clone(), module.clone());
                self.code_gen_module_method_pointers
                    .insert(image_name, ptrs.clone());
            }
        }
    }

    fn build_generic_method_maps(&mut self) {
        // Some binaries (observed: sample f) carry protector-obfuscated
        // generic-method data: blocks of the methodSpecs /
        // genericMethodTable arrays are XOR-obfuscated (single-byte 0xE0
        // in the recovered blocks), so the raw entries fail validation.
        // Recover what validates after XOR-decrypting in place, and skip
        // entries that still fail validation; the affected generic
        // instantiations are then simply absent from the
        // GenericInstMethod comments / script.json.
        // Arrays are never shortened here: generic_method_index addresses
        // method_specs by position, so entries stay aligned.
        let generic_insts_len = self.generic_insts.len();
        let method_specs_len = self.method_specs.len();
        let generic_method_pointers_len = self.generic_method_pointers.len();
        for spec in self.method_specs.iter_mut() {
            if !method_spec_valid(spec, generic_insts_len) {
                let decrypted = Il2CppMethodSpec {
                    method_definition_index: (spec.method_definition_index as u32 ^ 0xE0E0_E0E0)
                        as i32,
                    class_index_index: (spec.class_index_index as u32 ^ 0xE0E0_E0E0) as i32,
                    method_index_index: (spec.method_index_index as u32 ^ 0xE0E0_E0E0) as i32,
                };
                if method_spec_valid(&decrypted, generic_insts_len) {
                    *spec = decrypted;
                }
            }
        }
        for entry in self.generic_method_table.iter_mut() {
            if !generic_method_table_entry_valid(
                entry,
                method_specs_len,
                generic_method_pointers_len,
            ) {
                let decrypted = Il2CppGenericMethodFunctionsDefinitions {
                    generic_method_index: (entry.generic_method_index as u32 ^ 0xE0E0_E0E0) as i32,
                    indices: Il2CppGenericMethodIndices {
                        method_index: (entry.indices.method_index as u32 ^ 0xE0E0_E0E0) as i32,
                        invoker_index: (entry.indices.invoker_index as u32 ^ 0xE0E0_E0E0) as i32,
                        adjustor_thunk: (entry.indices.adjustor_thunk as u32 ^ 0xE0E0_E0E0) as i32,
                    },
                };
                if generic_method_table_entry_valid(
                    &decrypted,
                    method_specs_len,
                    generic_method_pointers_len,
                ) {
                    *entry = decrypted;
                }
            }
        }
        for table in self.generic_method_table.clone() {
            if !generic_method_table_entry_valid(
                &table,
                method_specs_len,
                generic_method_pointers_len,
            ) {
                continue;
            }
            if let Some(method_spec) = self.method_specs.get(table.generic_method_index as usize) {
                let method_spec = method_spec.clone();
                if !method_spec_valid(&method_spec, generic_insts_len) {
                    continue;
                }
                self.method_definition_method_specs
                    .entry(method_spec.method_definition_index)
                    .or_default()
                    .push(method_spec.clone());
                if let Some(ptr) = self
                    .generic_method_pointers
                    .get(table.indices.method_index as usize)
                {
                    self.method_spec_generic_method_pointers
                        .insert(method_spec, *ptr);
                }
            }
        }
    }

    pub fn get_field_offset_from_index(
        &self,
        type_index: i32,
        field_index_in_type: i32,
        field_index: i32,
        is_value_type: bool,
        is_static: bool,
    ) -> i32 {
        let result: Result<i32> = (|| {
            let mut offset = -1i32;
            if self.field_offsets_are_pointers {
                let ptr = *self.field_offsets.get(type_index as usize).unwrap_or(&0);
                if ptr > 0 {
                    let pos = self.map_vatr(ptr)? + 4u64 * field_index_in_type as u64;
                    self.set_position(pos);
                    offset = self.read_i32()?;
                }
            } else {
                offset = *self.field_offsets.get(field_index as usize).unwrap_or(&0) as i32;
            }
            if offset > 0 && is_value_type && !is_static {
                offset -= if self.is32 { 8 } else { 16 };
            }
            Ok(offset)
        })();
        result.unwrap_or(-1)
    }

    pub fn get_method_pointer(&self, image_name: &str, method_def: &Il2CppMethodDefinition) -> u64 {
        if self.version >= 24.2 {
            if let Some(ptrs) = self.code_gen_module_method_pointers.get(image_name) {
                let idx = (method_def.token & 0x00FF_FFFF) as usize;
                if idx >= 1 && idx <= ptrs.len() {
                    return ptrs[idx - 1];
                }
            }
            0
        } else {
            let mi = method_def.method_index;
            if mi >= 0 {
                self.method_pointers.get(mi as usize).copied().unwrap_or(0)
            } else {
                0
            }
        }
    }

    pub fn plus_search(
        &mut self,
        method_count: i32,
        type_definitions_count: i32,
        image_count: i32,
        log: &dyn Fn(&str),
    ) -> bool {
        let mut helper = self.get_section_helper(method_count, type_definitions_count, image_count);
        let code_registration = helper.find_code_registration(self);
        let metadata_registration = helper.find_metadata_registration(self);
        self.auto_plus_init(code_registration, metadata_registration, log)
    }

    pub fn search(&mut self, log: &dyn Fn(&str)) -> bool {
        match &self.kind {
            Kind::Elf32(_) => self.search_elf32(log),
            Kind::Macho64(_) => self.search_macho64(log),
            Kind::Macho(_) => self.search_macho32(log),
            _ => false,
        }
    }

    fn search_elf32(&mut self, log: &dyn Fn(&str)) -> bool {
        let (machine, execs, got) = match &self.kind {
            Kind::Elf32(st) => {
                let got = st
                    .dyns
                    .iter()
                    .find(|x| x.d_tag as i64 == DT_PLTGOT)
                    .map(|x| x.d_un);
                let execs: Vec<Elf32Phdr> = st
                    .phdrs
                    .iter()
                    .filter(|x| x.p_type == PT_LOAD && (x.p_flags & PF_X) == 1)
                    .cloned()
                    .collect();
                (st.ehdr.e_machine, execs, got)
            }
            _ => return false,
        };
        let got = match got {
            Some(g) => g as u64,
            None => return false,
        };
        let feature = "? 0x10 ? 0xE7 ? 0x00 ? 0xE0 ? 0x20 ? 0xE0";
        let mut result_list: Vec<u64> = Vec::new();
        for exec in &execs {
            self.set_position(exec.p_offset as u64);
            let buff = match self.read_bytes(exec.p_filesz as usize) {
                Ok(b) => b,
                Err(_) => continue,
            };
            for temp in bmh::search_hex(&buff, feature) {
                let bin = crate::binary::arm::hex_to_bin_byte(buff[temp + 2]);
                if bin.chars().nth(3) == Some('1') {
                    result_list.push(temp as u64);
                }
            }
        }
        if result_list.len() == 1 {
            let result = result_list[0];
            let mut code_registration: u64 = 0;
            let mut metadata_registration: u64 = 0;
            if self.version < 24.0 {
                if machine == EM_ARM {
                    self.set_position(result + 0x14);
                    code_registration = self.read_u32().map(|v| v as u64 + got).unwrap_or(0);
                    self.set_position(result + 0x18);
                    let ptr = self.read_u32().map(|v| v as u64 + got).unwrap_or(0);
                    if let Ok(p) = self.map_vatr(ptr) {
                        self.set_position(p);
                        metadata_registration = self.read_u32().map(|v| v as u64).unwrap_or(0);
                    }
                }
            } else if machine == EM_ARM {
                self.set_position(result + 0x14);
                code_registration = self
                    .read_u32()
                    .map(|v| v as u64 + result + 0xc + self.image_base)
                    .unwrap_or(0);
                self.set_position(result + 0x10);
                let ptr = self
                    .read_u32()
                    .map(|v| v as u64 + result + 0x8)
                    .unwrap_or(0);
                if let Ok(p) = self.map_vatr(ptr + self.image_base) {
                    self.set_position(p);
                    metadata_registration = self.read_u32().map(|v| v as u64).unwrap_or(0);
                }
            }
            log(&format!("CodeRegistration : {code_registration:x}"));
            log(&format!("MetadataRegistration : {metadata_registration:x}"));
            let log2: &dyn Fn(&str) = &|s: &str| log(s);
            return self
                .init(code_registration, metadata_registration, log2)
                .is_ok();
        }
        false
    }

    fn search_macho64(&mut self, log: &dyn Fn(&str)) -> bool {
        let feature1: [u8; 4] = [0x2, 0x0, 0x80, 0xD2];
        let feature2: [u8; 4] = [0x3, 0x0, 0x80, 0x52];
        let mod_init = match &self.kind {
            Kind::Macho64(st) => st
                .sections
                .iter()
                .find(|x| x.sectname == "__mod_init_func")
                .cloned(),
            _ => None,
        };
        let mod_init = match mod_init {
            Some(m) => m,
            None => return false,
        };
        let addrs =
            match self.read_array_at(mod_init.offset as u64, mod_init.size / 8, |c| c.read_u64()) {
                Ok(a) => a,
                Err(_) => return false,
            };
        let mut code_registration = 0u64;
        let mut metadata_registration = 0u64;
        for i in addrs {
            if i == 0 {
                continue;
            }
            if self.version < 23.0 {
                let mut flag = false;
                let mut subaddr = 0u64;
                if let Ok(p) = self.map_vatr(i) {
                    self.set_position(p);
                    if self.read_bytes(4).map(|b| b == feature1).unwrap_or(false) {
                        if self.read_bytes(4).map(|b| b == feature2).unwrap_or(false) {
                            self.set_position(self.position() + 8);
                            if let Ok(inst) = self.read_bytes(4) {
                                if is_adr(&inst) {
                                    subaddr = decode_adr(i + 16, &inst);
                                    flag = true;
                                }
                            }
                        }
                    } else {
                        self.set_position(self.position() + 0xc);
                        if self.read_bytes(4).map(|b| b == feature2).unwrap_or(false)
                            && self.read_bytes(4).map(|b| b == feature1).unwrap_or(false)
                        {
                            self.set_position(self.position() - 0x10);
                            if let Ok(inst) = self.read_bytes(4) {
                                if is_adr(&inst) {
                                    subaddr = decode_adr(i + 8, &inst);
                                    flag = true;
                                }
                            }
                        }
                    }
                }
                if flag {
                    if let Ok(rsubaddr) = self.map_vatr(subaddr) {
                        self.set_position(rsubaddr);
                        if let Ok(b1) = self.read_bytes(4) {
                            code_registration = decode_adrp(subaddr, &b1);
                            if let Ok(b2) = self.read_bytes(4) {
                                code_registration += decode_add(&b2);
                            }
                        }
                        self.set_position(rsubaddr + 8);
                        if let Ok(b1) = self.read_bytes(4) {
                            metadata_registration = decode_adrp(subaddr + 8, &b1);
                            if let Ok(b2) = self.read_bytes(4) {
                                metadata_registration += decode_add(&b2);
                            }
                        }
                    }
                }
            } else if self.version == 23.0 || self.version >= 24.0 {
                let want_first = if self.version == 23.0 {
                    feature1
                } else {
                    feature2
                };
                let want_second = if self.version == 23.0 {
                    feature2
                } else {
                    feature1
                };
                if let Ok(p) = self.map_vatr(i) {
                    self.set_position(p + 16);
                    if self.read_bytes(4).map(|b| b == want_first).unwrap_or(false)
                        && self
                            .read_bytes(4)
                            .map(|b| b == want_second)
                            .unwrap_or(false)
                    {
                        self.set_position(self.position() - 16);
                        if let Ok(inst) = self.read_bytes(4) {
                            let subaddr = decode_adr(i + 8, &inst);
                            if let Ok(rsubaddr) = self.map_vatr(subaddr) {
                                self.set_position(rsubaddr);
                                if let Ok(b1) = self.read_bytes(4) {
                                    code_registration = decode_adrp(subaddr, &b1);
                                    if let Ok(b2) = self.read_bytes(4) {
                                        code_registration += decode_add(&b2);
                                    }
                                }
                                self.set_position(rsubaddr + 8);
                                if let Ok(b1) = self.read_bytes(4) {
                                    metadata_registration = decode_adrp(subaddr + 8, &b1);
                                    if let Ok(b2) = self.read_bytes(4) {
                                        metadata_registration += decode_add(&b2);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if code_registration != 0 && metadata_registration != 0 {
            log(&format!("CodeRegistration : {code_registration:x}"));
            log(&format!("MetadataRegistration : {metadata_registration:x}"));
            return self
                .init(code_registration, metadata_registration, log)
                .is_ok();
        }
        false
    }

    fn search_macho32(&mut self, log: &dyn Fn(&str)) -> bool {
        let feature1: [u8; 2] = [0x0, 0x22];
        let feature2: [u8; 4] = [0x78, 0x44, 0x79, 0x44];
        let mod_init = match &self.kind {
            Kind::Macho(st) => st
                .sections
                .iter()
                .find(|x| x.sectname == "__mod_init_func")
                .cloned(),
            _ => None,
        };
        let mod_init = match mod_init {
            Some(m) => m,
            None => return false,
        };
        let addrs =
            match self.read_array_at(mod_init.offset as u64, mod_init.size as u64 / 4, |c| {
                c.read_u32()
            }) {
                Ok(a) => a,
                Err(_) => return false,
            };
        let extra: u64 = if self.version < 21.0 { 24 } else { 26 };
        for a in addrs {
            if a == 0 {
                continue;
            }
            let i = (a - 1) as u64;
            let ok = (|| -> Result<Option<(u64, u64)>> {
                let p = self.map_vatr(i)?;
                self.set_position(p + 4);
                if self.read_bytes(2)? != feature1 {
                    return Ok(None);
                }
                self.set_position(self.position() + 12);
                if self.read_bytes(4)? != feature2 {
                    return Ok(None);
                }
                self.set_position(self.map_vatr(i)? + 10);
                let subaddr = decode_mov(&self.read_bytes(8)?) as u64 + i + 24 - 1;
                let rsubaddr = self.map_vatr(subaddr)?;
                self.set_position(rsubaddr);
                let ptr = decode_mov(&self.read_bytes(8)?) as u64 + subaddr + 16;
                self.set_position(self.map_vatr(ptr)?);
                let metadata_registration = self.read_u32()? as u64;
                self.set_position(rsubaddr + 8);
                let mut buff = self.read_bytes(4)?;
                self.set_position(rsubaddr + 14);
                buff.extend_from_slice(&self.read_bytes(4)?);
                let code_registration = decode_mov(&buff) as u64 + subaddr + extra;
                Ok(Some((code_registration, metadata_registration)))
            })();
            if let Ok(Some((code_registration, metadata_registration))) = ok {
                log(&format!("CodeRegistration : {code_registration:x}"));
                log(&format!("MetadataRegistration : {metadata_registration:x}"));
                return self
                    .init(code_registration, metadata_registration, log)
                    .is_ok();
            }
        }
        false
    }

    pub fn symbol_search(&mut self, log: &dyn Fn(&str)) -> bool {
        let (code_registration, metadata_registration) = match &self.kind {
            Kind::Elf32(st) => {
                let dynstr = match st.dyns.iter().find(|x| x.d_tag as i64 == DT_STRTAB) {
                    Some(d) => d.d_un,
                    None => return false,
                };
                let dynstr_offset = match self.map_vatr(dynstr as u64) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                let mut cr = 0u64;
                let mut mr = 0u64;
                for symbol in &st.symbols {
                    if let Ok(name) =
                        self.read_string_to_null(dynstr_offset + symbol.st_name as u64)
                    {
                        match name.as_str() {
                            "g_CodeRegistration" => cr = symbol.st_value as u64,
                            "g_MetadataRegistration" => mr = symbol.st_value as u64,
                            _ => {}
                        }
                    }
                }
                (cr, mr)
            }
            Kind::Elf64(st) => {
                let dynstr = match st.dyns.iter().find(|x| x.d_tag == DT_STRTAB) {
                    Some(d) => d.d_un,
                    None => return false,
                };
                let dynstr_offset = match self.map_vatr(dynstr) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                let mut cr = 0u64;
                let mut mr = 0u64;
                for symbol in &st.symbols {
                    if let Ok(name) =
                        self.read_string_to_null(dynstr_offset + symbol.st_name as u64)
                    {
                        match name.as_str() {
                            "g_CodeRegistration" => cr = symbol.st_value,
                            "g_MetadataRegistration" => mr = symbol.st_value,
                            _ => {}
                        }
                    }
                }
                (cr, mr)
            }
            _ => return false,
        };
        if code_registration > 0 && metadata_registration > 0 {
            log("Detected Symbol !");
            log(&format!("CodeRegistration : {code_registration:x}"));
            log(&format!("MetadataRegistration : {metadata_registration:x}"));
            return self
                .init(code_registration, metadata_registration, log)
                .is_ok();
        }
        log("ERROR: No symbol is detected");
        false
    }
}
