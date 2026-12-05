//! ELF binary loading, program headers, dynamic section, symbols and
//! relocations.

use super::engine::{cur, Engine, Kind};
use super::macho::{Macho64State, MachoState};
use super::nso::NsoParsed;
use super::pe::PeState;
use super::wasm::{parse_wasm, WasmState};
use crate::cursor::Cursor;
use anyhow::{anyhow, Result};
use std::cell::Cell;
use std::collections::HashMap;

// ELF constants
pub const EM_386: u16 = 3;
pub const EM_ARM: u16 = 40;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PF_X: u32 = 1;
pub const DT_PLTGOT: i64 = 3;
pub const DT_HASH: i64 = 4;
pub const DT_STRTAB: i64 = 5;
pub const DT_SYMTAB: i64 = 6;
pub const DT_RELA: i64 = 7;
pub const DT_RELASZ: i64 = 8;
pub const DT_INIT: i64 = 12;
pub const DT_FINI: i64 = 13;
pub const DT_REL: i64 = 17;
pub const DT_RELSZ: i64 = 18;
pub const DT_JMPREL: i64 = 23;
pub const DT_INIT_ARRAY: i64 = 25;
pub const DT_FINI_ARRAY: i64 = 26;
pub const DT_GNU_HASH: i64 = 0x6ffffef5;
pub const SHT_LOUSER: u32 = 0x80000000;
pub const R_ARM_ABS32: u32 = 2;
pub const R_386_32: u32 = 1;
pub const R_AARCH64_ABS64: u64 = 257;
pub const R_AARCH64_RELATIVE: u64 = 1027;
pub const R_X86_64_64: u64 = 1;
pub const R_X86_64_RELATIVE: u64 = 8;

#[derive(Debug, Clone, Default)]
pub struct Elf32Ehdr {
    pub e_machine: u16,
    pub e_phoff: u32,
    pub e_shoff: u32,
    pub e_phnum: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}
// Mirrors the on-disk layout; some fields are parsed but not consumed.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct Elf32Phdr {
    pub p_type: u32,
    pub p_offset: u32,
    pub p_vaddr: u32,
    pub p_paddr: u32,
    pub p_filesz: u32,
    pub p_memsz: u32,
    pub p_flags: u32,
    pub p_align: u32,
}
// Mirrors the on-disk layout; some fields are parsed but not consumed.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct Elf32Shdr {
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_flags: u32,
    pub sh_addr: u32,
    pub sh_offset: u32,
    pub sh_size: u32,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u32,
    pub sh_entsize: u32,
}
// Mirrors the on-disk layout; some fields are parsed but not consumed.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct Elf32Sym {
    pub st_name: u32,
    pub st_value: u32,
    pub st_size: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
}
#[derive(Debug, Clone, Default)]
pub struct Elf32Dyn {
    pub d_tag: i32,
    pub d_un: u32,
}
#[derive(Debug, Clone, Default)]
pub struct Elf32Rel {
    pub r_offset: u32,
    pub r_info: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Elf64Ehdr {
    pub e_machine: u16,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_phnum: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}
// Mirrors the on-disk layout; some fields are parsed but not consumed.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct Elf64Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}
// Mirrors the on-disk layout; some fields are parsed but not consumed.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct Elf64Shdr {
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: u64,
}
// Mirrors the on-disk layout; some fields are parsed but not consumed.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct Elf64Sym {
    pub st_name: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
    pub st_value: u64,
    pub st_size: u64,
}
#[derive(Debug, Clone, Default)]
pub struct Elf64Dyn {
    pub d_tag: i64,
    pub d_un: u64,
}
#[derive(Debug, Clone, Default)]
pub struct Elf64Rela {
    pub r_offset: u64,
    pub r_info: u64,
    pub r_addend: i64,
}

#[derive(Debug, Clone, Default)]
pub struct Elf32State {
    pub ehdr: Elf32Ehdr,
    pub phdrs: Vec<Elf32Phdr>,
    pub dyns: Vec<Elf32Dyn>,
    pub symbols: Vec<Elf32Sym>,
    pub shdrs: Vec<Elf32Shdr>,
    pub pt_dynamic: Elf32Phdr,
}
#[derive(Debug, Clone, Default)]
pub struct Elf64State {
    pub ehdr: Elf64Ehdr,
    pub phdrs: Vec<Elf64Phdr>,
    pub dyns: Vec<Elf64Dyn>,
    pub symbols: Vec<Elf64Sym>,
    pub shdrs: Vec<Elf64Shdr>,
    pub pt_dynamic: Elf64Phdr,
}

impl Engine {
    fn blank(data: Vec<u8>, is32: bool, kind: Kind) -> Engine {
        Engine {
            data,
            pos: Cell::new(0),
            is32,
            version: 0.0,
            image_base: 0,
            is_dumped: false,
            kind,
            metadata_usages_count: 0,
            p_metadata_registration: None,
            p_code_registration: None,
            method_pointers: Vec::new(),
            generic_method_pointers: Vec::new(),
            invoker_pointers: Vec::new(),
            custom_attribute_generators: Vec::new(),
            reverse_pinvoke_wrappers: Vec::new(),
            unresolved_virtual_call_pointers: Vec::new(),
            field_offsets: Vec::new(),
            field_offsets_are_pointers: false,
            types: Vec::new(),
            type_ptrs: Vec::new(),
            type_ptr_index: HashMap::new(),
            metadata_usages: Vec::new(),
            generic_inst_pointers: Vec::new(),
            generic_insts: Vec::new(),
            generic_method_table: Vec::new(),
            method_specs: Vec::new(),
            method_definition_method_specs: HashMap::new(),
            method_spec_generic_method_pointers: HashMap::new(),
            code_gen_modules: HashMap::new(),
            code_gen_module_method_pointers: HashMap::new(),
            rgctxs_dictionary: HashMap::new(),
            encrypted_warning: false,
        }
    }

    /// Build an engine from raw lib bytes, dispatching on the magic.
    /// For FAT Mach-O this returns an error naming the choice needed; use
    /// `from_fat` after prompting instead.
    pub fn from_bytes(data: Vec<u8>) -> Result<Engine> {
        if data.len() < 4 {
            return Err(anyhow!("ERROR: il2cpp file not supported."));
        }
        let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
        match magic {
            0x6D736100 => {
                // WebAssembly
                let (mem, bss) = parse_wasm(&data)?;
                let e = Engine::blank(mem, true, Kind::Wasm(WasmState { bss_start: bss }));
                e.pos.set(0);
                Ok(e)
            }
            0x304F534E => {
                // NSO
                let nso = NsoParsed::parse(&data)?;
                if nso.compressed {
                    let decompressed = nso.uncompress(&data)?;
                    return Engine::from_bytes(decompressed);
                }
                let mut e = Engine::blank(data, false, Kind::Nso(nso.state.clone()));
                e.load_nso()?;
                Ok(e)
            }
            0x905A4D => {
                let mut e = Engine::blank(data, false, Kind::Pe(PeState::default()));
                e.load_pe()?;
                Ok(e)
            }
            0x464C457F => {
                if data[4] == 2 {
                    let mut e = Engine::blank(data, false, Kind::Elf64(Elf64State::default()));
                    e.load_elf64()?;
                    Ok(e)
                } else {
                    let mut e = Engine::blank(data, true, Kind::Elf32(Elf32State::default()));
                    e.load_elf32()?;
                    Ok(e)
                }
            }
            0xCAFEBABE | 0xBEBAFECA => Err(anyhow!("FAT Mach-O: use from_fat with a chosen index")),
            0xFEEDFACF => {
                let mut e = Engine::blank(data, false, Kind::Macho64(Macho64State::default()));
                e.load_macho64()?;
                Ok(e)
            }
            0xFEEDFACE => {
                let mut e = Engine::blank(data, true, Kind::Macho(MachoState::default()));
                e.load_macho32()?;
                Ok(e)
            }
            _ => Err(anyhow!("ERROR: il2cpp file not supported.")),
        }
    }

    /// FAT Mach-O: list the contained slices (magic per slice) for prompting.
    pub fn fat_slices(data: &[u8]) -> Result<Vec<(u32, u32, u32)>> {
        // returns (offset, size, magic) per slice
        let c = Cursor::new(data, false);
        c.set_position(4);
        let size = u32::from_be_bytes(c.read_bytes(4)?.try_into().unwrap()) as usize;
        let mut out = Vec::new();
        for i in 0..size {
            c.set_position(8 + (i * 20) as u64);
            let _cputype = c.read_bytes(4)?;
            let _cpusub = c.read_bytes(4)?;
            let offset = u32::from_be_bytes(c.read_bytes(4)?.try_into().unwrap());
            let sz = u32::from_be_bytes(c.read_bytes(4)?.try_into().unwrap());
            let _align = c.read_bytes(4)?;
            let magic = if (offset as usize) + 4 <= data.len() {
                u32::from_le_bytes(
                    data[offset as usize..offset as usize + 4]
                        .try_into()
                        .unwrap(),
                )
            } else {
                0
            };
            out.push((offset, sz, magic));
        }
        Ok(out)
    }

    pub fn from_fat(data: Vec<u8>, index: usize) -> Result<Engine> {
        let slices = Self::fat_slices(&data)?;
        let (offset, size, _magic) = slices
            .get(index)
            .ok_or_else(|| anyhow!("FAT Mach-O slice index out of range"))?;
        let slice =
            data[*offset as usize..(*offset as usize + *size as usize).min(data.len())].to_vec();
        Engine::from_bytes(slice)
    }

    // ELF32
    fn load_elf32(&mut self) -> Result<()> {
        let mut st = Elf32State::default();
        {
            let c = cur(&self.data, self.is32, self.pos.get());
            c.set_position(0);
            let _mag = c.read_u32()?;
            let _class = c.read_u8()?;
            let _data = c.read_u8()?;
            let _ver = c.read_u8()?;
            let _osabi = c.read_u8()?;
            let _abiver = c.read_u8()?;
            let _pad = c.read_bytes(7)?;
            let _etype = c.read_u16()?;
            st.ehdr.e_machine = c.read_u16()?;
            let _eversion = c.read_u32()?;
            let _entry = c.read_u32()?;
            st.ehdr.e_phoff = c.read_u32()?;
            st.ehdr.e_shoff = c.read_u32()?;
            let _flags = c.read_u32()?;
            let _ehsize = c.read_u16()?;
            let _phentsize = c.read_u16()?;
            st.ehdr.e_phnum = c.read_u16()?;
            let _shentsize = c.read_u16()?;
            st.ehdr.e_shnum = c.read_u16()?;
            st.ehdr.e_shstrndx = c.read_u16()?;
            st.phdrs = Vec::with_capacity(st.ehdr.e_phnum as usize);
            for _ in 0..st.ehdr.e_phnum {
                c.set_position(st.ehdr.e_phoff as u64 + (st.phdrs.len() as u64) * 32);
                st.phdrs.push(Elf32Phdr {
                    p_type: c.read_u32()?,
                    p_offset: c.read_u32()?,
                    p_vaddr: c.read_u32()?,
                    p_paddr: c.read_u32()?,
                    p_filesz: c.read_u32()?,
                    p_memsz: c.read_u32()?,
                    p_flags: c.read_u32()?,
                    p_align: c.read_u32()?,
                });
            }
        }
        if self.is_dumped {
            self.fix_program_segment32(&mut st);
        }
        st.pt_dynamic = st
            .phdrs
            .iter()
            .find(|x| x.p_type == PT_DYNAMIC)
            .ok_or_else(|| anyhow!("ELF: no PT_DYNAMIC"))?
            .clone();
        {
            let c = cur(&self.data, self.is32, self.pos.get());
            let count = st.pt_dynamic.p_filesz / 8;
            st.dyns = self.read_array_at(st.pt_dynamic.p_offset as u64, count as u64, |cc| {
                Ok(Elf32Dyn {
                    d_tag: cc.read_i32()?,
                    d_un: cc.read_u32()?,
                })
            })?;
            let _ = c;
        }
        if self.is_dumped {
            self.fix_dynamic_section32(&mut st);
        }
        self.kind = Kind::Elf32(st);
        self.read_symbol32()?;
        if !self.is_dumped {
            self.relocation_processing32()?;
            if self.check_protection32()? {}
        }
        Ok(())
    }

    fn fix_program_segment32(&mut self, st: &mut Elf32State) {
        for i in 0..st.phdrs.len() {
            let pos = st.ehdr.e_phoff as u64 + i as u64 * 32 + 4;
            let mut phdr = st.phdrs[i].clone();
            phdr.p_offset = phdr.p_vaddr;
            self.set_position(pos);
            self.write_u32(phdr.p_offset);
            phdr.p_vaddr = phdr.p_vaddr.wrapping_add(self.image_base as u32);
            self.write_u32(phdr.p_vaddr);
            self.set_position(self.position() + 4);
            phdr.p_filesz = phdr.p_memsz;
            self.write_u32(phdr.p_filesz);
            st.phdrs[i] = phdr;
        }
    }

    fn fix_dynamic_section32(&mut self, st: &mut Elf32State) {
        for i in 0..st.dyns.len() {
            let pos = st.pt_dynamic.p_offset as u64 + i as u64 * 8 + 4;
            let mut dyn_ = st.dyns[i].clone();
            match dyn_.d_tag as i64 {
                DT_PLTGOT | DT_HASH | DT_STRTAB | DT_SYMTAB | DT_RELA | DT_INIT | DT_FINI
                | DT_REL | DT_JMPREL | DT_INIT_ARRAY | DT_FINI_ARRAY => {
                    dyn_.d_un = dyn_.d_un.wrapping_add(self.image_base as u32);
                    self.set_position(pos);
                    self.write_u32(dyn_.d_un);
                }
                _ => {}
            }
            st.dyns[i] = dyn_;
        }
    }

    fn dyn32(&self, tag: i64) -> Option<u32> {
        if let Kind::Elf32(st) = &self.kind {
            st.dyns
                .iter()
                .find(|x| x.d_tag as i64 == tag)
                .map(|x| x.d_un)
        } else {
            None
        }
    }

    fn read_symbol32(&mut self) -> Result<()> {
        let result: Result<Vec<Elf32Sym>> = (|| {
            let symbol_count: u32;
            if let Some(hash) = self.dyn32(DT_HASH) {
                let addr = self.map_vatr(hash as u64)?;
                self.set_position(addr);
                let _nbucket = self.read_u32()?;
                let nchain = self.read_u32()?;
                symbol_count = nchain;
            } else {
                let hash = self.dyn32(DT_GNU_HASH).ok_or_else(|| anyhow!("no hash"))?;
                let addr = self.map_vatr(hash as u64)?;
                self.set_position(addr);
                let nbuckets = self.read_u32()?;
                let symoffset = self.read_u32()?;
                let bloom_size = self.read_u32()?;
                let _bloom_shift = self.read_u32()?;
                let buckets_address = addr + 16 + (4 * bloom_size as u64);
                let buckets =
                    self.read_array_at(buckets_address, nbuckets as u64, |c| c.read_u32())?;
                let mut last_symbol = buckets.into_iter().max().unwrap_or(0);
                if last_symbol < symoffset {
                    symbol_count = symoffset;
                } else {
                    let chains_base = buckets_address + 4 * nbuckets as u64;
                    loop {
                        self.set_position(chains_base + (last_symbol - symoffset) as u64 * 4);
                        let chain_entry = self.read_u32()?;
                        last_symbol += 1;
                        if chain_entry & 1 != 0 {
                            break;
                        }
                    }
                    symbol_count = last_symbol;
                }
            }
            let dynsym = self.dyn32(DT_SYMTAB).ok_or_else(|| anyhow!("no symtab"))?;
            let dynsym_offset = self.map_vatr(dynsym as u64)?;
            self.read_array_at(dynsym_offset, symbol_count as u64, |c| {
                Ok(Elf32Sym {
                    st_name: c.read_u32()?,
                    st_value: c.read_u32()?,
                    st_size: c.read_u32()?,
                    st_info: c.read_u8()?,
                    st_other: c.read_u8()?,
                    st_shndx: c.read_u16()?,
                })
            })
        })();
        if let Kind::Elf32(st) = &mut self.kind {
            if let Ok(syms) = result {
                st.symbols = syms;
            }
        }
        Ok(())
    }

    fn relocation_processing32(&mut self) -> Result<()> {
        let result: Result<()> = (|| {
            let is_x86 = match &self.kind {
                Kind::Elf32(st) => st.ehdr.e_machine == EM_386,
                _ => false,
            };
            let reldyn = self.dyn32(DT_REL).ok_or_else(|| anyhow!("no DT_REL"))?;
            let reldyn_size = self.dyn32(DT_RELSZ).ok_or_else(|| anyhow!("no DT_RELSZ"))?;
            let reldyn_offset = self.map_vatr(reldyn as u64)?;
            let rel_table = self.read_array_at(reldyn_offset, (reldyn_size / 8) as u64, |c| {
                Ok(Elf32Rel {
                    r_offset: c.read_u32()?,
                    r_info: c.read_u32()?,
                })
            })?;
            let symbols = match &self.kind {
                Kind::Elf32(st) => st.symbols.clone(),
                _ => Vec::new(),
            };
            for rel in rel_table {
                let ty = rel.r_info & 0xff;
                let sym = (rel.r_info >> 8) as usize;
                let apply = (ty == R_386_32 && is_x86) || (ty == R_ARM_ABS32 && !is_x86);
                if apply {
                    if let Some(symbol) = symbols.get(sym) {
                        let pos = self.map_vatr(rel.r_offset as u64)?;
                        self.set_position(pos);
                        self.write_u32(symbol.st_value);
                    }
                }
            }
            Ok(())
        })();
        let _ = result;
        Ok(())
    }

    fn check_protection32(&self) -> Result<bool> {
        let mut found = false;
        if let Kind::Elf32(st) = &self.kind {
            if st.dyns.iter().any(|x| x.d_tag as i64 == DT_INIT) {
                found = true;
            }
            if let Some(dynstr) = self.dyn32(DT_STRTAB) {
                if let Ok(dynstr_offset) = self.map_vatr(dynstr as u64) {
                    for symbol in &st.symbols {
                        if let Ok(name) =
                            self.read_string_to_null(dynstr_offset + symbol.st_name as u64)
                        {
                            if name == "JNI_OnLoad" {
                                found = true;
                            }
                        }
                    }
                }
            }
            if st.shdrs.iter().any(|x| x.sh_type == SHT_LOUSER) {
                found = true;
            }
        }
        Ok(found)
    }

    fn check_section32(&mut self) -> bool {
        let result: Result<bool> = (|| {
            let (e_shoff, e_shnum, e_shstrndx) = match &self.kind {
                Kind::Elf32(st) => (st.ehdr.e_shoff, st.ehdr.e_shnum, st.ehdr.e_shstrndx),
                _ => return Ok(false),
            };
            let shdrs = self.read_array_at(e_shoff as u64, e_shnum as u64, |c| {
                Ok(Elf32Shdr {
                    sh_name: c.read_u32()?,
                    sh_type: c.read_u32()?,
                    sh_flags: c.read_u32()?,
                    sh_addr: c.read_u32()?,
                    sh_offset: c.read_u32()?,
                    sh_size: c.read_u32()?,
                    sh_link: c.read_u32()?,
                    sh_info: c.read_u32()?,
                    sh_addralign: c.read_u32()?,
                    sh_entsize: c.read_u32()?,
                })
            })?;
            let shstrndx = shdrs[e_shstrndx as usize].sh_offset;
            let mut names = Vec::new();
            for section in &shdrs {
                names.push(self.read_string_to_null(shstrndx as u64 + section.sh_name as u64)?);
            }
            if let Kind::Elf32(st) = &mut self.kind {
                st.shdrs = shdrs;
            }
            Ok(names.iter().any(|n| n == ".text"))
        })();
        result.unwrap_or(false)
    }

    // ELF64
    fn load_elf64(&mut self) -> Result<()> {
        let mut st = Elf64State::default();
        {
            let c = cur(&self.data, self.is32, self.pos.get());
            c.set_position(0);
            let _mag = c.read_u32()?;
            let _class = c.read_u8()?;
            let _data = c.read_u8()?;
            let _ver = c.read_u8()?;
            let _osabi = c.read_u8()?;
            let _abiver = c.read_u8()?;
            let _pad = c.read_bytes(7)?;
            let _etype = c.read_u16()?;
            st.ehdr.e_machine = c.read_u16()?;
            let _eversion = c.read_u32()?;
            let _entry = c.read_u64()?;
            st.ehdr.e_phoff = c.read_u64()?;
            st.ehdr.e_shoff = c.read_u64()?;
            let _flags = c.read_u32()?;
            let _ehsize = c.read_u16()?;
            let _phentsize = c.read_u16()?;
            st.ehdr.e_phnum = c.read_u16()?;
            let _shentsize = c.read_u16()?;
            st.ehdr.e_shnum = c.read_u16()?;
            st.ehdr.e_shstrndx = c.read_u16()?;
            for _ in 0..st.ehdr.e_phnum {
                c.set_position(st.ehdr.e_phoff + (st.phdrs.len() as u64) * 56);
                st.phdrs.push(Elf64Phdr {
                    p_type: c.read_u32()?,
                    p_flags: c.read_u32()?,
                    p_offset: c.read_u64()?,
                    p_vaddr: c.read_u64()?,
                    p_paddr: c.read_u64()?,
                    p_filesz: c.read_u64()?,
                    p_memsz: c.read_u64()?,
                    p_align: c.read_u64()?,
                });
            }
        }
        if self.is_dumped {
            self.fix_program_segment64(&mut st);
        }
        st.pt_dynamic = st
            .phdrs
            .iter()
            .find(|x| x.p_type == PT_DYNAMIC)
            .ok_or_else(|| anyhow!("ELF: no PT_DYNAMIC"))?
            .clone();
        {
            let count = st.pt_dynamic.p_filesz / 16;
            st.dyns = self.read_array_at(st.pt_dynamic.p_offset, count, |cc| {
                Ok(Elf64Dyn {
                    d_tag: cc.read_i64()?,
                    d_un: cc.read_u64()?,
                })
            })?;
        }
        if self.is_dumped {
            self.fix_dynamic_section64(&mut st);
        }
        self.kind = Kind::Elf64(st);
        self.read_symbol64()?;
        if !self.is_dumped {
            self.relocation_processing64()?;
            let _ = self.check_protection64()?;
        }
        Ok(())
    }

    fn fix_program_segment64(&mut self, st: &mut Elf64State) {
        for i in 0..st.phdrs.len() {
            let pos = st.ehdr.e_phoff + i as u64 * 56 + 8;
            let mut phdr = st.phdrs[i].clone();
            phdr.p_offset = phdr.p_vaddr;
            self.set_position(pos);
            self.write_u64(phdr.p_offset);
            phdr.p_vaddr = phdr.p_vaddr.wrapping_add(self.image_base);
            self.write_u64(phdr.p_vaddr);
            self.set_position(self.position() + 8);
            phdr.p_filesz = phdr.p_memsz;
            self.write_u64(phdr.p_filesz);
            st.phdrs[i] = phdr;
        }
    }

    fn fix_dynamic_section64(&mut self, st: &mut Elf64State) {
        for i in 0..st.dyns.len() {
            let pos = st.pt_dynamic.p_offset + i as u64 * 16 + 8;
            let mut dyn_ = st.dyns[i].clone();
            match dyn_.d_tag {
                DT_PLTGOT | DT_HASH | DT_STRTAB | DT_SYMTAB | DT_RELA | DT_INIT | DT_FINI
                | DT_REL | DT_JMPREL | DT_INIT_ARRAY | DT_FINI_ARRAY => {
                    dyn_.d_un = dyn_.d_un.wrapping_add(self.image_base);
                    self.set_position(pos);
                    self.write_u64(dyn_.d_un);
                }
                _ => {}
            }
            st.dyns[i] = dyn_;
        }
    }

    fn dyn64(&self, tag: i64) -> Option<u64> {
        if let Kind::Elf64(st) = &self.kind {
            st.dyns.iter().find(|x| x.d_tag == tag).map(|x| x.d_un)
        } else {
            None
        }
    }

    fn read_symbol64(&mut self) -> Result<()> {
        let result: Result<Vec<Elf64Sym>> = (|| {
            let symbol_count: u32;
            if let Some(hash) = self.dyn64(DT_HASH) {
                let addr = self.map_vatr(hash)?;
                self.set_position(addr);
                let _nbucket = self.read_u32()?;
                let nchain = self.read_u32()?;
                symbol_count = nchain;
            } else {
                let hash = self.dyn64(DT_GNU_HASH).ok_or_else(|| anyhow!("no hash"))?;
                let addr = self.map_vatr(hash)?;
                self.set_position(addr);
                let nbuckets = self.read_u32()?;
                let symoffset = self.read_u32()?;
                let bloom_size = self.read_u32()?;
                let _bloom_shift = self.read_u32()?;
                let buckets_address = addr + 16 + (8 * bloom_size as u64);
                let buckets =
                    self.read_array_at(buckets_address, nbuckets as u64, |c| c.read_u32())?;
                let mut last_symbol = buckets.into_iter().max().unwrap_or(0);
                if last_symbol < symoffset {
                    symbol_count = symoffset;
                } else {
                    let chains_base = buckets_address + 4 * nbuckets as u64;
                    loop {
                        self.set_position(chains_base + (last_symbol - symoffset) as u64 * 4);
                        let chain_entry = self.read_u32()?;
                        last_symbol += 1;
                        if chain_entry & 1 != 0 {
                            break;
                        }
                    }
                    symbol_count = last_symbol;
                }
            }
            let dynsym = self.dyn64(DT_SYMTAB).ok_or_else(|| anyhow!("no symtab"))?;
            let dynsym_offset = self.map_vatr(dynsym)?;
            self.read_array_at(dynsym_offset, symbol_count as u64, |c| {
                Ok(Elf64Sym {
                    st_name: c.read_u32()?,
                    st_info: c.read_u8()?,
                    st_other: c.read_u8()?,
                    st_shndx: c.read_u16()?,
                    st_value: c.read_u64()?,
                    st_size: c.read_u64()?,
                })
            })
        })();
        if let Kind::Elf64(st) = &mut self.kind {
            if let Ok(syms) = result {
                st.symbols = syms;
            }
        }
        Ok(())
    }

    fn relocation_processing64(&mut self) -> Result<()> {
        let result: Result<()> = (|| {
            let machine = match &self.kind {
                Kind::Elf64(st) => st.ehdr.e_machine,
                _ => 0,
            };
            let rela = self.dyn64(DT_RELA).ok_or_else(|| anyhow!("no DT_RELA"))?;
            let rela_size = self
                .dyn64(DT_RELASZ)
                .ok_or_else(|| anyhow!("no DT_RELASZ"))?;
            let rela_offset = self.map_vatr(rela)?;
            let rela_table = self.read_array_at(rela_offset, rela_size / 24, |c| {
                Ok(Elf64Rela {
                    r_offset: c.read_u64()?,
                    r_info: c.read_u64()?,
                    r_addend: c.read_i64()?,
                })
            })?;
            let symbols = match &self.kind {
                Kind::Elf64(st) => st.symbols.clone(),
                _ => Vec::new(),
            };
            for rela in rela_table {
                let ty = rela.r_info & 0xffffffff;
                let sym = (rela.r_info >> 32) as usize;
                let value: Option<u64> = match (ty, machine) {
                    (R_AARCH64_ABS64, EM_AARCH64) => symbols
                        .get(sym)
                        .map(|s| s.st_value.wrapping_add(rela.r_addend as u64)),
                    (R_AARCH64_RELATIVE, EM_AARCH64) => Some(rela.r_addend as u64),
                    (R_X86_64_64, EM_X86_64) => symbols
                        .get(sym)
                        .map(|s| s.st_value.wrapping_add(rela.r_addend as u64)),
                    (R_X86_64_RELATIVE, EM_X86_64) => Some(rela.r_addend as u64),
                    _ => None,
                };
                if let Some(v) = value {
                    let pos = self.map_vatr(rela.r_offset)?;
                    self.set_position(pos);
                    self.write_u64(v);
                }
            }
            Ok(())
        })();
        let _ = result;
        Ok(())
    }

    fn check_protection64(&self) -> Result<bool> {
        let mut found = false;
        if let Kind::Elf64(st) = &self.kind {
            if st.dyns.iter().any(|x| x.d_tag == DT_INIT) {
                found = true;
            }
            if let Some(dynstr) = self.dyn64(DT_STRTAB) {
                if let Ok(dynstr_offset) = self.map_vatr(dynstr) {
                    for symbol in &st.symbols {
                        if let Ok(name) =
                            self.read_string_to_null(dynstr_offset + symbol.st_name as u64)
                        {
                            if name == "JNI_OnLoad" {
                                found = true;
                            }
                        }
                    }
                }
            }
            if st.shdrs.iter().any(|x| x.sh_type == SHT_LOUSER) {
                found = true;
            }
        }
        Ok(found)
    }

    fn check_section64(&mut self) -> bool {
        let result: Result<bool> = (|| {
            let (e_shoff, e_shnum, e_shstrndx) = match &self.kind {
                Kind::Elf64(st) => (st.ehdr.e_shoff, st.ehdr.e_shnum, st.ehdr.e_shstrndx),
                _ => return Ok(false),
            };
            let shdrs = self.read_array_at(e_shoff, e_shnum as u64, |c| {
                Ok(Elf64Shdr {
                    sh_name: c.read_u32()?,
                    sh_type: c.read_u32()?,
                    sh_flags: c.read_u64()?,
                    sh_addr: c.read_u64()?,
                    sh_offset: c.read_u64()?,
                    sh_size: c.read_u64()?,
                    sh_link: c.read_u32()?,
                    sh_info: c.read_u32()?,
                    sh_addralign: c.read_u64()?,
                    sh_entsize: c.read_u64()?,
                })
            })?;
            let shstrndx = shdrs[e_shstrndx as usize].sh_offset;
            let mut names = Vec::new();
            for section in &shdrs {
                names.push(self.read_string_to_null(shstrndx + section.sh_name as u64)?);
            }
            if let Kind::Elf64(st) = &mut self.kind {
                st.shdrs = shdrs;
            }
            Ok(names.iter().any(|n| n == ".text"))
        })();
        result.unwrap_or(false)
    }

    /// Re-run loading after IsDumped/ImageBase were set.
    pub fn reload(&mut self) -> Result<()> {
        match &self.kind {
            Kind::Elf32(_) => self.load_elf32(),
            Kind::Elf64(_) => self.load_elf64(),
            _ => Ok(()),
        }
    }

    pub fn check_dump(&mut self) -> bool {
        match &self.kind {
            Kind::Elf32(_) | Kind::Elf64(_) => {
                let is32 = matches!(self.kind, Kind::Elf32(_));
                if is32 {
                    !self.check_section32()
                } else {
                    !self.check_section64()
                }
            }
            Kind::Pe(_) => {
                if self.is32 {
                    self.image_base != 0x10000000
                } else {
                    self.image_base != 0x180000000
                }
            }
            _ => false,
        }
    }
}
