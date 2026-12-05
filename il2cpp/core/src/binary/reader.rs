//! Shared binary reader: cursor primitives and address mapping.

use super::engine::{cur, Engine, Kind};
use crate::cursor::Cursor;
use anyhow::{anyhow, Result};

macro_rules! rd {
    ($e:expr, $m:ident) => {{
        let c = cur(&$e.data, $e.is32, $e.pos.get());
        let r = c.$m();
        $e.pos.set(c.position());
        r
    }};
}

impl Engine {
    pub fn position(&self) -> u64 {
        self.pos.get()
    }
    pub fn set_position(&self, p: u64) {
        self.pos.set(p);
    }
    pub fn len(&self) -> u64 {
        self.data.len() as u64
    }
    pub fn pointer_size(&self) -> u64 {
        if self.is32 {
            4
        } else {
            8
        }
    }
    pub fn read_u32(&self) -> Result<u32> {
        rd!(self, read_u32)
    }
    pub fn read_i32(&self) -> Result<i32> {
        rd!(self, read_i32)
    }
    pub fn read_u64(&self) -> Result<u64> {
        rd!(self, read_u64)
    }
    pub fn read_i64(&self) -> Result<i64> {
        rd!(self, read_i64)
    }
    pub fn read_bytes(&self, n: usize) -> Result<Vec<u8>> {
        let c = cur(&self.data, self.is32, self.pos.get());
        let r = c.read_bytes(n);
        self.pos.set(c.position());
        r
    }
    /// ReadUIntPtr — Macho64 overrides this (pointer fixup in __const/__data).
    pub fn read_string_to_null(&self, addr: u64) -> Result<String> {
        cur(&self.data, self.is32, self.pos.get()).read_string_to_null(addr)
    }
    pub fn write_u32(&mut self, v: u32) {
        let p = self.pos.get() as usize;
        if p + 4 <= self.data.len() {
            self.data[p..p + 4].copy_from_slice(&v.to_le_bytes());
        }
        self.pos.set((p + 4) as u64);
    }
    pub fn write_u64(&mut self, v: u64) {
        let p = self.pos.get() as usize;
        if p + 8 <= self.data.len() {
            self.data[p..p + 8].copy_from_slice(&v.to_le_bytes());
        }
        self.pos.set((p + 8) as u64);
    }
    pub fn set_properties(&mut self, version: f64, metadata_usages_count: i64) {
        self.version = version;
        self.metadata_usages_count = metadata_usages_count;
    }

    // address mapping
    pub fn map_vatr(&self, addr: u64) -> Result<u64> {
        match &self.kind {
            Kind::Elf32(st) => {
                let phdr = st
                    .phdrs
                    .iter()
                    .find(|x| {
                        addr >= x.p_vaddr as u64 && addr <= x.p_vaddr as u64 + x.p_memsz as u64
                    })
                    .ok_or_else(|| anyhow!("MapVATR: no segment for 0x{addr:x}"))?;
                Ok(addr - phdr.p_vaddr as u64 + phdr.p_offset as u64)
            }
            Kind::Elf64(st) => {
                let phdr = st
                    .phdrs
                    .iter()
                    .find(|x| addr >= x.p_vaddr && addr <= x.p_vaddr + x.p_memsz)
                    .ok_or_else(|| anyhow!("MapVATR: no segment for 0x{addr:x}"))?;
                Ok(addr - phdr.p_vaddr + phdr.p_offset)
            }
            Kind::Macho(st) => {
                let sec = st
                    .sections
                    .iter()
                    .find(|x| addr >= x.addr as u64 && addr <= x.addr as u64 + x.size as u64)
                    .ok_or_else(|| anyhow!("MapVATR: no section for 0x{addr:x}"))?;
                Ok(addr - sec.addr as u64 + sec.offset as u64)
            }
            Kind::Macho64(st) => {
                let sec = st
                    .sections
                    .iter()
                    .find(|x| addr >= x.addr && addr <= x.addr + x.size)
                    .ok_or_else(|| anyhow!("MapVATR: no section for 0x{addr:x}"))?;
                if sec.sectname == "__bss" {
                    return Err(anyhow!("MapVATR: __bss has no file data"));
                }
                Ok(addr - sec.addr + sec.offset as u64)
            }
            Kind::Pe(st) => {
                let addr2 = addr.wrapping_sub(self.image_base);
                let sec = st.sections.iter().find(|x| {
                    addr2 >= x.virtual_address as u64
                        && addr2 <= x.virtual_address as u64 + x.virtual_size as u64
                });
                match sec {
                    Some(s) => Ok(addr2 - s.virtual_address as u64 + s.pointer_to_raw_data as u64),
                    None => Ok(0),
                }
            }
            Kind::Nso(st) => {
                let segs = [&st.text, &st.rodata, &st.data, &st.bss];
                let seg = segs
                    .iter()
                    .find(|x| {
                        addr >= x.memory_offset as u64
                            && addr <= x.memory_offset as u64 + x.decompressed_size as u64
                    })
                    .ok_or_else(|| anyhow!("MapVATR: no segment for 0x{addr:x}"))?;
                Ok(addr - seg.memory_offset as u64 + seg.file_offset as u64)
            }
            Kind::Wasm(_) => Ok(addr),
        }
    }

    pub fn map_rtva(&self, addr: u64) -> Result<u64> {
        match &self.kind {
            Kind::Elf32(st) => {
                let phdr = st.phdrs.iter().find(|x| {
                    addr >= x.p_offset as u64 && addr <= x.p_offset as u64 + x.p_filesz as u64
                });
                match phdr {
                    Some(p) => Ok(addr - p.p_offset as u64 + p.p_vaddr as u64),
                    None => Ok(0),
                }
            }
            Kind::Elf64(st) => {
                let phdr = st
                    .phdrs
                    .iter()
                    .find(|x| addr >= x.p_offset && addr <= x.p_offset + x.p_filesz);
                match phdr {
                    Some(p) => Ok(addr - p.p_offset + p.p_vaddr),
                    None => Ok(0),
                }
            }
            Kind::Macho(st) => {
                let sec = st
                    .sections
                    .iter()
                    .find(|x| addr >= x.offset as u64 && addr <= x.offset as u64 + x.size as u64);
                match sec {
                    Some(s) => Ok(addr - s.offset as u64 + s.addr as u64),
                    None => Ok(0),
                }
            }
            Kind::Macho64(st) => {
                let sec = st
                    .sections
                    .iter()
                    .find(|x| addr >= x.offset as u64 && addr <= x.offset as u64 + x.size);
                match sec {
                    Some(s) => {
                        if s.sectname == "__bss" {
                            return Err(anyhow!("MapRTVA: __bss has no file data"));
                        }
                        Ok(addr - s.offset as u64 + s.addr)
                    }
                    None => Ok(0),
                }
            }
            Kind::Pe(st) => {
                let sec = st.sections.iter().find(|x| {
                    addr >= x.pointer_to_raw_data as u64
                        && addr <= x.pointer_to_raw_data as u64 + x.size_of_raw_data as u64
                });
                match sec {
                    Some(s) => Ok(addr - s.pointer_to_raw_data as u64
                        + s.virtual_address as u64
                        + self.image_base),
                    None => Ok(0),
                }
            }
            Kind::Nso(st) => {
                let segs = [&st.text, &st.rodata, &st.data, &st.bss];
                let seg = segs.iter().find(|x| {
                    addr >= x.file_offset as u64
                        && addr <= x.file_offset as u64 + x.decompressed_size as u64
                });
                match seg {
                    Some(s) => Ok(addr - s.file_offset as u64 + s.memory_offset as u64),
                    None => Ok(0),
                }
            }
            Kind::Wasm(_) => Ok(addr),
        }
    }

    pub fn get_rva(&self, pointer: u64) -> u64 {
        match &self.kind {
            Kind::Elf32(_) | Kind::Elf64(_) => {
                if self.is_dumped {
                    pointer.wrapping_sub(self.image_base)
                } else {
                    pointer
                }
            }
            Kind::Macho(_) | Kind::Macho64(_) => {
                let vm = match &self.kind {
                    Kind::Macho(s) => s.vmaddr,
                    Kind::Macho64(s) => s.vmaddr,
                    _ => unreachable!(),
                };
                pointer.wrapping_sub(vm)
            }
            Kind::Pe(_) => pointer.wrapping_sub(self.image_base),
            _ => pointer,
        }
    }

    /// MapVATR + read one value with a reader closure.
    pub fn map_vatr_read<T>(&self, addr: u64, f: impl Fn(&Cursor) -> Result<T>) -> Result<T> {
        let off = self.map_vatr(addr)?;
        let c = cur(&self.data, self.is32, self.pos.get());
        c.set_position(off);
        let r = f(&c);
        self.pos.set(c.position());
        r
    }
    /// MapVATR + read an array.
    pub fn map_vatr_array<T>(
        &self,
        addr: u64,
        count: u64,
        mut f: impl FnMut(&Cursor) -> Result<T>,
    ) -> Result<Vec<T>> {
        let off = self.map_vatr(addr)?;
        let c = cur(&self.data, self.is32, self.pos.get());
        c.set_position(off);
        let mut out = Vec::with_capacity(count.min(1_000_000) as usize);
        for _ in 0..count {
            out.push(f(&c)?);
        }
        self.pos.set(c.position());
        Ok(out)
    }
    pub fn map_vatr_u64_array(&self, addr: u64, count: u64) -> Result<Vec<u64>> {
        self.map_vatr_array(addr, count, |c| c.read_uptr())
    }
    pub fn map_vatr_u32_array(&self, addr: u64, count: u64) -> Result<Vec<u32>> {
        self.map_vatr_array(addr, count, |c| c.read_u32())
    }
    /// Read a value at a raw file offset (not VA).
    pub fn read_array_at<T>(
        &self,
        addr: u64,
        count: u64,
        mut f: impl FnMut(&Cursor) -> Result<T>,
    ) -> Result<Vec<T>> {
        let c = cur(&self.data, self.is32, self.pos.get());
        c.set_position(addr);
        let mut out = Vec::with_capacity(count.min(1_000_000) as usize);
        for _ in 0..count {
            out.push(f(&c)?);
        }
        self.pos.set(c.position());
        Ok(out)
    }
}
