//! NSO binary loading and decompression.

use super::elf::{
    Elf64Dyn, Elf64Rela, Elf64Sym, DT_GNU_HASH, DT_HASH, DT_RELA, DT_RELASZ, DT_SYMTAB,
    R_AARCH64_ABS64, R_AARCH64_RELATIVE,
};
use super::engine::{Engine, Kind};
use crate::cursor::Cursor;
use anyhow::{anyhow, Result};

#[derive(Debug, Clone, Default)]
pub struct NsoSegmentHeader {
    pub file_offset: u32,
    pub memory_offset: u32,
    pub decompressed_size: u32,
}

#[derive(Debug, Clone, Default)]
pub struct NsoState {
    pub text: NsoSegmentHeader,
    pub rodata: NsoSegmentHeader,
    pub data: NsoSegmentHeader,
    pub bss: NsoSegmentHeader,
    pub dyns: Vec<Elf64Dyn>,
    pub symbols: Vec<Elf64Sym>,
}

impl Engine {
    pub(crate) fn load_nso(&mut self) -> Result<()> {
        // Only called for uncompressed NSO (from_bytes decompresses first).
        let state = {
            let st = match &self.kind {
                Kind::Nso(s) => s.clone(),
                _ => return Err(anyhow!("NSO: bad kind")),
            };
            let text_off = st.text.file_offset as u64;
            self.set_position(text_off + 4);
            let mod_offset = self.read_u32()? as u64;
            self.set_position(text_off + mod_offset + 4);
            let dynamic_offset = self.read_u32()? as u64 + mod_offset;
            let bss_start = self.read_u32()?;
            let bss_end = self.read_u32()?;
            let mut st = st;
            st.bss = NsoSegmentHeader {
                file_offset: bss_start,
                memory_offset: bss_start,
                decompressed_size: bss_end.wrapping_sub(bss_start),
            };
            let max_size = (st.data.memory_offset + st.data.decompressed_size
                - dynamic_offset as u32) as u64
                / 16;
            let dyn_pos = self.map_vatr(dynamic_offset)?;
            self.set_position(dyn_pos);
            let mut dyns = Vec::new();
            for _ in 0..max_size {
                let d = Elf64Dyn {
                    d_tag: self.read_i64()?,
                    d_un: self.read_u64()?,
                };
                if d.d_tag == 0 {
                    break;
                }
                dyns.push(d);
            }
            st.dyns = dyns.clone();
            st
        };
        self.kind = Kind::Nso(state);
        self.read_symbol_nso()?;
        self.relocation_processing_nso()?;
        Ok(())
    }

    fn read_symbol_nso(&mut self) -> Result<()> {
        let result: Result<Vec<Elf64Sym>> = (|| {
            let dyns = match &self.kind {
                Kind::Nso(st) => st.dyns.clone(),
                _ => Vec::new(),
            };
            let symbol_count: u32;
            if let Some(hash) = dyns.iter().find(|x| x.d_tag == DT_HASH) {
                let addr = self.map_vatr(hash.d_un)?;
                self.set_position(addr);
                let _nbucket = self.read_u32()?;
                let nchain = self.read_u32()?;
                symbol_count = nchain;
            } else {
                let hash = dyns
                    .iter()
                    .find(|x| x.d_tag == DT_GNU_HASH)
                    .ok_or_else(|| anyhow!("no hash"))?;
                let addr = self.map_vatr(hash.d_un)?;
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
            let dynsym = dyns
                .iter()
                .find(|x| x.d_tag == DT_SYMTAB)
                .ok_or_else(|| anyhow!("no symtab"))?;
            let dynsym_offset = self.map_vatr(dynsym.d_un)?;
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
        if let Kind::Nso(st) = &mut self.kind {
            if let Ok(syms) = result {
                st.symbols = syms;
            }
        }
        Ok(())
    }

    fn relocation_processing_nso(&mut self) -> Result<()> {
        let result: Result<()> = (|| {
            let (dyns, symbols) = match &self.kind {
                Kind::Nso(st) => (st.dyns.clone(), st.symbols.clone()),
                _ => (Vec::new(), Vec::new()),
            };
            let rela = dyns
                .iter()
                .find(|x| x.d_tag == DT_RELA)
                .ok_or_else(|| anyhow!("no DT_RELA"))?;
            let rela_size = dyns
                .iter()
                .find(|x| x.d_tag == DT_RELASZ)
                .ok_or_else(|| anyhow!("no DT_RELASZ"))?;
            let rela_offset = self.map_vatr(rela.d_un)?;
            let rela_table = self.read_array_at(rela_offset, rela_size.d_un / 24, |c| {
                Ok(Elf64Rela {
                    r_offset: c.read_u64()?,
                    r_info: c.read_u64()?,
                    r_addend: c.read_i64()?,
                })
            })?;
            for rela in rela_table {
                let ty = rela.r_info & 0xffffffff;
                let sym = (rela.r_info >> 32) as usize;
                match ty {
                    R_AARCH64_ABS64 => {
                        if let Some(symbol) = symbols.get(sym) {
                            let pos = self.map_vatr(rela.r_offset)?;
                            self.set_position(pos);
                            self.write_u64(symbol.st_value.wrapping_add(rela.r_addend as u64));
                        }
                    }
                    R_AARCH64_RELATIVE => {
                        let pos = self.map_vatr(rela.r_offset)?;
                        self.set_position(pos);
                        self.write_u64(rela.r_addend as u64);
                    }
                    _ => {}
                }
            }
            Ok(())
        })();
        let _ = result;
        Ok(())
    }
}

/// Parsed NSO header.
pub struct NsoParsed {
    pub state: NsoState,
    pub compressed: bool,
    pub text_compressed_size: u32,
    pub rodata_compressed_size: u32,
    pub data_compressed_size: u32,
    pub module_offset: u32,
    pub module_file_size: u32,
}

impl NsoParsed {
    pub fn parse(data: &[u8]) -> Result<NsoParsed> {
        let c = Cursor::new(data, false);
        let magic = c.read_u32()?;
        let _version = c.read_u32()?;
        let _reserved = c.read_u32()?;
        let flags = c.read_u32()?;
        let text = NsoSegmentHeader {
            file_offset: c.read_u32()?,
            memory_offset: c.read_u32()?,
            decompressed_size: c.read_u32()?,
        };
        let module_offset = c.read_u32()?;
        let rodata = NsoSegmentHeader {
            file_offset: c.read_u32()?,
            memory_offset: c.read_u32()?,
            decompressed_size: c.read_u32()?,
        };
        let module_file_size = c.read_u32()?;
        let data_seg = NsoSegmentHeader {
            file_offset: c.read_u32()?,
            memory_offset: c.read_u32()?,
            decompressed_size: c.read_u32()?,
        };
        let bss_size = c.read_u32()?;
        let _digest = c.read_bytes(0x20)?;
        let text_cs = c.read_u32()?;
        let rodata_cs = c.read_u32()?;
        let data_cs = c.read_u32()?;
        let _ = magic;
        let _ = bss_size;
        Ok(NsoParsed {
            state: NsoState {
                text,
                rodata,
                data: data_seg,
                bss: NsoSegmentHeader::default(),
                dyns: vec![],
                symbols: vec![],
            },
            compressed: (flags & 1) != 0 || (flags & 2) != 0 || (flags & 4) != 0,
            text_compressed_size: text_cs,
            rodata_compressed_size: rodata_cs,
            data_compressed_size: data_cs,
            module_offset,
            module_file_size,
        })
    }

    /// NSO.UnCompress: rebuild the file with decompressed segments and Flags=0.
    pub fn uncompress(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut w32 = |v: u32| out.extend_from_slice(&v.to_le_bytes());
        let ro_offset = self.state.text.file_offset + self.state.text.decompressed_size;
        let data_offset = ro_offset + self.state.rodata.decompressed_size;
        w32(0x304F534E);
        w32(0);
        w32(0);
        w32(0); // Flags
        w32(self.state.text.file_offset);
        w32(self.state.text.memory_offset);
        w32(self.state.text.decompressed_size);
        w32(self.module_offset);
        w32(ro_offset);
        w32(self.state.rodata.memory_offset);
        w32(self.state.rodata.decompressed_size);
        w32(self.module_file_size);
        w32(data_offset);
        w32(self.state.data.memory_offset);
        w32(self.state.data.decompressed_size);
        // BssSize + Digest + sizes + padding + extents + hashes: copy verbatim from the input header
        // Header layout after DataSegment: BssSize(4) Digest(32) TextCS(4) RoDataCS(4) DataCS(4) Padding(28) APIInfo(8) DynStr(8) DynSym(8) TextHash(32) RoDataHash(32) DataHash(32)
        let rest_start = 0x60; // offset of BssSize in the header
        out.extend_from_slice(&data[rest_start..0x100]);
        // pad up to text file offset
        while out.len() < self.state.text.file_offset as usize {
            out.push(0);
        }
        let flags = self.compressed_flags(data);
        let mut pos = self.state.text.file_offset as usize;
        for (i, (seg, csize, is_comp)) in [
            (&self.state.text, self.text_compressed_size, flags.0),
            (&self.state.rodata, self.rodata_compressed_size, flags.1),
            (&self.state.data, self.data_compressed_size, flags.2),
        ]
        .iter()
        .enumerate()
        {
            let _ = i;
            let comp = &data[pos..pos + *csize as usize];
            if *is_comp {
                let mut dec = vec![0u8; seg.decompressed_size as usize];
                let n = lz4_flex::block::decompress_into(comp, &mut dec)
                    .map_err(|e| anyhow!("LZ4 decompress failed: {e}"))?;
                dec.truncate(n);
                // decompress_into may return fewer bytes if the block is short; pad with zeros to declared size
                dec.resize(seg.decompressed_size as usize, 0);
                out.extend_from_slice(&dec);
            } else {
                out.extend_from_slice(comp);
            }
            pos += *csize as usize;
        }
        Ok(out)
    }

    fn compressed_flags(&self, data: &[u8]) -> (bool, bool, bool) {
        let flags = u32::from_le_bytes(data[12..16].try_into().unwrap_or([0; 4]));
        ((flags & 1) != 0, (flags & 2) != 0, (flags & 4) != 0)
    }
}
