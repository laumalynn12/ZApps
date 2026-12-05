//! PE binary loading.

use super::engine::{cur, Engine, Kind};
use anyhow::{anyhow, Result};

// Mirrors the on-disk layout; some fields are parsed but not consumed.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct PeSectionHeader {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub pointer_to_relocations: u32,
    pub pointer_to_linenumbers: u32,
    pub number_of_relocations: u16,
    pub number_of_linenumbers: u16,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Default)]
pub struct PeState {
    pub sections: Vec<PeSectionHeader>,
}

impl Engine {
    pub(crate) fn load_pe(&mut self) -> Result<()> {
        let c = cur(&self.data, self.is32, self.pos.get());
        c.set_position(0);
        let magic = c.read_u16()?;
        if magic != 0x5A4D {
            return Err(anyhow!("ERROR: Invalid PE file"));
        }
        c.set_position(0x3C);
        let lfanew = c.read_u32()?;
        c.set_position(lfanew as u64);
        if c.read_u32()? != 0x4550 {
            return Err(anyhow!("ERROR: Invalid PE file"));
        }
        let _machine = c.read_u16()?;
        let number_of_sections = c.read_u16()?;
        let _timestamp = c.read_u32()?;
        let _symtab = c.read_u32()?;
        let _nsyms = c.read_u32()?;
        let size_of_optional_header = c.read_u16()?;
        let _characteristics = c.read_u16()?;
        let pos = c.position();
        let opt_magic = c.read_u16()?;
        c.set_position(c.position() - 2);
        if opt_magic == 0x10b {
            self.is32 = true;
            // OptionalHeader32: skip to ImageBase at offset 28
            c.set_position(pos + 28);
            self.image_base = c.read_u32()? as u64;
        } else if opt_magic == 0x20b {
            self.is32 = false;
            c.set_position(pos + 24);
            self.image_base = c.read_u64()?;
        } else {
            return Err(anyhow!("Invalid Optional header magic {opt_magic}"));
        }
        c.set_position(pos + size_of_optional_header as u64);
        let mut sections = Vec::with_capacity(number_of_sections as usize);
        for _ in 0..number_of_sections {
            let mut name = [0u8; 8];
            name.copy_from_slice(&c.read_bytes(8)?);
            sections.push(PeSectionHeader {
                name,
                virtual_size: c.read_u32()?,
                virtual_address: c.read_u32()?,
                size_of_raw_data: c.read_u32()?,
                pointer_to_raw_data: c.read_u32()?,
                pointer_to_relocations: c.read_u32()?,
                pointer_to_linenumbers: c.read_u32()?,
                number_of_relocations: c.read_u16()?,
                number_of_linenumbers: c.read_u16()?,
                characteristics: c.read_u32()?,
            });
        }
        self.pos.set(c.position());
        self.kind = Kind::Pe(PeState { sections });
        Ok(())
    }
}
