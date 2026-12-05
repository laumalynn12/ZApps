//! Mach-O binary loading.

use super::engine::{cur, Engine, Kind};
use anyhow::Result;

#[derive(Debug, Clone, Default)]
pub struct MachoSection {
    pub sectname: String,
    pub addr: u32,
    pub size: u32,
    pub offset: u32,
    pub flags: u32,
}
#[derive(Debug, Clone, Default)]
pub struct MachoSection64 {
    pub sectname: String,
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, Default)]
pub struct MachoState {
    pub sections: Vec<MachoSection>,
    pub vmaddr: u64,
}
#[derive(Debug, Clone, Default)]
pub struct Macho64State {
    pub sections: Vec<MachoSection64>,
    pub vmaddr: u64,
}

impl Engine {
    pub(crate) fn load_macho64(&mut self) -> Result<()> {
        let mut st = Macho64State::default();
        let c = cur(&self.data, self.is32, self.pos.get());
        c.set_position(16);
        let ncmds = c.read_u32()?;
        c.set_position(c.position() + 12);
        for _ in 0..ncmds {
            let pos = c.position();
            let cmd = c.read_u32()?;
            let cmdsize = c.read_u32()?;
            match cmd {
                0x19 => {
                    let segname = String::from_utf8_lossy(&c.read_bytes(16)?)
                        .trim_end_matches('\0')
                        .to_string();
                    if segname == "__TEXT" {
                        st.vmaddr = c.read_u64()?;
                    } else {
                        c.set_position(c.position() + 8);
                    }
                    c.set_position(c.position() + 32);
                    let nsects = c.read_u32()?;
                    c.set_position(c.position() + 4);
                    for _ in 0..nsects {
                        let mut section = MachoSection64 {
                            sectname: String::from_utf8_lossy(&c.read_bytes(16)?)
                                .trim_end_matches('\0')
                                .to_string(),
                            ..Default::default()
                        };
                        c.set_position(c.position() + 16);
                        section.addr = c.read_u64()?;
                        section.size = c.read_u64()?;
                        section.offset = c.read_u32()?;
                        c.set_position(c.position() + 12);
                        section.flags = c.read_u32()?;
                        c.set_position(c.position() + 12);
                        st.sections.push(section);
                    }
                }
                0x2C => {
                    c.set_position(c.position() + 8);
                    let crypt_id = c.read_u32()?;
                    if crypt_id != 0 {
                        self.encrypted_warning = true;
                    }
                }
                _ => {}
            }
            c.set_position(pos + cmdsize as u64);
        }
        self.pos.set(c.position());
        self.kind = Kind::Macho64(st);
        Ok(())
    }

    pub(crate) fn load_macho32(&mut self) -> Result<()> {
        let mut st = MachoState::default();
        let c = cur(&self.data, self.is32, self.pos.get());
        c.set_position(16);
        let ncmds = c.read_u32()?;
        c.set_position(c.position() + 8);
        for _ in 0..ncmds {
            let pos = c.position();
            let cmd = c.read_u32()?;
            let cmdsize = c.read_u32()?;
            match cmd {
                1 => {
                    let segname = String::from_utf8_lossy(&c.read_bytes(16)?)
                        .trim_end_matches('\0')
                        .to_string();
                    if segname == "__TEXT" {
                        st.vmaddr = c.read_u32()? as u64;
                    } else {
                        c.set_position(c.position() + 4);
                    }
                    c.set_position(c.position() + 20);
                    let nsects = c.read_u32()?;
                    c.set_position(c.position() + 4);
                    for _ in 0..nsects {
                        let mut section = MachoSection {
                            sectname: String::from_utf8_lossy(&c.read_bytes(16)?)
                                .trim_end_matches('\0')
                                .to_string(),
                            ..Default::default()
                        };
                        c.set_position(c.position() + 16);
                        section.addr = c.read_u32()?;
                        section.size = c.read_u32()?;
                        section.offset = c.read_u32()?;
                        c.set_position(c.position() + 12);
                        section.flags = c.read_u32()?;
                        c.set_position(c.position() + 8);
                        st.sections.push(section);
                    }
                }
                0x21 => {
                    c.set_position(c.position() + 8);
                    let crypt_id = c.read_u32()?;
                    if crypt_id != 0 {
                        self.encrypted_warning = true;
                    }
                }
                _ => {}
            }
            c.set_position(pos + cmdsize as u64);
        }
        self.pos.set(c.position());
        self.kind = Kind::Macho(st);
        Ok(())
    }
}
