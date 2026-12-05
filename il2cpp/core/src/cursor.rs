//! A little-endian cursor over a byte slice with a mutable position
//! (interior mutability via Cell, so code sharing one cursor advances the
//! same position). Reads return anyhow errors instead of throwing.

use anyhow::{anyhow, Result};
use std::cell::Cell;

pub struct Cursor<'a> {
    pub data: &'a [u8],
    pub pos: Cell<u64>,
    pub is32: bool,
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8], is32: bool) -> Self {
        Cursor {
            data,
            pos: Cell::new(0),
            is32,
        }
    }

    pub fn position(&self) -> u64 {
        self.pos.get()
    }
    pub fn set_position(&self, p: u64) {
        self.pos.set(p);
    }
    pub fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn need(&self, n: usize) -> Result<usize> {
        let p = self.pos.get() as usize;
        if p.checked_add(n).is_none_or(|e| e > self.data.len()) {
            return Err(anyhow!(
                "read past end of stream at 0x{p:x} (need {n} bytes, len {})",
                self.data.len()
            ));
        }
        Ok(p)
    }

    pub fn read_bytes(&self, n: usize) -> Result<Vec<u8>> {
        let p = self.need(n)?;
        self.pos.set((p + n) as u64);
        Ok(self.data[p..p + n].to_vec())
    }

    pub fn read_u8(&self) -> Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }
    pub fn read_i8(&self) -> Result<i8> {
        Ok(self.read_u8()? as i8)
    }
    pub fn read_bool(&self) -> Result<bool> {
        Ok(self.read_u8()? != 0)
    }
    pub fn read_u16(&self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.read_bytes(2)?.try_into().unwrap()))
    }
    pub fn read_i16(&self) -> Result<i16> {
        Ok(self.read_u16()? as i16)
    }
    pub fn read_u32(&self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_bytes(4)?.try_into().unwrap()))
    }
    pub fn read_i32(&self) -> Result<i32> {
        Ok(self.read_u32()? as i32)
    }
    pub fn read_u64(&self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }
    pub fn read_i64(&self) -> Result<i64> {
        Ok(self.read_u64()? as i64)
    }
    pub fn read_f32(&self) -> Result<f32> {
        Ok(f32::from_le_bytes(self.read_bytes(4)?.try_into().unwrap()))
    }
    pub fn read_f64(&self) -> Result<f64> {
        Ok(f64::from_le_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }

    /// Pointer-sized unsigned read (4 bytes on 32-bit, 8 on 64-bit).
    pub fn read_uptr(&self) -> Result<u64> {
        if self.is32 {
            Ok(self.read_u32()? as u64)
        } else {
            self.read_u64()
        }
    }
    /// Pointer-sized signed read.
    pub fn read_iptr(&self) -> Result<i64> {
        if self.is32 {
            Ok(self.read_i32()? as i64)
        } else {
            self.read_i64()
        }
    }
    /// Variable-width metadata index: all-ones decodes to -1.
    pub fn read_index(&self, width: usize) -> Result<i32> {
        match width {
            1 => {
                let v = self.read_u8()?;
                Ok(if v == u8::MAX { -1 } else { v as i32 })
            }
            2 => {
                let v = self.read_u16()?;
                Ok(if v == u16::MAX { -1 } else { v as i32 })
            }
            _ => self.read_i32(),
        }
    }

    pub fn read_uleb128(&self) -> Result<u32> {
        let mut value = self.read_u8()? as u32;
        if value >= 0x80 {
            let mut bitshift = 0;
            value &= 0x7f;
            loop {
                let b = self.read_u8()?;
                bitshift += 7;
                value |= ((b & 0x7f) as u32) << bitshift;
                if b < 0x80 {
                    break;
                }
            }
        }
        Ok(value)
    }

    /// ECMA-335 / il2cpp compressed unsigned int.
    pub fn read_compressed_u32(&self) -> Result<u32> {
        let read = self.read_u8()?;
        if read & 0x80 == 0 {
            Ok(read as u32)
        } else if read & 0xC0 == 0x80 {
            let mut val = ((read & !0x80u8) as u32) << 8;
            val |= self.read_u8()? as u32;
            Ok(val)
        } else if read & 0xE0 == 0xC0 {
            let mut val = ((read & !0xC0u8) as u32) << 24;
            val |= (self.read_u8()? as u32) << 16;
            val |= (self.read_u8()? as u32) << 8;
            val |= self.read_u8()? as u32;
            Ok(val)
        } else if read == 0xF0 {
            self.read_u32()
        } else if read == 0xFE {
            Ok(u32::MAX - 1)
        } else if read == 0xFF {
            Ok(u32::MAX)
        } else {
            Err(anyhow!("Invalid compressed integer format"))
        }
    }

    pub fn read_compressed_i32(&self) -> Result<i32> {
        let encoded = self.read_compressed_u32()?;
        if encoded == u32::MAX {
            return Ok(i32::MIN);
        }
        let is_negative = encoded & 1 != 0;
        let encoded = encoded >> 1;
        if is_negative {
            Ok(-((encoded + 1) as i32))
        } else {
            Ok(encoded as i32)
        }
    }

    /// Read a NUL-terminated UTF-8 string at an absolute address.
    pub fn read_string_to_null(&self, addr: u64) -> Result<String> {
        let mut p = addr as usize;
        let mut bytes = Vec::new();
        while p < self.data.len() {
            let b = self.data[p];
            p += 1;
            if b == 0 {
                break;
            }
            bytes.push(b);
        }
        if p > self.data.len() {
            return Err(anyhow!("string read past end at 0x{addr:x}"));
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Read a UTF-8 string of exactly numChars characters.
    pub fn read_string_chars(&self, num_chars: usize) -> Result<String> {
        let start = self.pos.get() as usize;
        let avail = self.data.len().saturating_sub(start);
        let take = avail.min(num_chars * 4);
        let s = String::from_utf8_lossy(&self.data[start..start + take]);
        let s: String = s.chars().take(num_chars).collect();
        self.pos.set((start + s.len()) as u64);
        Ok(s)
    }
}

/// Escape a string for dump.cs output.
pub fn to_escaped_string(s: &str) -> String {
    let mut re = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\'' => re.push_str("\\'"),
            '"' => re.push_str("\\\""),
            '\\' => re.push_str("\\\\"),
            '\0' => re.push_str("\\0"),
            '\u{7}' => re.push_str("\\a"),
            '\u{8}' => re.push_str("\\b"),
            '\u{c}' => re.push_str("\\f"),
            '\n' => re.push_str("\\n"),
            '\r' => re.push_str("\\r"),
            '\t' => re.push_str("\\t"),
            '\u{b}' => re.push_str("\\v"),
            '\u{85}' => re.push_str("\\u0085"),
            '\u{2028}' => re.push_str("\\u2028"),
            '\u{2029}' => re.push_str("\\u2029"),
            _ => re.push(c),
        }
    }
    re
}

/// Version-range check (defaults 0..=f64::MAX).
pub fn in_version(version: f64, min: f64, max: f64) -> bool {
    version >= min && version <= max
}
