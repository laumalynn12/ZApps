use super::*;

pub(super) struct Reader<'a> {
    pub(super) buf: &'a [u8],
    pub(super) pos: usize,
    pub(super) le: bool,
}

impl<'a> Reader<'a> {
    pub(super) fn new(buf: &'a [u8], le: bool) -> Self {
        Self { buf, pos: 0, le }
    }

    pub(super) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub(super) fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("dwarf overflow")?;
        let s = self.buf.get(self.pos..end).ok_or("dwarf eof")?;
        self.pos = end;
        Ok(s)
    }

    pub(super) fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    pub(super) fn uint(&mut self, n: usize) -> Result<u64, String> {
        let b = self.take(n)?;
        let mut v = 0u64;
        if self.le {
            for (i, &x) in b.iter().enumerate() {
                v |= (x as u64) << (i * 8);
            }
        } else {
            for &x in b {
                v = (v << 8) | x as u64;
            }
        }
        Ok(v)
    }

    pub(super) fn u16(&mut self) -> Result<u16, String> {
        Ok(self.uint(2)? as u16)
    }

    pub(super) fn u32(&mut self) -> Result<u32, String> {
        Ok(self.uint(4)? as u32)
    }

    pub(super) fn u64(&mut self) -> Result<u64, String> {
        self.uint(8)
    }

    pub(super) fn uleb(&mut self) -> Result<u64, String> {
        let mut v = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            if shift >= 64 {
                return Err("uleb overflow".into());
            }
            v |= ((byte & 0x7f) as u64) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        Ok(v)
    }

    pub(super) fn sleb(&mut self) -> Result<i64, String> {
        let mut v: i64 = 0;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            if shift >= 64 {
                return Err("sleb overflow".into());
            }
            v |= ((byte & 0x7f) as i64) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    v |= -1i64 << shift;
                }
                break;
            }
        }
        Ok(v)
    }

    pub(super) fn cstr(&mut self) -> Result<String, String> {
        let start = self.pos;
        match self.buf[start..].iter().position(|&b| b == 0) {
            Some(off) => {
                let s = String::from_utf8_lossy(&self.buf[start..start + off]).into_owned();
                self.pos = start + off + 1;
                Ok(s)
            }
            None => Err("dwarf cstr eof".into()),
        }
    }
}

pub(super) fn read_at(buf: &[u8], off: u64, n: usize, le: bool) -> Option<u64> {
    let start = usize::try_from(off).ok()?;
    let b = buf.get(start..start.checked_add(n)?)?;
    let mut v = 0u64;
    if le {
        for (i, &x) in b.iter().enumerate() {
            v |= (x as u64) << (i * 8);
        }
    } else {
        for &x in b {
            v = (v << 8) | x as u64;
        }
    }
    Some(v)
}

pub(super) fn read_offset(r: &mut Reader, dwarf64: bool) -> Result<u64, String> {
    if dwarf64 {
        r.u64()
    } else {
        Ok(r.u32()? as u64)
    }
}

pub(super) fn default_bases(dwarf64: bool) -> (usize, usize) {
    if dwarf64 {
        (16, 16)
    } else {
        (8, 8)
    }
}

#[derive(Debug, Clone)]
