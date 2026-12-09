use super::*;

pub(super) const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

pub(super) fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(HEX_DIGITS[(b >> 4) as usize] as char);
        s.push(HEX_DIGITS[(b & 15) as usize] as char);
    }
    s
}

pub(super) fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

pub(super) fn hex_val(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err("invalid hex digit".to_string()),
    }
}

pub(super) fn esc(s: &str) -> String {
    if s.is_empty() {
        return "-".to_string();
    }
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX_DIGITS[(b >> 4) as usize] as char);
            out.push(HEX_DIGITS[(b & 15) as usize] as char);
        }
    }
    out
}

pub(super) fn unesc(s: &str) -> Result<String, String> {
    if s == "-" {
        return Ok(String::new());
    }
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated escape".to_string());
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

pub(super) fn join_esc(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_string()
    } else {
        items.iter().map(|s| esc(s)).collect::<Vec<_>>().join(",")
    }
}

pub(super) fn split_esc(s: &str) -> Result<Vec<String>, String> {
    if s == "-" {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in s.split(',') {
        out.push(unesc(part)?);
    }
    Ok(out)
}

pub fn serialize_signatures(items: &[SignItem]) -> String {
    let mut out = String::from("zapp-sign-v1\n");
    for item in items {
        out.push_str(&format!(
            "@ {} {} {} {} {} {},{},{},{},{} {} {}\n",
            esc(&item.name),
            esc(&item.raw_name),
            esc(&item.demangled),
            item.addr,
            item.size,
            item.graph.cc,
            item.graph.nbbs,
            item.graph.edges,
            item.graph.ebbs,
            item.graph.bbsum,
            item.bbhash,
            join_esc(&item.collisions)
        ));
        out.push_str(&format!("bytes {}\n", hex_encode(&item.bytes)));
        out.push_str(&format!("mask {}\n", hex_encode(&item.mask)));
        out.push_str(&format!("refs {}\n", join_esc(&item.refs)));
        out.push_str(&format!("xrefs {}\n", join_esc(&item.xrefs)));
    }
    out
}

pub fn parse_signatures(text: &str) -> Result<Vec<SignItem>, String> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.first().copied() != Some("zapp-sign-v1") {
        return Err("missing zapp-sign-v1 header".to_string());
    }
    let mut items = Vec::new();
    let mut idx = 1usize;
    while idx < lines.len() {
        let line = lines[idx];
        if line.is_empty() {
            idx += 1;
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 9 || fields[0] != "@" {
            return Err(format!("line {}: malformed item header", idx + 1));
        }
        let addr: u64 = fields[4]
            .parse()
            .map_err(|_| format!("line {}: bad addr", idx + 1))?;
        let size: usize = fields[5]
            .parse()
            .map_err(|_| format!("line {}: bad size", idx + 1))?;
        let graph_parts: Vec<&str> = fields[6].split(',').collect();
        if graph_parts.len() != 5 {
            return Err(format!("line {}: bad graph", idx + 1));
        }
        let mut nums = [0i64; 5];
        for (k, part) in graph_parts.iter().enumerate() {
            nums[k] = part
                .parse()
                .map_err(|_| format!("line {}: bad graph number", idx + 1))?;
        }
        let graph = SignGraph {
            cc: nums[0] as i32,
            nbbs: nums[1] as i32,
            edges: nums[2] as i32,
            ebbs: nums[3] as i32,
            bbsum: nums[4] as usize,
        };
        let name = unesc(fields[1])?;
        let raw_name = unesc(fields[2])?;
        let demangled = unesc(fields[3])?;
        let bbhash = fields[7].to_string();
        let collisions = split_esc(fields[8])?;

        let bytes_line = lines
            .get(idx + 1)
            .ok_or_else(|| "truncated item".to_string())?;
        let mask_line = lines
            .get(idx + 2)
            .ok_or_else(|| "truncated item".to_string())?;
        let refs_line = lines
            .get(idx + 3)
            .ok_or_else(|| "truncated item".to_string())?;
        let xrefs_line = lines
            .get(idx + 4)
            .ok_or_else(|| "truncated item".to_string())?;
        let bytes_hex = bytes_line
            .strip_prefix("bytes ")
            .ok_or_else(|| format!("line {}: expected bytes", idx + 2))?;
        let mask_hex = mask_line
            .strip_prefix("mask ")
            .ok_or_else(|| format!("line {}: expected mask", idx + 3))?;
        let refs_part = refs_line
            .strip_prefix("refs ")
            .ok_or_else(|| format!("line {}: expected refs", idx + 4))?;
        let xrefs_part = xrefs_line
            .strip_prefix("xrefs ")
            .ok_or_else(|| format!("line {}: expected xrefs", idx + 5))?;
        let bytes = hex_decode(bytes_hex)?;
        let mask = hex_decode(mask_hex)?;
        if bytes.len() != mask.len() || bytes.len() != size {
            return Err(format!("line {}: size mismatch", idx + 1));
        }
        items.push(SignItem {
            name,
            raw_name,
            demangled,
            addr,
            size,
            bytes,
            mask,
            graph,
            bbhash,
            refs: split_esc(refs_part)?,
            xrefs: split_esc(xrefs_part)?,
            collisions,
        });
        idx += 5;
    }
    Ok(items)
}

#[cfg(test)]
