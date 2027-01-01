// SPDX-License-Identifier: GPL-3.0-only
//! Strict little-endian arm64 MH_OBJECT reader. Since nlist_64 lacks
//! symbol sizes, require unambiguous external boundaries.
use std::collections::BTreeMap;

fn bytes(data: &[u8], at: usize, len: usize) -> Result<&[u8], String> {
    data.get(at..)
        .and_then(|d| d.get(..len))
        .ok_or_else(|| "truncated Mach-O or invalid range".into())
}
fn word(data: &[u8], at: usize) -> Result<usize, String> {
    let v = bytes(data, at, 4)?
        .try_into()
        .map_err(|_| "incomplete field")?;
    Ok(u32::from_le_bytes(v) as usize)
}
fn wide(data: &[u8], at: usize) -> Result<usize, String> {
    let v = bytes(data, at, 8)?
        .try_into()
        .map_err(|_| "incomplete field")?;
    usize::try_from(u64::from_le_bytes(v)).map_err(|_| "field too large".into())
}
fn string(data: &[u8], at: usize) -> Result<&str, String> {
    let rest = data.get(at..).ok_or("invalid string offset")?;
    let end = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or("unterminated name")?;
    std::str::from_utf8(&rest[..end]).map_err(|_| "invalid name".into())
}

pub struct Body<'a> {
    pub offset: usize,
    pub data: &'a [u8],
}

pub fn extract<'a>(file: &'a [u8], name: &str) -> Result<Body<'a>, String> {
    if word(file, 0)? != 0xfeedfacf
        || word(file, 4)? != 0x0100000c
        || word(file, 8)? != 0
        || word(file, 12)? != 1
    {
        return Err("expected a thin arm64 MH_OBJECT".into());
    }
    let mut cmds = bytes(file, 32, word(file, 20)?)?;
    let header_end = 32 + cmds.len();
    let mut segment = None;
    let mut table = None;
    for _ in 0..word(file, 16)? {
        let size = word(cmds, 4)?;
        if size < 8 || !size.is_multiple_of(8) {
            return Err("invalid load command size".into());
        }
        let cmd = bytes(cmds, 0, size)?;
        match word(cmd, 0)? {
            0x19 if segment.is_none() => {
                if size != 152 || word(cmd, 64)? != 1 {
                    return Err("expected a single supported code section".into());
                }
                let s = &cmd[72..];
                if string(&s[..16], 0)? != "__text"
                    || string(&s[16..32], 0)? != "__TEXT"
                    || word(s, 64)? & 0x800000ff != 0x80000000
                {
                    return Err("expected executable __TEXT,__text".into());
                }
                if word(s, 60)? != 0 {
                    return Err("relocation in code section".into());
                }
                let at = word(s, 48)?;
                let len = wide(s, 40)?;
                if wide(s, 32)? != 0
                    || wide(cmd, 24)? != 0
                    || wide(cmd, 32)? != len
                    || wide(cmd, 40)? != at
                    || wide(cmd, 48)? != len
                    || at < header_end
                    || !at.is_multiple_of(4)
                    || !len.is_multiple_of(4)
                {
                    return Err("invalid section bounds".into());
                }
                segment = Some((at, bytes(file, at, len)?));
            }
            2 if size == 24 && table.is_none() => table = Some(cmd),
            0xb if size == 80 => {
                if word(cmd, 68)? != 0 || word(cmd, 76)? != 0 {
                    return Err("dynamic relocation".into());
                }
            }
            0x32 if size >= 24 && word(cmd, 8)? == 1 => {}
            0x24 if size == 16 => {}
            other => return Err(format!("unsupported Mach-O command {other:#x}")),
        }
        cmds = &cmds[size..];
    }
    if !cmds.is_empty() {
        return Err("ambiguous end of load commands".into());
    }
    let (offset, text) = segment.ok_or("missing section")?;
    let sym = table.ok_or("missing symbol table")?;
    let start = word(sym, 8)?;
    let len = word(sym, 12)?.checked_mul(16).ok_or("table too large")?;
    let entries = bytes(file, start, len)?;
    let strings = word(sym, 16)?;
    if start < offset + text.len() || strings < start + len {
        return Err("overlapping tables".into());
    }
    let names = bytes(file, strings, word(sym, 20)?)?;
    let mut symbols = BTreeMap::new();
    let mut target = None;
    for e in entries.as_chunks::<16>().0 {
        let label = string(names, word(e, 0)?)?;
        let addr = wide(e, 8)?;
        if e[4] == 0x0e && e[5] == 1 && addr == 0 && label == "ltmp0" {
            continue;
        }
        if e[4] != 0x0f
            || e[5] != 1
            || e[6] != 0
            || e[7] != 0
            || !addr.is_multiple_of(4)
            || addr >= text.len()
            || symbols.insert(addr, label).is_some()
        {
            return Err(format!("ambiguous bounds or type for {label}"));
        }
        if label == name && target.replace(addr).is_some() {
            return Err("duplicate symbol".into());
        }
    }
    let pos = target.ok_or_else(|| format!("missing symbol {name}"))?;
    let end = symbols
        .range(pos + 1..)
        .next()
        .map_or(text.len(), |(&a, _)| a);
    Ok(Body {
        offset: offset + pos,
        data: &text[pos..end],
    })
}

pub(crate) mod executable;
