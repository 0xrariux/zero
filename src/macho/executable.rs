// SPDX-License-Identifier: GPL-3.0-only
//! Read a thin MH_EXECUTE directly. Addresses precede the uniform
//! slide applied by dyld at load time.
use super::{Body, bytes, string, wide, word};
use std::collections::BTreeMap;

pub(crate) struct Image<'a> {
    base: usize,
    offset: usize,
    text: &'a [u8],
    symbols: BTreeMap<usize, Vec<&'a str>>,
}

impl<'a> Image<'a> {
    pub(crate) fn text(&self) -> (usize, &'a [u8]) {
        (self.base, self.text)
    }

    pub fn parse(file: &'a [u8]) -> Result<Self, String> {
        if word(file, 0)? != 0xfeedfacf
            || word(file, 4)? != 0x0100000c
            || word(file, 8)? != 0
            || word(file, 12)? != 2
        {
            return Err("expected a thin arm64 MH_EXECUTE image".into());
        }
        let mut cmds = bytes(file, 32, word(file, 20)?)?;
        let header = 32 + cmds.len();
        let mut section = None;
        let mut count = 0;
        let mut table = None;
        let mut end = 0;
        for _ in 0..word(file, 16)? {
            let size = word(cmds, 4)?;
            if size < 8 || !size.is_multiple_of(8) {
                return Err("invalid load command".into());
            }
            let cmd = bytes(cmds, 0, size)?;
            match word(cmd, 0)? {
                0x19 => {
                    let seg = string(bytes(cmd, 8, 16)?, 0)?;
                    let (va, mem, off, len) = (
                        wide(cmd, 24)?,
                        wide(cmd, 32)?,
                        wide(cmd, 40)?,
                        wide(cmd, 48)?,
                    );
                    bytes(file, off, len)?;
                    let sections = word(cmd, 64)?;
                    if size < 72
                        || (size - 72) / 80 != sections
                        || !(size - 72).is_multiple_of(80)
                        || va < end
                        || len > mem
                    {
                        return Err("ambiguous segments".into());
                    }
                    end = va.checked_add(mem).ok_or("segment end overflows")?;
                    for s in cmd[72..].as_chunks::<80>().0 {
                        count += 1;
                        if !s.starts_with(b"__text\0") {
                            continue;
                        }
                        let (base, n, at) = (wide(s, 32)?, wide(s, 40)?, word(s, 48)?);
                        if section.is_some()
                            || seg != "__TEXT"
                            || string(&s[16..32], 0)? != seg
                            || word(cmd, 56)? != 5
                            || word(cmd, 60)? != 5
                            || word(cmd, 68)? != 0
                            || word(s, 60)? != 0
                            || word(s, 64)? & 0x800000ff != 0x80000000
                            || at < header
                            || at < off
                            || base < va
                            || base - va != at - off
                            || (at - off).checked_add(n).is_none_or(|x| x > len)
                            || !(base | n | at).is_multiple_of(4)
                        {
                            return Err("ambiguous executable section or address mapping".into());
                        }
                        section = Some((count, base, at, bytes(file, at, n)?));
                    }
                }
                2 if size == 24 && table.is_none() => table = Some(cmd),
                2 | 0x21 | 0x2c => return Err("multiple tables or encrypted image".into()),
                0xb if word(cmd, 68)? != 0 || word(cmd, 76)? != 0 => {
                    return Err("dynamic relocation".into());
                }
                _ => (),
            }
            cmds = &cmds[size..];
        }
        if !cmds.is_empty() {
            return Err("incomplete load commands".into());
        }
        let (index, base, offset, text) = section.ok_or("missing code")?;
        let t = table.ok_or("missing LC_SYMTAB")?;
        let start = word(t, 8)?;
        let len = word(t, 12)?.checked_mul(16).ok_or("table too large")?;
        let entries = bytes(file, start, len)?;
        let strings = word(t, 16)?;
        if start < offset + text.len() || strings < start + len {
            return Err("overlapping tables".into());
        }
        let names = bytes(file, strings, word(t, 20)?)?;
        let mut symbols = BTreeMap::<_, Vec<_>>::new();
        for row in entries.as_chunks::<16>().0 {
            if row[4] & 0xee != 0x0e || row[5] as usize != index {
                continue;
            }
            let address = wide(row, 8)?;
            let label = string(names, word(row, 0)?)?;
            if address < base && label == "__mh_execute_header" {
                continue;
            }
            if !(base..=base + text.len()).contains(&address) || !address.is_multiple_of(4) {
                return Err("symbol outside text or misaligned".into());
            }
            symbols.entry(address).or_default().push(label);
        }
        Ok(Self {
            base,
            offset,
            text,
            symbols,
        })
    }

    pub fn function(&self, name: &str) -> Result<(usize, Body<'a>), String> {
        let (start, body, aliases) = self.named(name)?;
        if aliases.len() != 1 {
            return Err(format!("ambiguous symbol {name}"));
        }
        Ok((start, body))
    }
    // LLVM can merge probes. Require a unique requested name and
    // record all other names that share its address.
    pub fn named(&self, name: &str) -> Result<(usize, Body<'a>, &[&'a str]), String> {
        let mut found = self
            .symbols
            .iter()
            .filter(|(_, names)| names.contains(&name));
        let (&start, aliases) = found
            .next()
            .ok_or_else(|| format!("missing symbol {name}"))?;
        if aliases.iter().filter(|&&n| n == name).count() != 1
            || found.next().is_some()
            || start == self.base + self.text.len()
        {
            return Err(format!("empty or ambiguous symbol {name}"));
        }
        let end = self
            .symbols
            .range(start + 1..)
            .next()
            .map_or(self.base + self.text.len(), |(&a, _)| a);
        let pos = start - self.base;
        Ok((
            start,
            Body {
                offset: self.offset + pos,
                data: &self.text[pos..end - self.base],
            },
            aliases,
        ))
    }
}
