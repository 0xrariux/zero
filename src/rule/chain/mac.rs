// SPDX-License-Identifier: GPL-3.0-only
//! Apple relocatable objects have no symbol sizes. This profile requires
//! one external definition at zero, one executable section and CALL26 sites.
use super::*;

pub(super) fn linked(image: &[u8], units: &Units) -> Result<Parsed> {
    let mach = crate::macho::executable::Image::parse(image)?;
    let mut bodies = BTreeMap::new();
    for key in units.keys() {
        let (start, b) = mach.function(&Target::Mac.symbol(key))?;
        bodies.insert(
            key.clone(),
            Body {
                start: start as u64,
                offset: b.offset,
                size: b.data.len(),
                relocations: BTreeMap::new(),
            },
        );
    }
    let (base, text) = mach.text();
    Ok(Parsed {
        host_text: Some((base as u64, text.into())),
        bodies,
        info: json!({"format":"MH_EXECUTE","text":"__TEXT,__text RX","slide":"common","scope":"Zero exports"}),
    })
}

pub(super) fn object(b: &[u8], name: &str) -> Result<Parsed> {
    let h = slice(b, 0, 32)?;
    ensure(
        u32at(h, 0)? == 0xfeedfacf
            && u32at(h, 4)? == 0x0100000c
            && u32at(h, 8)? == 0
            && u32at(h, 12)? == 1,
        "expected arm64 MH_OBJECT",
    )?;
    let mut cmds = slice(b, 32, u32at(h, 20)? as usize)?;
    let limit = 32 + cmds.len();
    let (mut section, mut symbols) = (None, None);
    for _ in 0..u32at(h, 16)? {
        let n = u32at(cmds, 4)? as usize;
        ensure(n >= 8 && n.is_multiple_of(8), "malformed load command")?;
        let c = slice(cmds, 0, n)?;
        match u32at(c, 0)? {
            0x19 if n == 152 && section.is_none() => {
                let s = &c[72..];
                let len = u64at(s, 40)?;
                let off = u32at(s, 48)?;
                ensure(
                    u32at(c, 64)? == 1
                        && string(s, 0)? == "__text"
                        && string(s, 16)? == "__TEXT"
                        && u64at(c, 24)? == 0
                        && u64at(c, 32)? == len
                        && u64at(c, 40)? == off as u64
                        && u64at(c, 48)? == len
                        && u64at(s, 32)? == 0
                        && u32at(s, 52)? == 2
                        && u32at(s, 64)? & 0x800000ff == 0x80000000
                        && off as usize >= limit
                        && off % 4 == 0
                        && len > 0
                        && len % 4 == 0,
                    "ambiguous Mach-O section",
                )?;
                section = Some((
                    off as usize,
                    len as usize,
                    u32at(s, 56)? as usize,
                    u32at(s, 60)? as usize,
                ));
            }
            2 if n == 24 && symbols.is_none() => symbols = Some(c),
            0xb if n == 80 && u32at(c, 68)? == 0 && u32at(c, 76)? == 0 => (),
            0x32 if n >= 24 && u32at(c, 8)? == 1 => (),
            0x24 if n == 16 => (),
            _ => return Err("unsupported Mach-O command".into()),
        }
        cmds = &cmds[n..];
    }
    ensure(cmds.is_empty(), "incomplete Mach-O commands")?;
    let (offset, size, at, count) = section.ok_or("missing section")?;
    let code = slice(b, offset, size)?;
    let t = symbols.ok_or("missing Mach-O table")?;
    let pos = u32at(t, 8)? as usize;
    let strings = u32at(t, 16)? as usize;
    let sym = slice(b, pos, u32at(t, 12)? as usize * 16)?;
    let names = slice(b, strings, u32at(t, 20)? as usize)?;
    let rel = slice(b, at, count * 8)?;
    ensure(
        pos >= offset + size
            && strings >= pos + sym.len()
            && (count == 0 || (at >= offset + size && at + rel.len() <= pos)),
        "overlapping Mach-O tables",
    )?;
    let mut defined = false;
    let mut imports = BTreeMap::new();
    let mut labels = BTreeSet::new();
    for (i, s) in sym.as_chunks::<16>().0.iter().enumerate() {
        let label = string(names, u32at(s, 0)? as usize)?;
        ensure(
            labels.insert(label) && u64at(s, 8)? == 0 && u16at(s, 6)? == 0,
            "duplicate or displaced Mach-O symbol",
        )?;
        match (s[4], s[5]) {
            (0xe, 1) if label == "ltmp0" => (),
            (0xf, 1) if label == Target::Mac.symbol(name) => defined = true,
            (1, 0) if label.starts_with('_') => {
                imports.insert(i, &label[1..]);
            }
            _ => return Err(format!("unexpected Mach-O symbol · {label}")),
        }
    }
    ensure(defined, "missing Mach-O export")?;
    let mut relocations = BTreeMap::new();
    for r in rel.as_chunks::<8>().0 {
        let addr = u32at(r, 0)? as usize;
        let info = u32at(r, 4)?;
        let dest = imports
            .get(&(info as usize & 0xffffff))
            .ok_or("unknown Mach-O reference")?;
        ensure(
            info >> 24 == 0x2d
                && addr.is_multiple_of(4)
                && u32at(code, addr)? == 0x94000000
                && relocations.insert(addr, dest.to_string()).is_none(),
            "expected external ARM64_RELOC_BRANCH26 on BL",
        )?;
    }
    ensure(
        imports
            .values()
            .all(|v| relocations.values().any(|d| d == v)),
        "unused Mach-O import",
    )?;
    Ok(Parsed {
        host_text: None,
        bodies: BTreeMap::from([(
            name.into(),
            Body {
                offset,
                size,
                start: 0,
                relocations,
            },
        )]),
        info: json!({"format":"MH_OBJECT","alignment":4,"relocation_type":"ARM64_RELOC_BRANCH26"}),
    })
}
