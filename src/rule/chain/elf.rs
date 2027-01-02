// SPDX-License-Identifier: GPL-3.0-only
//! Narrow ELF64 little-endian AArch64 reader. No native casts, no loader.
//! ET_REL is a single translation unit. ET_EXEC is statically linked.
//! The bare profile additionally accounts for the complete RX segment.
use super::*;

struct Section<'a> {
    name: &'a str,
    kind: u32,
    flags: u64,
    va: u64,
    off: usize,
    len: usize,
    align: u64,
    link: usize,
    info: usize,
    entsize: u64,
    data: &'a [u8],
}
#[derive(Serialize)]
struct Load {
    flags: u32,
    va: u64,
    off: usize,
    filesz: usize,
    memsz: u64,
    align: u64,
}

fn segments(b: &[u8], rel: bool, bare: bool) -> Result<Vec<Load>> {
    let off = u64at(b, 32)? as usize;
    let n = u16at(b, 56)? as usize;
    let mut loads = vec![];
    if rel {
        ensure(
            off == 0 && n == 0 && u16at(b, 54)? == 0,
            "ET_REL has segments",
        )?;
        return Ok(loads);
    }
    ensure(
        off == 64 && n > 0 && n <= 128 && u16at(b, 54)? == 56,
        "invalid program header table",
    )?;
    let mut end = 0;
    for p in slice(b, off, n * 56)?.as_chunks::<56>().0 {
        let kind = u32at(p, 0)?;
        let flags = u32at(p, 4)?;
        let (off, va) = (u64at(p, 8)? as usize, u64at(p, 16)?);
        let filesz = u64at(p, 32)? as usize;
        let memsz = u64at(p, 40)?;
        let align = u64at(p, 48)?;
        slice(b, off, filesz)?;
        let top = va.checked_add(memsz).ok_or("segment end overflows")?;
        ensure(
            filesz as u64 <= memsz && flags & !7 == 0,
            "invalid segment size or permissions",
        )?;
        if kind != 1 {
            ensure(
                !bare && matches!(kind, 6 | 7 | 0x6474e550..=0x6474e553) && flags & 1 == 0,
                "non-static, unknown or executable auxiliary segment",
            )?;
            continue;
        }
        ensure(
            align.is_power_of_two()
                && align >= 4096
                && va % align == off as u64 % align
                && va >= end
                && matches!(flags, 4..=6),
            "overlapping, misaligned or W+X PT_LOAD",
        )?;
        ensure(
            !bare || va == u64at(p, 24)?,
            "ambiguous physical address in standalone image",
        )?;
        end = top;
        loads.push(Load {
            flags,
            va,
            off,
            filesz,
            memsz,
            align,
        });
    }
    ensure(
        loads.iter().filter(|l| l.flags == 5).count() == 1 && (!bare || loads.len() == 1),
        "expected exactly one RX segment",
    )?;
    Ok(loads)
}

fn sections<'a>(b: &'a [u8], rel: bool, bare: bool, loads: &[Load]) -> Result<Vec<Section<'a>>> {
    let off = u64at(b, 40)? as usize;
    let n = u16at(b, 60)? as usize;
    let strings = u16at(b, 62)? as usize;
    let header = 64 + 56 * u16at(b, 56)? as usize;
    ensure(
        (2..=4096).contains(&n)
            && u16at(b, 58)? == 64
            && off >= header
            && off.is_multiple_of(8)
            && strings < n,
        "invalid section table",
    )?;
    let table = slice(b, off, n * 64)?;
    ensure(table[..64].iter().all(|&x| x == 0), "invalid null section")?;
    let strs = &table[strings * 64..][..64];
    ensure(u32at(strs, 4)? == 3, "missing section name table")?;
    let names = slice(b, u64at(strs, 24)? as usize, u64at(strs, 32)? as usize)?;
    let mut seen = BTreeSet::new();
    let mut ranges = vec![(0, header), (off, off + n * 64)];
    let mut out = vec![];
    for (i, s) in table.as_chunks::<64>().0.iter().enumerate() {
        let name = string(names, u32at(s, 0)? as usize)?;
        let kind = u32at(s, 4)?;
        let (flags, va, off, len) = (
            u64at(s, 8)?,
            u64at(s, 16)?,
            u64at(s, 24)? as usize,
            u64at(s, 32)? as usize,
        );
        let (link, info, align, entsize) = (
            u32at(s, 40)? as usize,
            u32at(s, 44)? as usize,
            u64at(s, 48)?,
            u64at(s, 56)?,
        );
        let top = va
            .checked_add(len as u64)
            .ok_or("section address overflows")?;
        ensure(
            seen.insert(name)
                && link < n
                && (i == 0
                    || (!name.is_empty()
                        && align.is_power_of_two()
                        && va % align == 0
                        && (kind == 8 || (off as u64).is_multiple_of(align)))),
            "duplicate section, invalid name or alignment",
        )?;
        let data = slice(b, off, if kind == 8 { 0 } else { len })?;
        if !data.is_empty() {
            ranges.push((off, off + len))
        }
        if rel || bare {
            let valid = match (name, kind) {
                ("", 0) => i == 0,
                (".text", 1) => flags == 6 && align == 4,
                (".symtab", 2) | (".strtab" | ".shstrtab", 3) => flags == 0,
                (".rela.text", 4) => rel && flags == 0x40,
                (".note.GNU-stack", 1) => rel && flags == 0 && len == 0,
                _ => false,
            };
            ensure(
                valid && (!rel || va == 0),
                &format!("unexplained section · {name} ({kind}/{flags:#x})"),
            )?;
        } else {
            ensure(
                !matches!(kind, 4 | 6 | 9 | 11 | 19)
                    && !name.starts_with(".rel.")
                    && !name.starts_with(".rela."),
                "relocation or dynamic section in static ET_EXEC",
            )?;
        }
        if flags & 4 != 0 {
            ensure(
                kind == 1 && flags & 7 == 6 && !data.is_empty() && align >= 4 && len % 4 == 0,
                "unsupported ELF code",
            )?;
        }
        if !rel && flags & 2 != 0 && len != 0 {
            let l = loads
                .iter()
                .find(|l| l.va <= va && top <= l.va + l.memsz)
                .ok_or_else(|| format!("{name} outside PT_LOAD"))?;
            ensure(
                (flags & 4 != 0) == (l.flags & 1 != 0)
                    && (flags & 1 == 0 || l.flags & 2 != 0)
                    && (kind == 8
                        || (off >= l.off
                            && (off - l.off) as u64 == va - l.va
                            && off + len <= l.off + l.filesz)),
                "section outside segment or incompatible permissions",
            )?;
        }
        out.push(Section {
            name,
            kind,
            flags,
            va,
            off,
            len,
            align,
            link,
            info,
            entsize,
            data,
        });
    }
    ranges.sort_unstable();
    ensure(
        ranges.windows(2).all(|p| p[0].1 <= p[1].0),
        "overlapping ELF file ranges",
    )?;
    if bare {
        ensure(
            ranges
                .windows(2)
                .all(|p| b[p[0].1..p[1].0].iter().all(|&x| x == 0))
                && ranges.last().unwrap().1 == b.len(),
            "unexplained bytes in standalone file",
        )?;
    }
    Ok(out)
}

pub(super) fn parse(b: &[u8], t: Target, units: &Units, object: Option<&str>) -> Result<Parsed> {
    let rel = object.is_some();
    let boot = t == Target::Boot && !rel;
    let bare = matches!(t, Target::Bare | Target::Boot);
    let h = slice(b, 0, 64)?;
    ensure(
        &h[..7] == b"\x7fELF\x02\x01\x01"
            && h[7..16].iter().all(|&x| x == 0)
            && u16at(h, 18)? == 183
            && u32at(h, 20)? == 1
            && u32at(h, 48)? == 0
            && u16at(h, 52)? == 64,
        "invalid little-endian AArch64 ELF64 header",
    )?;
    let typ = u16at(h, 16)?;
    if typ == 3 {
        return Err(
            "PIE/ET_DYN outside static profile, load bias and dynamic relocations unknown".into(),
        );
    }
    ensure(
        typ == if rel { 1 } else { 2 },
        "ELF type differs from profile",
    )?;
    let entry = u64at(h, 24)?;
    let loads = segments(b, rel, bare)?;
    let sections = sections(b, rel, bare, &loads)?;
    let find = |s: &str| {
        sections
            .iter()
            .position(|k| k.name == s)
            .ok_or_else(|| format!("missing {s}"))
    };
    let idx = find(".text")?;
    let text = &sections[idx];
    ensure(
        text.kind == 1 && text.flags == 6 && text.align >= 4,
        "invalid ELF .text",
    )?;
    if !boot && (rel || bare) {
        ensure(entry == 0, "nonzero entry outside Linux")?
    }
    if !rel {
        let rx = loads.iter().find(|l| l.flags == 5).unwrap();
        if bare {
            ensure(
                rx.va == text.va
                    && rx.off == text.off
                    && rx.filesz == text.len
                    && rx.memsz == text.len as u64,
                "unattributed RX range",
            )?;
        } else {
            ensure(
                (rx.va..rx.va + rx.filesz as u64).contains(&entry) && entry.is_multiple_of(4),
                "Linux entry outside code",
            )?
        }
    }
    let tab = find(".symtab")?;
    let syms = &sections[tab];
    let names = &sections[syms.link];
    ensure(
        syms.kind == 2
            && syms.entsize == 24
            && syms.len.is_multiple_of(24)
            && syms.len >= 24
            && names.kind == 3
            && syms.info <= syms.len / 24
            && syms.data[..24].iter().all(|&x| x == 0),
        "invalid ELF symbol table",
    )?;
    let mut bodies = BTreeMap::new();
    let mut undef = BTreeMap::new();
    let mut host_optional = vec![];
    let mut placements = BTreeMap::new();
    let mut marks = vec![];
    let mut others = vec![];
    for (i, s) in syms.data.as_chunks::<24>().0.iter().enumerate().skip(1) {
        let name = string(names.data, u32at(s, 0)? as usize)?;
        let sh = u16at(s, 6)? as usize;
        let start = u64at(s, 8)?;
        let size = u64at(s, 16)? as usize;
        let end = start
            .checked_add(size as u64)
            .ok_or("ELF symbol extent overflows")?;
        ensure(
            (sh < sections.len() || sh == 0xfff1) && (s[4] >> 4 == 0) == (i < syms.info),
            "invalid symbol section or binding",
        )?;
        if sh == 0 && !bare && !rel {
            // Static musl retains unresolved weak hooks and a local
            // hidden _DYNAMIC sentinel. They cannot resolve Zero calls.
            ensure(
                !units.contains_key(name)
                    && start == 0
                    && size == 0
                    && ((s[4] == 0x20 && s[5] == 0)
                        || (name == "_DYNAMIC" && s[4] == 0 && s[5] == 2)),
                &format!("strong or ambiguous Linux import · {name}"),
            )?;
            host_optional.push(name);
        } else if sh == 0 {
            ensure(
                rel && s[4] == 0x10
                    && s[5] == 0
                    && start == 0
                    && size == 0
                    && (units.contains_key(name)
                        || object.is_some_and(|key| match &units[key].code {
                            Code::Region(r) => r.delegate.as_deref() == Some(name),
                            Code::Entry(e) => e.region.as_deref() == Some(name),
                            _ => false,
                        }))
                    && !undef.values().any(|v| v == &name),
                &format!("unresolved or ambiguous symbol · {name}"),
            )?;
            undef.insert(i, name);
        } else if sh == idx
            && s[4] == 0
            && s[5] == 0
            && size == 0
            && (name == "$x" || name.starts_with("$x."))
        {
            marks.push(start)
        } else if boot && sh == 0xfff1 {
            ensure(
                s[4] == 0x10
                    && s[5] == 0
                    && size == 0
                    && entry::placement(units).get(name) == Some(&start)
                    && placements.insert(name, start).is_none(),
                &format!("invalid or unknown placement symbol · {name}"),
            )?;
        } else if units.contains_key(name) {
            ensure(
                sh == idx
                    && s[4] == 0x12
                    && s[5] == 0
                    && size != 0
                    && (size | start as usize).is_multiple_of(4)
                    && start >= text.va
                    && end <= text.va + text.len as u64
                    && object.is_none_or(|key| key == name),
                &format!("invalid bounds, type or visibility for {name}"),
            )?;
            let offset = text.off + (start - text.va) as usize;
            ensure(
                bodies
                    .insert(
                        name.to_string(),
                        Body {
                            offset,
                            start,
                            size,
                            relocations: BTreeMap::new(),
                        },
                    )
                    .is_none(),
                "duplicate symbol definition",
            )?;
        } else {
            ensure(!bare && !rel, &format!("unexplained symbol · {name}"))?;
            if sh == idx && !matches!(s[4] & 15, 3 | 4) {
                others.push((start, end))
            }
        }
    }
    ensure(
        bodies.len() == if rel { 1 } else { units.len() },
        "Zero export missing from .symtab",
    )?;
    if boot {
        ensure(
            placements == entry::placement(units),
            "incomplete placement symbols",
        )?;
        ensure(
            entry == bodies["_start"].start && text.va == entry::TEXT,
            "invalid entry point or text base",
        )?;
        ensure(
            entry::RAM + 0x200000 <= text.va
                && text.va + text.len as u64 <= entry::BOTTOM
                && entry::BOTTOM < entry::TOP
                && entry::TOP.is_multiple_of(16)
                && entry::TOP <= entry::INPUT
                && entry::INPUT.is_multiple_of(8)
                && entry::INPUT + entry::input_size(units) <= entry::RAM_END
                && entry::UART + 4096 <= entry::RAM,
            "overlapping, misaligned or overflowing region",
        )?;
    }
    let mut regions = bodies
        .values()
        .map(|r| (r.start, r.start + r.size as u64))
        .collect::<Vec<_>>();
    regions.sort_unstable();
    ensure(
        regions.windows(2).all(|p| p[0].1 <= p[1].0),
        "overlapping ELF functions",
    )?;
    for &(a, b) in &regions {
        ensure(
            others.iter().all(|&(i, j)| i >= b || (i < a && j <= a)),
            "alias or overlap with a Zero symbol",
        )?;
    }
    if bare || rel {
        marks.sort_unstable();
        ensure(
            marks == regions.iter().map(|p| p.0).collect::<Vec<_>>()
                && regions[0].0 == text.va
                && regions.last().unwrap().1 == text.va + text.len as u64
                && regions.windows(2).all(|p| p[0].1 == p[1].0),
            "ELF code bytes or symbols without provenance",
        )?;
    }
    if let Some(key) = object {
        let body = bodies
            .get_mut(key)
            .ok_or("object assigned to a different export")?;
        if let Ok(index) = find(".rela.text") {
            let rs = &sections[index];
            ensure(
                rs.link == tab
                    && rs.info == idx
                    && rs.entsize == 24
                    && rs.len.is_multiple_of(24)
                    && rs.len > 0,
                "invalid RELA table",
            )?;
            for r in rs.data.as_chunks::<24>().0 {
                let addr = u64at(r, 0)? as usize;
                let info = u64at(r, 8)?;
                let dest = undef
                    .get(&((info >> 32) as usize))
                    .ok_or("reference to a non-imported ELF symbol")?;
                ensure(
                    info as u32 == 283
                        && u64at(r, 16)? == 0
                        && addr.is_multiple_of(4)
                        && u32at(text.data, addr)? == 0x94000000
                        && body.relocations.insert(addr, dest.to_string()).is_none(),
                    "expected R_AARCH64_CALL26 on BL with zero addend",
                )?;
            }
        }
        ensure(
            undef
                .values()
                .all(|v| body.relocations.values().any(|d| d == v)),
            "unused ELF symbol",
        )?;
    }
    let sections=sections.iter().map(|s|json!({"name":s.name,"file_offset":s.off,"size":s.len,"address":s.va,"align":s.align,"flags":s.flags,"type":s.kind})).collect::<Vec<_>>();
    let mut info = json!({"format":if rel{"ET_REL"}else{"ET_EXEC"},"machine":"EM_AARCH64","entry":entry,
        "segments":loads,"sections":sections,"load_bias":if rel{None}else{Some(0)},"undefined":undef,"host_optional":host_optional,
        "relocation_type":if rel{Some("R_AARCH64_CALL26")}else{None}});
    if boot {
        info["placement"] = json!(placements);
        info["zero_fill_bytes"] = json!(0);
    }
    Ok(Parsed {
        bodies,
        info,
        host_text: (!bare && !rel).then(|| (text.va, text.data.into())),
    })
}
