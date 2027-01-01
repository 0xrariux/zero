// SPDX-License-Identifier: GPL-3.0-only
//! A single copy kernel shared by the three calling conventions.
use super::*;
use crate::source::chain::region::{Kind, Region, Slot};
use std::fmt::Write as _;
use std::io::{BufRead, Write};

fn load(out: &mut String, rd: u16, (off, width): Slot) {
    let op = match width {
        2 => "ldrh w",
        4 => "ldr w",
        8 => "ldr x",
        _ => unreachable!(),
    };
    writeln!(out, "    {op}{rd}, [x7, #{off}]").unwrap();
}

pub(super) fn assembly(t: Target, r: &Region) -> String {
    let mut out = String::new();
    if let Some(key) = r.validator() {
        out.push_str("    stp x29, x30, [sp, #-64]!\n    mov x29, sp\n    str x0, [sp, #16]\n");
        let last = if r.kind == Kind::Payload { 6 } else { 4 };
        for i in 2..=last {
            writeln!(out, "    str x{i}, [sp, #{}]", 8 * (i + 1)).unwrap();
        }
        if r.kind == Kind::Payload {
            out.push_str("    mov x2, x5\n");
        }
        writeln!(
            out,
            "    bl {}\n    cmp x0, #1\n    b.ne 9f\n    ldr x7, [sp, #16]",
            t.symbol(key)
        )
        .unwrap();
        for i in 2..=last {
            let dst = if r.kind == Kind::Payload { i - 2 } else { i };
            writeln!(out, "    ldr x{dst}, [sp, #{}]", 8 * (i + 1)).unwrap();
        }
        load(&mut out, 5, r.offset.unwrap());
        if let Some((start, width)) = r.field_source {
            writeln!(
                out,
                "    add x0, x7, #{start}\n    movz x1, #{width}\n    movz x6, #{width}"
            )
            .unwrap();
        } else {
            load(&mut out, 6, r.count.unwrap());
        }
    }

    if let Some(key) = &r.delegate {
        // Only a validator success reaches this call. Its 64-byte frame
        // stays live. A direct delegate instead owns one FP/LR pair.
        if r.validator().is_none() {
            out.push_str("    stp x29, x30, [sp, #-16]!\n    mov x29, sp\n");
        }
        if let Some((start, width)) = r.restrict {
            writeln!(out,"    cmp x4, #1\n    b.ne 8f\n    cmp x3, #{}\n    b.lo 8f\n    add x2, x2, #{start}\n    movz x3, #{width}",start+width).unwrap();
        }
        writeln!(out, "    bl {}", t.symbol(key)).unwrap();
        if r.refusal != 0 {
            writeln!(
                out,
                "    cmp x0, #1\n    b.eq 9f\n    movz x0, #{}",
                r.refusal
            )
            .unwrap();
        } else if r.restrict.is_some() {
            out.push_str("    b 9f\n8:\n    movz x0, #0\n");
        }
        let frame = if r.validator().is_some() { 64 } else { 16 };
        writeln!(out, "9:\n    ldp x29, x30, [sp], #{frame}\n    ret").unwrap();
        return out;
    }
    // X0,X1 = source. X2,X3,X4 = trusted grant. X5,X6 = offset,count.
    out.push_str("    cmp x4, #1\n    b.ne 8f\n");
    if let Some((start, width)) = r.restrict {
        writeln!(
            out,
            "    cmp x3, #{}\n    b.lo 8f\n    add x2, x2, #{start}\n    movz x3, #{width}",
            start + width
        )
        .unwrap();
    }
    writeln!(out, "    cmp x6, #{}", r.limit).unwrap();
    out.push_str(
        "    b.hi 8f
    cmp x6, x1
    b.hi 8f
    cmp x5, x3
    b.hi 8f
    sub x7, x3, x5
    cmp x6, x7
    b.hi 8f
    cbz x6, 7f
    add x8, x2, x5
    add x9, x0, x1
    cmp x8, x9
    b.hs 4f
    add x9, x8, x6
    cmp x9, x0
    b.ls 4f
",
    );
    // Put the loop at a 32-byte offset relative to the function. Padding
    // executes only on overlap rejection, never in the copy or its setup.
    let pad = (8 - (out.lines().count() + 2) % 8) % 8;
    for _ in 0..pad {
        out.push_str("    nop\n");
    }
    out.push_str("    b 8f\n4:\n");
    if r.reverse {
        out.push_str("    mov x10, x6\n5:\n    sub x10, x10, #1\n");
    } else {
        out.push_str("    movz x10, #0\n5:\n");
    }
    writeln!(
        out,
        "    ldrb w{0}, [x0, x10]\n    strb w{0}, [x8, x10]",
        r.scratch
    )
    .unwrap();
    if r.reverse {
        out.push_str("    cbnz x10, 5b\n");
    } else {
        out.push_str("    add x10, x10, #1\n    cmp x10, x6\n    b.lo 5b\n");
    }
    writeln!(
        out,
        "7:\n    movz x0, #1\n    b 9f\n8:\n    movz x0, #{}\n9:",
        r.refusal
    )
    .unwrap();
    if r.validator().is_some() {
        out.push_str("    ldp x29, x30, [sp], #64\n");
    }
    out.push_str("    ret\n");
    out
}

fn read_field(bytes: &[u8], (start, width): Slot) -> u64 {
    let mut word = [0; 8];
    let begin = usize::from(start);
    let len = usize::from(width);
    word[..len].copy_from_slice(&bytes[begin..begin + len]);
    u64::from_le_bytes(word)
}

fn hex(s: &str) -> Result<Vec<u8>> {
    if s == "-" {
        return Ok(vec![]);
    }
    ensure(
        s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected hex bytes",
    )?;
    Ok((0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect())
}

fn interpret(g: &Graph, r: &Region, args: &[&str], arena: &mut [u8]) -> Result<u64> {
    let number = |i: usize| {
        args[i]
            .parse::<u64>()
            .map_err(|_| format!("invalid u64 · {}", args[i]))
    };
    ensure(
        args.len() == if r.kind == Kind::Direct { 7 } else { 6 },
        "expected window coordinates, presence and descriptor or offset and count",
    )?;
    let (s, mut len, mut d, mut width, present) =
        (number(0)?, number(1)?, number(2)?, number(3)?, number(4)?);
    let fits = |i: u64, n: u64| i <= arena.len() as u64 && n <= arena.len() as u64 - i;
    ensure(
        fits(s, len) && (present != 1 || fits(d, width)),
        "window exceeds real allocation",
    )?;
    let mut field = None;
    let (off, n) = if let Some(key) = r.validator() {
        let Code::View(v) = &g.units[key].code else {
            unreachable!()
        };
        let bytes = hex(args[5])?;
        let status = v.evaluate(&bytes, (r.kind == Kind::Payload).then_some(width), |a| {
            g.units[v.callee()].eval(&g.units, a, &mut vec![])
        })?;
        if status != 1 {
            return Ok(status);
        }
        let off = read_field(&bytes, r.offset.unwrap());
        let n = if let Some(slot) = r.field_source {
            len = u64::from(slot.1);
            field = Some((bytes, slot.0));
            len
        } else {
            read_field(&bytes, r.count.unwrap())
        };
        (off, n)
    } else {
        (number(5)?, number(6)?)
    };
    let refused = u64::from(r.refusal);
    if present != 1 {
        return Ok(refused);
    }
    if let Some((start, size)) = r.restrict {
        if width < u64::from(start + size) {
            return Ok(refused);
        }
        d += u64::from(start);
        width = u64::from(size);
    }
    if n > u64::from(r.limit) || n > len || off > width || n > width - off {
        return Ok(refused);
    }
    if n == 0 {
        return Ok(1);
    }
    let p = d + off;
    if field.is_none() && p < s + len && s < p + n {
        return Ok(refused);
    }
    for i in 0..n {
        arena[(p + i) as usize] = if let Some((bytes, base)) = &field {
            bytes[usize::from(*base) + i as usize]
        } else {
            arena[(s + i) as usize]
        };
    }
    Ok(1)
}

pub(super) fn transfer(g: &Graph, key: &str) -> Result<()> {
    let Code::Region(r) = &g.units.get(key).ok_or("unknown function")?.code else {
        return Err("expected region function".into());
    };
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for (i, line) in std::io::stdin().lock().lines().enumerate() {
        let line = line.map_err(|e| e.to_string())?;
        let mut words = line.split_ascii_whitespace();
        let mut arena = hex(words.next().ok_or("missing arena")?)?;
        let status = interpret(g, r, &words.collect::<Vec<_>>(), &mut arena)
            .map_err(|e| format!("stdin:{}: {e}", i + 1))?;
        let mut row = format!("{status} ");
        for b in arena {
            write!(row, "{b:02x}").unwrap();
        }
        writeln!(out, "{row}").map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())
}
