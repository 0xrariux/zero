// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use crate::source::chain::view::View;
use std::fmt::Write as _;
use std::io::{BufRead, Write};

pub(super) fn assembly(t: Target, v: &View) -> String {
    // Keep the address independent of argument setup. Assign registers by
    // address, schedule loads in declaration order.
    let mut keys = v.fields.iter().collect::<Vec<_>>();
    keys.sort_by_key(|f| f.offset);
    let mut regs = BTreeMap::from([("$arg", 8)]);
    for (i, f) in keys.iter().enumerate() {
        regs.insert(f.name.as_str(), 10 + i);
    }
    let mut out = format!("    mov x9, x0\n    cmp x1, #{}\n    b.lo 2f\n", v.size);
    if v.external.is_some() {
        out.push_str("    mov x8, x2\n");
    }
    for f in &v.fields {
        let op = match f.width {
            2 => "ldrh w",
            4 => "ldr w",
            8 => "ldr x",
            _ => unreachable!(),
        };
        writeln!(
            out,
            "    {op}{}, [x9, #{}]",
            regs[f.name.as_str()],
            f.offset
        )
        .unwrap();
    }
    for (name, k) in &v.requires {
        writeln!(out, "    cmp x{}, #{}\n    b.ne 1f", regs[name.as_str()], k).unwrap();
    }
    for (i, k) in v.arguments.iter().enumerate() {
        writeln!(out, "    mov x{i}, x{}", regs[k.as_str()]).unwrap();
    }
    out.push_str("    stp x29, x30, [sp, #-16]!\n    mov x29, sp\n");
    writeln!(out, "    bl {}", t.symbol(v.callee())).unwrap();
    out.push_str("    ldp x29, x30, [sp], #16\n    ret\n");
    if !v.requires.is_empty() {
        out.push_str("1:\n    movz x0, #0\n    ret\n");
    }
    out.push_str("2:\n    movz x0, #2\n    ret\n");
    out
}

fn interpret(g: &Graph, v: &View, line: &str) -> Result<Value> {
    let mut parts = line.split_ascii_whitespace();
    let n: usize = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or("expected available byte count")?;
    let hex = parts.next().ok_or("provide bytes in hex or -")?;
    let hex = if hex == "-" { "" } else { hex };
    ensure(
        hex.len().is_multiple_of(2) && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected pairs of hexadecimal digits",
    )?;
    let data = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| "invalid byte".to_string()))
        .collect::<Result<Vec<_>>>()?;
    let arg = parts
        .next()
        .map(|s| s.parse::<u64>())
        .transpose()
        .map_err(|_| "expected u64")?;
    ensure(parts.next().is_none(), "extra arguments")?;
    let mut trace = vec![v.name.clone()];
    let result = v.evaluate(
        data.get(..n).ok_or("length exceeds allocation")?,
        arg,
        |args| g.units[v.callee()].eval(&g.units, args, &mut trace),
    )?;
    Ok(json!({"result":result,"trace":trace}))
}

pub(super) fn decode(g: &Graph, name: &str) -> Result<()> {
    let Code::View(v) = &g.units.get(name).ok_or("unknown function")?.code else {
        return Err("expected a view function".into());
    };
    let mut output = std::io::BufWriter::new(std::io::stdout().lock());
    for (i, line) in std::io::stdin().lock().lines().enumerate() {
        let line = line.map_err(|e| e.to_string())?;
        let row = interpret(g, v, &line).map_err(|e| format!("stdin:{}: {e}", i + 1))?;
        writeln!(output, "{row}").map_err(|e| e.to_string())?;
    }
    output.flush().map_err(|e| e.to_string())
}
