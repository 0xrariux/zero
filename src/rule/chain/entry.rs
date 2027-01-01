// SPDX-License-Identifier: GPL-3.0-only
//! Fixed machine profile. Addresses are independently checked in the linker's
//! absolute symbols, in the decoded instructions and by the QEMU harness.
use super::*;
use crate::source::chain::entry::{Entry, Op};
use std::fmt::Write;

pub const RAM: u64 = 0x4000_0000;
pub const RAM_END: u64 = 0x4800_0000;
pub const TEXT: u64 = 0x4020_0000;
pub const BOTTOM: u64 = 0x4040_0000;
pub const TOP: u64 = 0x4040_4000;
pub const INPUT: u64 = 0x4060_0000;
pub const UART: u64 = 0x0900_0000;

pub(super) fn input_size(units: &Units) -> u64 {
    if units.values().any(|u| matches!(u.code, Code::Region(_))) {
        240
    } else if units.values().any(|u| matches!(u.code, Code::View(_))) {
        64
    } else {
        32
    }
}

pub(super) fn placement(units: &Units) -> BTreeMap<&'static str, u64> {
    BTreeMap::from([
        ("__ram_base", RAM),
        ("__ram_end", RAM_END),
        ("__stack_bottom", BOTTOM),
        ("__stack_top", TOP),
        ("__input_start", INPUT),
        ("__input_end", INPUT + input_size(units)),
        ("__pl011", UART),
    ])
}

pub(super) fn execute(args: &[&str]) -> Result<Value> {
    let (dir, image, files) = match args {
        ["check", files @ ..] => {
            let g = Graph::new(files, true)?;
            let Code::Entry(e) = &g.units["_start"].code else {
                unreachable!()
            };
            return Ok(
                json!({"checked":true,"order":g.order,"placement":placement(&g.units),"ir":e}),
            );
        }
        ["emit" | "audit-objects", d, files @ ..] => (*d, None, files),
        ["audit", d, image, files @ ..] => (*d, Some(Path::new(image)), files),
        _ => return Err(crate::USAGE.into()),
    };
    let g = Graph::new(files, true)?;
    let dir = Path::new(dir);
    if args[0] == "emit" {
        g.emit(Target::Boot, dir)?
    }
    audit::verify(&g, Target::Boot, dir, image)
}

fn value(out: &mut String, rd: usize, a: Atom) {
    match a {
        Atom::Slot(i) => writeln!(out, "    ldr x{rd}, [sp, #{}]", i * 8).unwrap(),
        Atom::Literal(n) => {
            writeln!(out, "    movz x{rd}, #{}", n & 65535).unwrap();
            for s in [16, 32, 48] {
                let v = (n >> s) & 65535;
                if v != 0 {
                    writeln!(out, "    movk x{rd}, #{v}, lsl #{s}").unwrap()
                }
            }
        }
    }
}

// Trusted board input: six metadata words, descriptor storage, guard,
// arena and trailing guard. The descriptor never supplies a policy word.
fn policy(out: &mut String) {
    value(out, 12, Atom::Literal(INPUT));
    for r in 1..=6 {
        writeln!(out, "    ldr x{r}, [x12, #{}]", 8 * (r - 1)).unwrap();
    }
    out.push_str(
        "    cmp x1, #32\n    b.hi .Lerror\n    cmp x6, #1\n    b.hi .Lerror\n    movz x9, #128\n",
    );
    for r in [2, 4] {
        writeln!(out,"    cmp x{r}, x9\n    b.hi .Lerror\n    sub x10, x9, x{r}\n    cmp x{}, x10\n    b.hi .Lerror",r+1).unwrap();
    }
    out.push_str(
        "    add x0, x12, #48\n    add x11, x12, #96\n    add x2, x11, x2\n    add x4, x11, x4\n",
    );
}

pub(super) fn assembly(e: &Entry) -> String {
    let mut out = String::new();
    let mut slot = 0;
    for (i, step) in e.steps.iter().enumerate() {
        match &step.op {
            Op::Stack => {
                value(&mut out, 9, Atom::Literal(TOP));
                out.push_str("    mov sp, x9\n    movz x29, #0\n");
                if e.frame() > 0 {
                    writeln!(out, "    sub sp, sp, #{}", e.frame()).unwrap()
                }
            }
            Op::CurrentEl => out.push_str("    mrs x0, CurrentEL\n    lsr x0, x0, #2\n"),
            Op::Load(offset) => {
                value(&mut out, 12, Atom::Literal(INPUT));
                writeln!(out, "    ldr x0, [x12, #{offset}]").unwrap();
            }
            Op::Call(c) => {
                if e.region.as_ref() == Some(&c.name) {
                    policy(&mut out);
                }
                let view = e.views.contains(&c.name);
                for (r, &a) in c.args.iter().enumerate() {
                    value(&mut out, r + usize::from(view), a)
                }
                if view {
                    out.push_str("    cmp x1, #48\n    b.hi .Lerror\n");
                    value(&mut out, 0, Atom::Literal(INPUT + 16));
                }
                writeln!(out, "    bl {}", c.name).unwrap();
            }
            Op::Choose8(a, choices) => {
                value(&mut out, 9, *a);
                value(&mut out, 0, Atom::Literal(choices[0].into()));
                for (i, &v) in choices.iter().enumerate().skip(1) {
                    value(&mut out, 10, Atom::Literal(v.into()));
                    writeln!(out, "    cmp x9, #{i}\n    csel x0, x10, x0, eq").unwrap();
                }
            }
            Op::Add8(a, n) => {
                value(&mut out, 0, *a);
                writeln!(out, "    add x0, x0, #{n}\n    and x0, x0, #255").unwrap();
            }
            Op::Require(a, n) => {
                value(&mut out, 9, *a);
                value(&mut out, 10, Atom::Literal(*n as u64));
                out.push_str("    cmp x9, x10\n    b.ne .Lerror\n");
            }
            Op::Wait { offset, bit, limit } => {
                value(&mut out, 12, Atom::Literal(UART));
                value(&mut out, 11, Atom::Literal(*limit as u64));
                writeln!(out,".Lpoll{i}:\n    dsb sy\n    ldr w10, [x12, #{offset}]\n    dsb sy\n    tbz w10, #{bit}, .Lready{i}\n    subs x11, x11, #1\n    b.ne .Lpoll{i}\n    b .Lerror\n.Lready{i}:").unwrap();
            }
            Op::Write(offset, a) => {
                value(&mut out, 12, Atom::Literal(UART));
                value(&mut out, 9, *a);
                writeln!(out, "    dsb sy\n    str w9, [x12, #{offset}]\n    dsb sy").unwrap();
            }
            Op::Halt(status) => {
                if *status != 0 {
                    out.push_str(".Lerror:\n")
                }
                value(&mut out, 0, Atom::Literal(*status as u64));
                writeln!(out, "    dsb sy\n.Lstop{i}:\n    wfi\n    b .Lstop{i}").unwrap();
            }
        }
        if step.binding.is_some() {
            writeln!(out, "    str x0, [sp, #{}]", slot * 8).unwrap();
            slot += 1;
        }
    }
    out
}
