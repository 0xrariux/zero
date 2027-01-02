// SPDX-License-Identifier: GPL-3.0-only
//! Direct calls use a fixed frame. Every argument and strict result has
//! a private slot, so a call can invalidate every volatile register.
use super::{Code, Result, Target, Unit};
use crate::source::chain::{Atom, Call, Caller, Expr};
use std::fmt::Write as _;

struct Asm {
    target: Target,
    text: String,
}
impl Asm {
    fn slot(&mut self, op: &str, r: usize, i: usize) {
        writeln!(self.text, "    {op} x{r}, [sp, #{}]", 16 + 8 * i).unwrap();
    }
    fn atom(&mut self, r: usize, a: Atom) {
        match a {
            Atom::Slot(i) => self.slot("ldr", r, i),
            Atom::Literal(n) => {
                writeln!(self.text, "    movz x{r}, #{}", n & 65535).unwrap();
                for s in [16, 32, 48] {
                    let limb = (n >> s) & 65535;
                    if limb != 0 {
                        writeln!(self.text, "    movk x{r}, #{limb}, lsl #{s}").unwrap();
                    }
                }
            }
        }
    }
    fn call(&mut self, c: &Call) {
        for (i, &a) in c.args.iter().enumerate() {
            self.atom(i, a)
        }
        writeln!(self.text, "    bl {}", self.target.symbol(&c.name)).unwrap();
    }
    fn result(&mut self, e: &Expr) {
        match e {
            Expr::Atom(a) => self.atom(0, *a),
            Expr::Call(c) => self.call(c),
        }
    }
    fn body(mut self, c: &Caller) -> String {
        let n = c.frame();
        writeln!(self.text, "    stp x29, x30, [sp, #-{n}]!\n    mov x29, sp").unwrap();
        for r in 0..c.params.len() {
            self.slot("str", r, r)
        }
        for (i, (_, call)) in c.bindings.iter().enumerate() {
            self.call(call);
            self.slot("str", 0, c.params.len() + i);
        }
        if let Some(g) = &c.guard {
            self.atom(9, g.left);
            self.atom(10, g.right);
            writeln!(
                self.text,
                "    cmp x9, x10\n    b.{} 1f",
                if g.equal { "ne" } else { "eq" }
            )
            .unwrap();
            self.result(&c.result);
            self.text.push_str("    b 2f\n1:\n");
            self.result(&g.otherwise);
            self.text.push_str("2:\n");
        } else {
            self.result(&c.result)
        }
        writeln!(self.text, "    ldp x29, x30, [sp], #{n}\n    ret").unwrap();
        self.text
    }
}

pub(super) fn assembly(target: Target, unit: &Unit) -> Result<String> {
    let sym = target.symbol(unit.name());
    let mut text = format!(".text\n.p2align 2\n.globl {sym}\n");
    if target != Target::Mac {
        writeln!(text, ".type {sym}, %function").unwrap()
    }
    writeln!(text, "{sym}:").unwrap();
    let body = match &unit.code {
        Code::Region(r) => super::region::assembly(target, r),
        Code::View(v) => super::view::assembly(target, v),
        Code::Entry(e) => super::entry::assembly(e),
        Code::Leaf(f) => super::super::emit::lower(f)?.body,
        Code::Calls(c) => Asm {
            target,
            text: String::new(),
        }
        .body(c),
    };
    text.push_str(&body);
    if target != Target::Mac {
        writeln!(
            text,
            ".size {sym}, .-{sym}\n.section .note.GNU-stack,\"\",%progbits"
        )
        .unwrap()
    }
    Ok(text)
}
