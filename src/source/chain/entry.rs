// SPDX-License-Identifier: GPL-3.0-only
//! Single non-returning root. All values are SSA u64 in private stack slots.
//! A bytes call takes a length and constructs the checked view at the call site.
//! Only values known to fit in a byte can reach the UART data register.
use super::{Atom, Call, Parser, Reader, lex};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Serialize)]
pub(crate) struct Entry {
    pub imports: BTreeMap<String, usize>,
    pub region: Option<String>,
    pub views: BTreeSet<String>,
    pub steps: Vec<Step>,
    pub slots: usize,
}
impl Entry {
    pub fn frame(&self) -> usize {
        (8 * self.slots).next_multiple_of(16)
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Step {
    pub line: usize,
    pub binding: Option<String>,
    pub op: Op,
}

#[derive(Debug, Serialize)]
pub(crate) enum Op {
    Stack,
    CurrentEl,
    Load(u16),
    Call(Call),
    Add8(Atom, u8),
    Choose8(Atom, [u8; 3]),
    Require(Atom, u16),
    Wait { offset: u16, bit: u8, limit: u16 },
    Write(u16, Atom),
    Halt(u8),
}

const BUILTINS: &[&str] = &[
    "init_stack",
    "load64",
    "current_el",
    "add8",
    "choose8",
    "write32",
    "wait_clear32",
    "require_eq",
    "halt",
    "entry",
    "on_error",
    "never",
];
pub(crate) fn parse(file: &str, src: &str) -> Result<Entry, String> {
    let mut r = Reader {
        p: Parser {
            file,
            tokens: lex(file, src)?,
            pos: 0,
            locals: Default::default(),
        },
        imports: BTreeMap::new(),
    };
    r.p.lines();
    let mut views = BTreeSet::new();
    let region = if r.p.take("policy") {
        r.p.expect("fn")?;
        let key = r.name()?;
        for token in ["(", "bytes", ",", "bytes", ",", "grant", ")", "->", "u64"] {
            r.p.expect(token)?;
        }
        r.p.end_statement()?;
        // The trusted board profile supplies all three arguments at this site.
        r.imports.insert(key.into(), 3);
        Some(key.to_string())
    } else {
        r.read_imports(Some(&mut views))?;
        None
    };
    if r.imports
        .keys()
        .any(|k| BUILTINS.contains(&k.as_str()) || k == "_start")
    {
        return Err(r.p.error("name collides with entry or primitive"));
    }
    for k in ["entry", "fn", "_start", "(", ")", "->", "never", "{"] {
        r.p.expect(k)?;
    }
    r.p.lines();
    let mut steps = vec![];
    let mut bytes = BTreeSet::new();
    let mut calls = BTreeSet::new();
    let mut guarded = false;
    let mut error = false;
    loop {
        if steps.len() >= 512 {
            return Err(r.p.error("more than 512 entry steps"));
        }
        let line = r.p.tokens[r.p.pos].line;
        let binding = if r.p.take("let") {
            let name = r.name()?;
            if BUILTINS.contains(&name) || name == "_start" || r.p.locals.len() >= 128 {
                return Err(r.p.error("reserved name or 128-value limit"));
            }
            r.p.expect("=")?;
            Some(name)
        } else {
            None
        };
        let name = r.p.peek();
        let op = if r.imports.contains_key(name) {
            let call = if region.as_deref() == Some(name) {
                r.p.pos += 1;
                r.p.expect("(")?;
                r.p.expect(")")?;
                guarded = true;
                Call {
                    name: name.into(),
                    args: vec![],
                    line,
                }
            } else {
                r.call()?
            };
            guarded |= views.contains(name);
            calls.insert(name);
            Op::Call(call)
        } else {
            if !BUILTINS.contains(&name) {
                return Err(r.p.error("expected entry primitive or import"));
            }
            r.p.pos += 1;
            r.p.expect("(")?;
            let op = match name {
                "init_stack" => Op::Stack,
                "load64" => {
                    let off = r.imm()?;
                    if region.is_some() {
                        return Err(r.p.error("policy metadata is reserved"));
                    }
                    if !views.is_empty() && off >= 16 {
                        return Err(r.p.error("load64 limited to view metadata"));
                    }
                    if off >= 32 || off % 8 != 0 {
                        return Err(r.p.error("load64 outside 32-byte input or misaligned"));
                    }
                    Op::Load(off)
                }
                "current_el" => Op::CurrentEl,
                "choose8" => {
                    let a = r.atom()?;
                    let mut choices = [0; 3];
                    for n in &mut choices {
                        r.p.expect(",")?;
                        *n = u8::try_from(r.imm()?)
                            .map_err(|_| r.p.error("expected a byte constant"))?;
                    }
                    Op::Choose8(a, choices)
                }
                "add8" => {
                    let a = r.atom()?;
                    r.p.expect(",")?;
                    Op::Add8(
                        a,
                        u8::try_from(r.imm()?)
                            .map_err(|_| r.p.error("expected a byte constant"))?,
                    )
                }
                "require_eq" => {
                    let a = r.atom()?;
                    r.p.expect(",")?;
                    guarded = true;
                    Op::Require(a, r.imm()?)
                }
                "wait_clear32" => {
                    let offset = r.imm()?;
                    r.p.expect(",")?;
                    let bit = r.imm()?;
                    r.p.expect(",")?;
                    let limit = r.imm()?;
                    if offset != 24 || !matches!(bit, 3 | 5) || limit == 0 {
                        return Err(r.p.error(
                            "PL011 wait requires FR.BUSY or FR.TXFF with a positive bound",
                        ));
                    }
                    guarded = true;
                    Op::Wait {
                        offset,
                        bit: bit as u8,
                        limit,
                    }
                }
                "write32" => {
                    let offset = r.imm()?;
                    r.p.expect(",")?;
                    let a = r.atom()?;
                    let valid = match (offset, a) {
                        (0, Atom::Literal(n)) => n <= 255,
                        (0, Atom::Slot(i)) => bytes.contains(&i),
                        (36, Atom::Literal(n)) => n <= 65535,
                        (40, Atom::Literal(n)) => n <= 63,
                        (44, Atom::Literal(n)) => n <= 255,
                        (48, Atom::Literal(n)) => n & !0x101 == 0,
                        (56, Atom::Literal(0)) => true,
                        _ => false,
                    };
                    if !valid {
                        return Err(r.p.error("forbidden PL011 write or value out of range"));
                    }
                    if offset == 0
                        && !matches!(
                            steps.last(),
                            Some(Step {
                                op: Op::Wait { bit: 5, .. },
                                ..
                            })
                        )
                    {
                        return Err(r.p.error("TXFF wait required before DR"));
                    }
                    Op::Write(offset, a)
                }
                "halt" => {
                    let code = r.imm()?;
                    if code != u16::from(error) {
                        return Err(r
                            .p
                            .error("expected halt(0) for success and halt(1) for failure"));
                    }
                    Op::Halt(code as u8)
                }
                _ => return Err(r.p.error("unknown primitive")),
            };
            r.p.expect(")")?;
            op
        };
        if steps.is_empty() != matches!(op, Op::Stack) {
            return Err(r
                .p
                .error("init_stack() required exactly once at the beginning"));
        }
        let value = matches!(
            op,
            Op::CurrentEl | Op::Load(_) | Op::Call(_) | Op::Add8(..) | Op::Choose8(..)
        );
        if value != binding.is_some() {
            return Err(r.p.error("let is required only for values"));
        }
        if error && !matches!(op, Op::Halt(1)) {
            return Err(r.p.error("expected halt(1) in on_error"));
        }
        if let Some(id) = binding {
            let i = r.p.locals.len();
            if matches!(op, Op::Add8(..) | Op::Choose8(..)) {
                bytes.insert(i);
            }
            r.p.locals.insert(id, i);
        }
        let end = matches!(op, Op::Halt(_));
        steps.push(Step {
            line,
            binding: binding.map(str::to_owned),
            op,
        });
        r.p.end_statement()?;
        if end {
            r.p.expect("}")?;
            r.p.lines();
            if error {
                break;
            }
            if !guarded {
                return Err(r.p.error("no path to on_error"));
            }
            r.p.expect("on_error")?;
            r.p.expect("{")?;
            r.p.lines();
            error = true;
        }
    }
    if r.p.peek() != "" || calls.len() != r.imports.len() {
        return Err(r.p.error("invalid end of entry or unused import"));
    }
    Ok(Entry {
        region,
        imports: r.imports,
        views,
        steps,
        slots: r.p.locals.len(),
    })
}
