// SPDX-License-Identifier: GPL-3.0-only
//! Free each register after its last read. A64 reads before writing,
//! so the destination can reuse a dying operand without a spill.
use crate::source::rule::{Op::*, Rel, Rule};
use serde_json::{Value, json};
use std::fmt::Write as _;

pub(super) struct Plan {
    pub text: String,
    pub body: String,
    pub sites: Vec<Value>,
}

pub(super) fn lower(f: &Rule) -> Result<Plan, String> {
    let mut last = vec![None; f.nodes.len()];
    last[f.result] = Some(f.nodes.len());
    for (i, node) in f.nodes.iter().enumerate().rev() {
        if last[i].is_some() {
            for j in node.op.args() {
                last[j].get_or_insert(i);
            }
        }
    }
    let mut text = format!(".text\n.p2align 2\n.globl _{0}\n_{0}:\n", f.name);
    let header = text.len();
    let mut sites = vec![];
    let mut busy = [false; 16];
    let mut r = vec![0; f.nodes.len()];
    for (i, n) in f.nodes.iter().enumerate() {
        if last[i].is_none() {
            continue;
        }
        if let Arg(k) = n.op {
            busy[k] = true;
            r[i] = k;
            continue;
        }
        for j in n.op.args() {
            if last[j] == Some(i) {
                busy[r[j]] = false
            }
        }
        let d = busy.iter().position(|v| !*v).ok_or_else(|| {
            format!(
                "{}:{}: more than 16 registers required, spilling is disabled",
                n.line, n.column
            )
        })?;
        r[i] = d;
        busy[d] = true;
        let mut emit = |s: String| {
            sites.push(json!({"offset":4*sites.len(),"node":i,"assembly":s}));
            writeln!(text, "    {s}").unwrap();
        };
        match n.op {
            Arg(_) => unreachable!(),
            Const(v) => {
                let mut first = true;
                for shift in [0, 16, 32, 48] {
                    let limb = (v >> shift) & 0xffff;
                    if limb != 0 || (v == 0 && first) {
                        let name = if first { "movz" } else { "movk" };
                        emit(format!("{name} x{d}, #{limb}, lsl #{shift}"));
                        first = false;
                    }
                }
            }
            Shl(a, 0) => emit(format!("mov x{d}, x{}", r[a])),
            Shl(a, k) => emit(format!("lsl x{d}, x{}, #{k}", r[a])),
            Add(a, b) | Sub(a, b) | And(a, b) => {
                let op = match n.op {
                    Add(..) => "add",
                    Sub(..) => "sub",
                    _ => "and",
                };
                emit(format!("{op} x{d}, x{}, x{}", r[a], r[b]));
            }
            Compare(op, a, b) => {
                let cond = match op {
                    Rel::Lt => "lo",
                    Rel::Le => "ls",
                    Rel::Eq => "eq",
                    Rel::Ne => "ne",
                    Rel::Ge => "hs",
                    Rel::Gt => "hi",
                };
                emit(format!("cmp x{}, x{}", r[a], r[b]));
                emit(format!("cset x{d}, {cond}"));
            }
            Select(c, a, b) => {
                emit(format!("cmp x{}, #0", r[c]));
                emit(format!("csel x{d}, x{}, x{}, ne", r[a], r[b]));
            }
        }
    }
    if r[f.result] != 0 {
        let s = format!("mov x0, x{}", r[f.result]);
        sites.push(json!({"offset":4*sites.len(),"node":f.result,"assembly":s}));
        writeln!(text, "    {s}").unwrap();
    }
    sites.push(json!({"offset":4*sites.len(),"node":f.result,"assembly":"ret"}));
    text.push_str("    ret\n");
    if let Some(max) = f.limits.max
        && sites.len() > max
    {
        return Err(format!(
            "{} instructions including RET exceed the budget of {max}",
            sites.len()
        ));
    }
    Ok(Plan {
        body: text[header..].to_string(),
        text,
        sites,
    })
}

// Optional Rust bindings live outside the Zero object.
pub(super) fn binding(f: &Rule) -> String {
    let n = f.params.len();
    let params = (0..n)
        .map(|i| format!("v{i}: u64"))
        .collect::<Vec<_>>()
        .join(", ");
    let args = (0..n)
        .map(|i| format!("v{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let select = (0..n)
        .map(|i| format!("a[{i}]"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"// Link the corresponding Zero object and audit the final Mach-O file.
#[cfg(not(all(target_arch="aarch64", target_os="macos")))]
compile_error!("requires macOS arm64");
pub const ARITY: usize = {n};
pub const SYMBOL: &str = "_{name}";
// SAFETY: The linker must resolve this name to the matching Zero leaf.
unsafe extern "C" {{
    #[link_name="{name}"]
    fn entry({params}) -> u64;
}}
#[inline(always)]
pub fn call({params}) -> u64 {{
    // SAFETY: A verified pure leaf accepts every tuple of u64 values.
    unsafe {{ entry({args}) }}
}}
#[inline(always)]
pub fn from_regs(a: [u64; 4]) -> u64 {{ call({select}) }}
pub fn address() -> usize {{ entry as *const () as usize }}
"#,
        name = f.name
    )
}
