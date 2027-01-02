// SPDX-License-Identifier: GPL-3.0-only
//! Explicit, closed sets of Zero translation units. The host chooses how
//! to link the emitted objects. Reopen every object when auditing an image.
mod audit;
mod elf;
mod emit;
mod entry;
mod entry_proof;
mod mac;
mod machine;
mod modules;
mod region;
mod region_proof;
mod view;
mod view_proof;
use crate::{
    native::digest,
    source::{
        chain::{self, Atom, Call, Caller, Expr},
        rule::{self, Rule},
    },
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::Command,
};

type Result<T> = std::result::Result<T, String>;
type Units = BTreeMap<String, Unit>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Mac,
    Linux,
    Bare,
    Boot,
}
impl Target {
    fn parse(name: &str) -> Result<Self> {
        match name {
            "macos" => Ok(Self::Mac),
            "linux" => Ok(Self::Linux),
            "bare" => Ok(Self::Bare),
            _ => Err("expected macos, linux or bare profile".into()),
        }
    }
    fn symbol(self, name: &str) -> String {
        if self == Self::Mac {
            format!("_{name}")
        } else {
            name.into()
        }
    }
    fn triple(self) -> &'static str {
        match self {
            Self::Mac => "arm64-apple-macos",
            Self::Linux => "aarch64-unknown-linux-musl",
            Self::Bare | Self::Boot => "aarch64-none-elf",
        }
    }
}
enum Code {
    Region(chain::region::Region),
    Leaf(Rule),
    View(chain::view::View),
    Calls(Caller),
    Entry(chain::entry::Entry),
}
struct Unit {
    path: String,
    src: String,
    code: Code,
    namespace: String,
}
impl Unit {
    fn name(&self) -> &str {
        match &self.code {
            Code::Leaf(f) => &f.name,
            Code::Region(r) => &r.name,
            Code::View(v) => &v.name,
            Code::Calls(c) => &c.name,
            Code::Entry(_) => "_start",
        }
    }
    fn arity(&self) -> usize {
        match &self.code {
            Code::Leaf(f) => f.params.len(),
            Code::Region(r) => r.arity(),
            Code::View(v) => 1 + usize::from(v.external.is_some()),
            Code::Calls(c) => c.params.len(),
            Code::Entry(_) => 0,
        }
    }
    fn frame(&self) -> usize {
        match &self.code {
            Code::Leaf(_) => 0,
            Code::Region(r) => {
                if r.validator().is_some() {
                    64
                } else if r.delegate.is_some() {
                    16
                } else {
                    0
                }
            }
            Code::View(_) => 16,
            Code::Calls(c) => c.frame(),
            Code::Entry(e) => e.frame(),
        }
    }
    fn eval(&self, units: &Units, input: &[u64], trace: &mut Vec<String>) -> Result<u64> {
        if self.arity() != input.len() {
            return Err(format!(
                "{} · expected {} u64 arguments",
                self.name(),
                self.arity()
            ));
        }
        if trace.len() >= 65536 {
            return Err("interpreter call limit".into());
        }
        trace.push(self.name().into());
        let c = match &self.code {
            Code::Leaf(r) => return Ok(r.evaluate(input)),
            Code::Calls(c) => c,
            Code::Region(_) => return Err("use compose transfer for region parameters".into()),
            Code::View(_) => return Err("expected bytes input with compose decode".into()),
            Code::Entry(_) => return Err("entry has no caller".into()),
        };
        let mut slots = input.to_vec();
        let val = |a: Atom, slots: &[u64]| match a {
            Atom::Literal(v) => v,
            Atom::Slot(i) => slots[i],
        };
        let mut invoke = |call: &Call, slots: &[u64]| {
            let args = call.args.iter().map(|&a| val(a, slots)).collect::<Vec<_>>();
            units[&call.name].eval(units, &args, trace)
        };
        for (_, call) in &c.bindings {
            let x = invoke(call, &slots)?;
            slots.push(x)
        }
        let e = if let Some(g) = &c.guard
            && (val(g.left, &slots) == val(g.right, &slots)) != g.equal
        {
            &g.otherwise
        } else {
            &c.result
        };
        match e {
            Expr::Atom(a) => Ok(val(*a, &slots)),
            Expr::Call(call) => invoke(call, &slots),
        }
    }
}

fn assembler_args(target: Target, name: &str) -> Vec<String> {
    let mut argv = Vec::new();
    if cfg!(target_os = "macos") {
        argv.push("xcrun".into())
    }
    argv.extend([
        "clang".into(),
        "-target".into(),
        target.triple().into(),
        "-c".into(),
        format!("{name}.s"),
        "-o".into(),
        format!("{name}.o"),
    ]);
    argv
}

struct Graph {
    units: Units,
    order: Vec<String>,
}
impl Graph {
    fn new(files: &[&str], boot: bool) -> Result<Self> {
        let g = Self::local(files, boot)?;
        ensure(
            !g.units
                .values()
                .any(|u| matches!(&u.code,Code::Region(r) if r.delegate.is_some())),
            "external region call requires zero module emit",
        )?;
        Ok(g)
    }
    fn local(files: &[&str], boot: bool) -> Result<Self> {
        if !(1..=64).contains(&files.len()) {
            return Err("expected 1 to 64 Zero units".into());
        }
        let mut units = Units::new();
        for &path in files {
            let src = crate::read_source(path)?;
            let code = if boot && units.is_empty() {
                Code::Entry(chain::entry::parse(path, &src)?)
            } else if let Some(r) = chain::region::parse(path, &src)? {
                Code::Region(r)
            } else if let Some(v) = chain::view::parse(path, &src)? {
                Code::View(v)
            } else if let Some(c) = chain::parse(path, &src)? {
                Code::Calls(c)
            } else {
                Code::Leaf(rule::parse(path, &src)?)
            };
            let u = Unit {
                path: path.into(),
                src,
                code,
                namespace: String::new(),
            };
            let name = u.name().to_owned();
            if let Some(old) = units.insert(name.clone(), u) {
                return Err(format!(
                    "collision · {name} defined in {} and {path}",
                    old.path
                ));
            }
        }
        let mut order = vec![];
        if boot {
            Self::visit(&units, &"_start".to_string(), &mut vec![], &mut order)?;
            ensure(order.len() == units.len(), "export outside entry graph")?;
            let placement = entry::placement(&units);
            ensure(
                !units
                    .keys()
                    .any(|name| placement.contains_key(name.as_str())),
                "placement symbol collision",
            )?;
        } else {
            for name in units.keys() {
                Self::visit(&units, name, &mut vec![], &mut order)?;
            }
        }
        // Resolve fields only against the verified view signature, never
        // against a caller-provided reinterpretation of its bytes.
        for key in &order {
            if matches!(units[key].code, Code::Region(_)) {
                let mut unit = units.remove(key).unwrap();
                if let Code::Region(r) = &mut unit.code
                    && let Some(sym) = r.validator()
                {
                    let Code::View(v) = &units[sym].code else {
                        unreachable!()
                    };
                    r.resolve(&unit.path, v)?;
                }
                units.insert(key.clone(), unit);
            }
        }
        Ok(Self { units, order })
    }
    fn visit(
        units: &Units,
        name: &String,
        stack: &mut Vec<String>,
        order: &mut Vec<String>,
    ) -> Result<()> {
        if order.contains(name) {
            return Ok(());
        }
        if stack.contains(name) {
            return Err(format!(
                "recursion is unsupported · {} -> {name}",
                stack.join(" -> ")
            ));
        }
        stack.push(name.clone());
        let u = &units[name];
        let imports = match &u.code {
            Code::Calls(c) => Some(&c.imports),
            Code::Region(r) => Some(&r.imports),
            Code::View(v) => Some(&v.imports),
            Code::Entry(e) => Some(&e.imports),
            Code::Leaf(_) => None,
        };
        if let Some(imports) = imports {
            for (sym, &n) in imports {
                let target = units
                    .get(sym)
                    .ok_or_else(|| format!("{} · undefined symbol · {sym}", u.path))?;
                let wants_region = matches!(&u.code,Code::Entry(e) if e.region.as_ref()==Some(sym));
                let region_signature_matches = match &target.code {
                    Code::Region(r) => wants_region && r.kind == chain::region::Kind::Payload,
                    _ => !wants_region,
                };
                if !region_signature_matches {
                    return Err(format!(
                        "{} · region/grant signature mismatch for {sym}",
                        u.path
                    ));
                }
                let wants_bytes = matches!(&u.code, Code::Region(_))
                    || matches!(&u.code,Code::Entry(e) if e.views.contains(sym));
                if matches!(target.code, Code::View(_)) != wants_bytes {
                    return Err(format!("{} · bytes/scalar mismatch for {sym}", u.path));
                }
                if target.arity() != n {
                    return Err(format!(
                        "{} · signature mismatch for {sym}, import {n} arguments, definition {} in {}",
                        u.path,
                        target.arity(),
                        target.path
                    ));
                }
                Self::visit(units, sym, stack, order)?;
            }
        }
        stack.pop();
        order.push(name.clone());
        Ok(())
    }
    fn emit(&self, t: Target, d: &Path) -> Result<()> {
        fs::create_dir(d)
            .map_err(|e| format!("a fresh directory {} is required · {e}", d.display()))?;
        for name in &self.order {
            let asm = emit::assembly(t, &self.units[name])?;
            let src = format!("{name}.s");
            fs::write(d.join(&src), asm).map_err(|e| e.to_string())?;
            let args = assembler_args(t, name);
            let out = Command::new(&args[0])
                .current_dir(d)
                .args(&args[1..])
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).into_owned());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
struct Body {
    start: u64,
    offset: usize,
    size: usize,
    relocations: BTreeMap<usize, String>,
}
impl Body {
    fn data<'a>(&self, image: &'a [u8]) -> Result<&'a [u8]> {
        slice(image, self.offset, self.size)
    }
}
struct Parsed {
    host_text: Option<(u64, Vec<u8>)>,
    info: Value,
    bodies: BTreeMap<String, Body>,
}
fn slice(b: &[u8], start: usize, size: usize) -> Result<&[u8]> {
    b.get(start..)
        .and_then(|b| b.get(..size))
        .ok_or_else(|| format!("truncated file · {start:#x} + {size:#x}"))
}
fn u16at(b: &[u8], i: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(slice(b, i, 2)?.try_into().unwrap()))
}
fn u32at(b: &[u8], i: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(slice(b, i, 4)?.try_into().unwrap()))
}
fn u64at(b: &[u8], i: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(slice(b, i, 8)?.try_into().unwrap()))
}
fn string(b: &[u8], i: usize) -> Result<&str> {
    let s = b.get(i..).ok_or("invalid string offset")?;
    let n = s
        .iter()
        .position(|&x| x == 0)
        .ok_or("unterminated string")?;
    std::str::from_utf8(&s[..n]).map_err(|_| "invalid UTF-8 name".into())
}
fn ensure(cond: bool, msg: &str) -> Result<()> {
    if cond { Ok(()) } else { Err(msg.into()) }
}
fn read(p: &Path) -> Result<Vec<u8>> {
    fs::read(p).map_err(|e| format!("{} · {e}", p.display()))
}
fn execute(args: &[&str]) -> Result<Value> {
    let (cmd, t, d, image, files) = match args {
        ["check", files @ ..] => {
            let g = Graph::new(files, false)?;
            return Ok(json!({"checked":true,"order":g.order}));
        }
        ["run", name, rest @ ..] => {
            let sep = rest
                .iter()
                .position(|s| *s == "--")
                .ok_or("expected -- separator")?;
            let g = Graph::new(&rest[sep + 1..], false)?;
            let inputs = rest[..sep]
                .iter()
                .map(|s| s.parse::<u64>().map_err(|_| format!("expected u64 · {s}")))
                .collect::<Result<Vec<_>>>()?;
            let mut trace = vec![];
            let v = g
                .units
                .get(*name)
                .ok_or("unknown entry")?
                .eval(&g.units, &inputs, &mut trace)?;
            return Ok(json!({"result":v,"trace":trace}));
        }
        [cmd @ ("emit" | "audit-objects"), t, d, files @ ..] => (*cmd, *t, *d, None, files),
        ["audit", t, d, image, files @ ..] => ("audit", *t, *d, Some(*image), files),
        _ => return Err(crate::USAGE.into()),
    };
    let t = Target::parse(t)?;
    let d = Path::new(d);
    let g = Graph::new(files, false)?;
    if cmd == "emit" {
        g.emit(t, d)?
    }
    audit::verify(&g, t, d, image.map(Path::new))
}
pub(crate) fn command(args: &[&str], boot: bool) -> Result<()> {
    if !boot && let ["transfer", name, "--", files @ ..] = args {
        return region::transfer(&Graph::new(files, false)?, name);
    }
    if !boot && let ["decode", name, "--", files @ ..] = args {
        return view::decode(&Graph::new(files, false)?, name);
    }
    let report = if boot {
        entry::execute(args)
    } else {
        execute(args)
    };
    let value = report
        .as_ref()
        .cloned()
        .unwrap_or_else(|e| json!({"certified":false,"issue":e}));
    println!("{}", serde_json::to_string_pretty(&value).unwrap());
    report.and_then(|r| ensure(r["certified"] != false, "audit rejected · see JSON report"))
}

// Convenience path for sibling sources. Explicit compose commands always
// resolve by exported symbol and accept files with arbitrary stems.
pub(crate) fn single(cmd: &str, path: &str, opts: &[&str], root: Caller) -> Result<()> {
    let mut files = vec![path.to_string()];
    let mut seen = BTreeSet::from([root.name.clone()]);
    let mut pending: Vec<_> = root.imports.keys().cloned().collect();
    while let Some(k) = pending.pop() {
        if !seen.insert(k.clone()) {
            continue;
        }
        ensure(seen.len() <= 64, "more than 64 units")?;
        let p = Path::new(path).with_file_name(format!("{k}.zero"));
        let file = p.to_str().ok_or("non-UTF-8 path")?;
        let s = crate::read_source(file).map_err(|e| format!("undefined symbol · {k} · {e}"))?;
        if let Some(c) = chain::parse(file, &s)? {
            pending.extend(c.imports.into_keys());
        }
        files.push(file.into());
    }
    let g = Graph::new(&files.iter().map(String::as_str).collect::<Vec<_>>(), false)?;
    let unit = g
        .units
        .get(&root.name)
        .ok_or("source changed during verification")?;
    match (cmd, opts) {
        ("check", []) => println!(
            "{} · {} units · compatible signatures",
            root.name,
            g.units.len()
        ),
        ("run", args) => {
            let inputs = args
                .iter()
                .map(|s| s.parse::<u64>().map_err(|_| format!("expected u64 · {s}")))
                .collect::<Result<Vec<_>>>()?;
            println!("{}", unit.eval(&g.units, &inputs, &mut vec![])?)
        }
        ("inspect", [] | ["--all"]) => {
            let info = json!({
                "order": g.order,
                "frame": root.frame(),
                "ir": root,
                "apple_assembly": emit::assembly(Target::Mac, unit)?
            });
            println!("{}", serde_json::to_string_pretty(&info).unwrap())
        }
        _ => return Err("use zero compose emit for objects with imports".into()),
    }
    Ok(())
}

/// Reuse the same provider validation for a system image's RAM-only import.
pub(crate) fn system_module(args: &[&str]) -> Result<Value> {
    modules::execute(args)
}

pub(crate) fn module_command(args: &[&str]) -> Result<()> {
    let v = modules::execute(args).unwrap_or_else(|why| json!({"certified":false,"issue":why}));
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
    ensure(v["certified"] != false, "module rejected · see JSON report")
}
