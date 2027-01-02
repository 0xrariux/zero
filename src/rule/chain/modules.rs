// SPDX-License-Identifier: GPL-3.0-only
//! Static modules with an explicit ABI-facing export. All helpers belong
//! to the producer's namespace. Each invocation replays untrusted evidence.
use super::*;
use serde::Deserialize;
use std::path::PathBuf;
mod interface;
use interface::Interface;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    name: String,
    export: String,
    imports: Vec<String>,
}
struct Package {
    graph: Graph,
    manifest: Manifest,
    export: Interface,
    import: Option<Interface>,
    dir: PathBuf,
}

fn parse<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T> {
    let b = read(p)?;
    ensure(
        b.len() <= crate::source::MAX_BYTES,
        "interface or manifest too large",
    )?;
    serde_json::from_slice(&b).map_err(|why| format!("{} · {why}", p.display()))
}
fn ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}
fn profile(s: &str) -> Result<Target> {
    if s == "boot" {
        Ok(Target::Boot)
    } else {
        Target::parse(s)
    }
}
fn paths(dir: &Path, suffix: &str) -> Result<Vec<String>> {
    let mut files = vec![];
    for ent in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let p = ent.map_err(|e| e.to_string())?.path();
        if p.extension().is_some_and(|x| x == suffix) {
            ensure(
                p.is_file() && !p.is_symlink(),
                "expected a regular module input",
            )?;
            files.push(p.to_str().ok_or("non UTF-8 module path")?.to_owned());
        }
    }
    files.sort();
    Ok(files)
}

// Resolve helper names in the typed tree, including private-to-private calls.
// The original text stays intact for the view and scalar dependency digests.
fn qualify(g: &mut Graph, public: &str, owner: &str) -> Result<()> {
    let ns = format!("zp{}_{owner}_", owner.len());
    let mut reachable = vec![];
    Graph::visit(&g.units, &public.to_owned(), &mut vec![], &mut reachable)?;
    ensure(
        reachable.len() == g.units.len(),
        "unused or unexported definition outside module graph",
    )?;
    let mut scoped = Units::new();
    for (name, mut unit) in std::mem::take(&mut g.units) {
        let private = name != public;
        let key = if private { format!("{ns}{name}") } else { name };
        unit.namespace = ns.clone();
        let rename = |names: &mut BTreeMap<String, usize>| {
            *names = std::mem::take(names)
                .into_iter()
                .map(|(k, n)| (format!("{ns}{k}"), n))
                .collect();
        };
        match &mut unit.code {
            Code::Region(r) => {
                ensure(!private, "private transfers are not supported")?;
                rename(&mut r.imports);
            }
            Code::View(v) => {
                v.name = key.clone();
                rename(&mut v.imports);
            }
            Code::Leaf(f) => f.name = key.clone(),
            Code::Calls(c) => {
                c.name = key.clone();
                rename(&mut c.imports);
                let expr = |e: &mut Expr| {
                    if let Expr::Call(k) = e {
                        k.name.insert_str(0, &ns)
                    }
                };
                expr(&mut c.result);
                if let Some(q) = &mut c.guard {
                    expr(&mut q.otherwise);
                }
                for (_, call) in &mut c.bindings {
                    call.name.insert_str(0, &ns);
                }
            }
            Code::Entry(_) => return Err("unexpected private entry".into()),
        }
        ensure(
            scoped.insert(key, unit).is_none(),
            "private symbol collision",
        )?;
    }
    g.order = reachable
        .into_iter()
        .map(|k| if k == public { k } else { format!("{ns}{k}") })
        .collect();
    g.units = scoped;
    Ok(())
}

impl Package {
    fn open(t: Target, src: &Path, output: &str) -> Result<Self> {
        let manifest: Manifest = parse(&src.join("module.json"))?;
        ensure(ident(&manifest.name), "invalid static module name")?;
        let chain = format!(
            "{} [{}] -> {}",
            manifest.name,
            manifest.export,
            manifest.imports.join(" -> ")
        );
        let build = || -> Result<_> {
            ensure(manifest.imports.len() <= 1, "ambiguous or multiple imports")?;
            let mut interfaces = BTreeMap::new();
            for p in paths(src, "zmi")? {
                let i = Interface::load(Path::new(&p))?;
                ensure(
                    interfaces.insert(i.name.clone(), i).is_none(),
                    "ambiguous interface declaration",
                )?;
            }
            let export = interfaces
                .remove(&manifest.export)
                .ok_or("missing export interface")?;
            let sym = export.symbol();
            let import = if let Some(name) = manifest.imports.first() {
                ensure(*name != manifest.export, "recursive import")?;
                let dep = interfaces
                    .remove(name)
                    .ok_or("missing interface or private import")?;
                ensure(dep.symbol() != sym, "ambiguous ABI symbol")?;
                Some(dep)
            } else {
                None
            };
            ensure(interfaces.is_empty(), "unused interface declaration")?;
            let files = paths(src, "zero")?;
            let g = if export.role == "entry" {
                ensure(files.len() == 1, "entry needs exactly one source")?;
                let path = files[0].clone();
                let text = crate::read_source(&path)?;
                let code = Code::Entry(chain::entry::parse(&path, &text)?);
                Graph {
                    units: BTreeMap::from([(
                        sym.to_owned(),
                        Unit {
                            path,
                            src: text,
                            code,
                            namespace: String::new(),
                        },
                    )]),
                    order: vec![sym.to_owned()],
                }
            } else {
                let mut g =
                    Graph::local(&files.iter().map(String::as_str).collect::<Vec<_>>(), false)?;
                ensure(g.units.contains_key(sym), "missing public definition")?;
                if let Some(dep) = &import {
                    ensure(
                        !g.units.contains_key(dep.symbol()),
                        "import collides with local or private symbol",
                    )?;
                }
                qualify(&mut g, sym, &manifest.name)?;
                if let Some(dep) = &import {
                    ensure(
                        !g.units.contains_key(dep.symbol()),
                        "import names a private helper",
                    )?;
                }
                g
            };
            export.check(&g, import.as_ref(), t)?;
            Ok((g, export, import))
        };
        let (graph, export, import) = build().map_err(|why| format!("{chain} · {why}"))?;
        Ok(Self {
            graph,
            manifest,
            export,
            import,
            dir: output.into(),
        })
    }
    fn proof(&self, t: Target, emit: bool) -> Result<Value> {
        if emit {
            self.graph.emit(t, &self.dir)?;
        }
        let mut assumptions = BTreeMap::new();
        let imported = self.import.as_ref().map(|i| {
            let decl = i.describe(t);
            assumptions.insert(
                i.symbol().to_owned(),
                machine::Summary {
                    stack: i.stack,
                    hash: String::new(),
                    id: decl["contract_sha256"].as_str().unwrap().into(),
                },
            );
            decl
        });
        let mut report = audit::using(
            &self.graph,
            t,
            &self.dir,
            None,
            audit::Input::Conditional(assumptions),
        )?;
        ensure(
            report["certified"] == true,
            &format!(
                "object proof failed · {} · {}",
                self.manifest.export, report["issue"]
            ),
        )?;
        let export = self.export.describe(t);
        let mut refs = BTreeMap::new();
        for (k, v) in report["objects"].as_object_mut().unwrap() {
            let unit = &self.graph.units[k];
            // Paths vary between builds. Bind bytes and typed names instead.
            v["source"] = json!(Path::new(&unit.path).file_name().unwrap().to_str().unwrap());
            if let Some(obj) = v["proof"].as_object_mut() {
                obj.remove("audit_ns");
            }
            if matches!(unit.code, Code::Region(_) | Code::Leaf(_) | Code::View(_)) {
                refs.insert(
                    k.clone(),
                    digest(read(&Path::new(&unit.path).with_extension("json"))?),
                );
            }
        }
        let required = report["objects"][self.export.symbol()]["max_stack"]
            .as_u64()
            .ok_or("missing depth")?;
        ensure(
            required <= self.export.stack as u64,
            &format!(
                "{} requires {required} bytes, public stack budget {}",
                self.manifest.export, self.export.stack
            ),
        )?;
        let mut evidence = json!({"schema":"zero.module/1","rules_sha256":crate::rule::rules_hash(),
            "module":self.manifest,"export":export,"assumption":imported,
            "references":refs,"required_stack":required,"objects":report["objects"],
            "status":if self.import.is_some(){"conditional"}else{"provider proved"}});
        evidence["proof_sha256"] = json!(digest(evidence.to_string()));
        let path = self.dir.join("proof.json");
        if emit {
            fs::write(path, serde_json::to_vec_pretty(&evidence).unwrap())
                .map_err(|e| e.to_string())?;
        } else {
            let previous: Value =
                serde_json::from_slice(&read(&path)?).map_err(|e| e.to_string())?;
            ensure(
                previous == evidence,
                &format!(
                    "{} · stale or altered conditional evidence, independent replay differs",
                    self.manifest.export
                ),
            )?;
        }
        Ok(evidence)
    }
}

fn visit(
    name: &str,
    units: &BTreeMap<String, Package>,
    trail: &mut Vec<String>,
    order: &mut Vec<String>,
) -> Result<()> {
    if order.iter().any(|k| k == name) {
        return Ok(());
    }
    let path = format!("{} -> {name}", trail.join(" -> "));
    ensure(
        !trail.iter().any(|k| k == name),
        &format!("recursive import {path}"),
    )?;
    let u = units
        .get(name)
        .ok_or_else(|| format!("{path} · missing public export or private import"))?;
    trail.push(name.into());
    if let Some(i) = &u.import {
        visit(&i.name, units, trail, order)?;
    }
    trail.pop();
    order.push(name.into());
    Ok(())
}

fn composition(t: Target, reserve: usize, image: &Path, pairs: &[&str]) -> Result<Value> {
    ensure(
        !pairs.is_empty() && pairs.len().is_multiple_of(2) && pairs.len() <= 128,
        "expected module directory and object directory pairs",
    )?;
    ensure(
        reserve.is_multiple_of(16)
            && (t != Target::Boot || reserve <= (entry::TOP - entry::BOTTOM) as usize),
        "invalid stack reservation",
    )?;
    let mut packages = BTreeMap::new();
    let mut owners = BTreeSet::new();
    let mut symbols = BTreeSet::new();
    for pair in pairs.as_chunks::<2>().0 {
        let module = Package::open(t, Path::new(pair[0]), pair[1])?;
        let name = module.manifest.export.clone();
        ensure(
            !packages.contains_key(&name),
            &format!("duplicate providers for {name}"),
        )?;
        ensure(
            owners.insert(module.manifest.name.clone()),
            "duplicate module instance",
        )?;
        for key in module.graph.units.keys() {
            ensure(
                symbols.insert(key.clone()),
                &format!("{name} · ambiguous ABI or private symbol {key}"),
            )?;
        }
        packages.insert(name, module);
    }
    ensure(symbols.len() <= 64, "too many functions")?;
    let mut order = vec![];
    if t == Target::Boot {
        let start = packages
            .iter()
            .find(|(_, p)| p.export.role == "entry")
            .ok_or("missing boot entry")?;
        visit(start.0, &packages, &mut vec![], &mut order)?;
        ensure(order.len() == packages.len(), "module outside entry graph")?;
    } else {
        for name in packages.keys() {
            visit(name, &packages, &mut vec![], &mut order)?;
        }
    }
    for name in &order {
        if let Some(dep) = &packages[name].import {
            let expected = dep.describe(t);
            let actual = packages[&dep.name].export.describe(t);
            ensure(
                expected == actual,
                &format!(
                    "{name} -> {} · canonical import mismatch · {} versus {}",
                    dep.name, expected["contract_sha256"], actual["contract_sha256"]
                ),
            )?;
        }
    }
    let mut bindings = vec![];
    let mut checked = BTreeMap::new();
    let mut graph = Graph {
        units: Units::new(),
        order: vec![],
    };
    for name in &order {
        let mut p = packages.remove(name).unwrap();
        let proof = p.proof(t, false).map_err(|why| format!("{name} · {why}"))?;
        bindings.push(json!({"export":name,"proof_sha256":proof["proof_sha256"],"assumption":proof["assumption"]["contract_sha256"],
            "contract_sha256":proof["export"]["contract_sha256"],"symbol":p.export.symbol(),"budget":p.export.stack,"status":proof["status"]}));
        for k in &p.graph.order {
            checked.insert(k.clone(), (p.dir.clone(), proof["objects"][k].clone()));
        }
        graph.order.append(&mut p.graph.order);
        graph.units.append(&mut p.graph.units);
    }
    let mut report = audit::using(
        &graph,
        t,
        Path::new("."),
        Some(image),
        audit::Input::Checked(checked),
    )?;
    if report["certified"] != true {
        return Ok(report);
    }
    let mut stacks = BTreeMap::<String, (usize, Vec<String>)>::new();
    for k in &graph.order {
        let unit = &report["linked"][k];
        let frame = graph.units[k].frame();
        let mut peak = (frame, vec![k.clone()]);
        if let Some(sites) = unit["proof"]["sites"].as_array() {
            for site in sites {
                let key = site["callee"].as_str().ok_or("missing call name")?;
                let (depth, trace) = stacks.get(key).ok_or("call outside acyclic graph")?;
                if frame + depth > peak.0 || peak.1.len() == 1 {
                    peak = (frame + depth, vec![k.clone()]);
                    peak.1.extend(trace.iter().cloned());
                }
            }
        }
        ensure(
            unit["max_stack"] == peak.0,
            &format!("stack summary mismatch for {k}"),
        )?;
        stacks.insert(k.clone(), peak);
    }
    for b in &bindings {
        let sym = b["symbol"].as_str().unwrap();
        ensure(
            stacks[sym].0 <= b["budget"].as_u64().unwrap() as usize,
            "linked depth exceeds public stack bound",
        )?;
    }
    let (depth, trace) = stacks.values().max_by_key(|(n, _)| *n).unwrap();
    ensure(
        *depth <= reserve,
        &format!(
            "stack reserve {reserve} below {depth} · {}",
            trace.join(" -> ")
        ),
    )?;
    report["modules"] = json!({"order":order,"bindings":bindings,"stack_paths":stacks,"critical_path":trace,
        "max_stack":depth,"reserved":reserve,"resolution":"replayed object proofs, transported consumer body, rebound every BL, rechecked linked providers and entry"});
    Ok(report)
}

pub(super) fn execute(args: &[&str]) -> Result<Value> {
    match args {
        ["describe", t, file] => Ok(Interface::load(Path::new(file))?.describe(profile(t)?)),
        ["emit", t, out, src] | ["check", t, src, out] => {
            let t = profile(t)?;
            let p = Package::open(t, Path::new(src), out)?;
            p.proof(t, args[0] == "emit")
        }
        ["audit", target, n, image, rest @ ..] => {
            let t = profile(target)?;
            let (prior, pairs) = if let ["--against", file, pairs @ ..] = rest {
                (Some(file), pairs)
            } else {
                (None, rest)
            };
            let mut proof = composition(
                t,
                n.parse().map_err(|_| "invalid stack size")?,
                Path::new(image),
                pairs,
            )?;
            if proof["certified"] != true {
                return Ok(proof);
            }
            for item in proof["linked"].as_object_mut().unwrap().values_mut() {
                if let Some(p) = item["proof"].as_object_mut() {
                    p.remove("audit_ns");
                }
            }
            if let Some(p) = prior {
                let old: Value =
                    serde_json::from_slice(&read(Path::new(p))?).map_err(|e| e.to_string())?;
                ensure(
                    old == proof,
                    "prior image certificate differs from independent verification",
                )?;
            }
            Ok(proof)
        }
        _ => Err(crate::USAGE.into()),
    }
}
