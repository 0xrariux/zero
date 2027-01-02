// SPDX-License-Identifier: GPL-3.0-only
//! Prove bottom-up twice. The second pass resolves actual branch words
//! and uses only the summaries established in that same image.
use super::{machine::Summary, *};
use crate::rule::{contract::Contract, proof};

fn parse(t: Target, g: &Graph, b: &[u8], name: Option<&str>) -> Result<Parsed> {
    match (t, name) {
        (Target::Mac, Some(k)) => mac::object(b, k),
        (Target::Mac, None) => mac::linked(b, &g.units),
        _ => elf::parse(b, t, &g.units, name),
    }
}

struct Pass<'a> {
    graph: &'a Graph,
    target: Target,
    linked: bool,
    summaries: BTreeMap<String, Summary>,
    reports: BTreeMap<String, Value>,
}
impl<'a> Pass<'a> {
    fn new(graph: &'a Graph, target: Target, linked: bool) -> Self {
        Self {
            graph,
            target,
            linked,
            summaries: BTreeMap::new(),
            reports: BTreeMap::new(),
        }
    }
    fn unit(
        &mut self,
        key: &str,
        image: &[u8],
        parsed: &Parsed,
        reuse: Option<&Value>,
    ) -> Result<()> {
        let body = parsed.bodies.get(key).ok_or("missing export")?;
        let data = body.data(image)?;
        let unit = &self.graph.units[key];
        let target = self.target;
        let symbol = target.symbol(key);
        let (proof, stack) = match &unit.code {
            Code::Region(r) if r.delegate.is_some() && reuse.is_some() => {
                transport(reuse.ok_or("missing conditional proof")?,body,data,parsed,&self.summaries,unit.frame())?
            }
            Code::Region(r)=>region_proof::prove(r,body,data,self.graph,self.linked.then_some(parsed),&self.summaries)
              .unwrap_or_else(|e|(json!({"certified":false,"issues":[e],"result":"unproved","final_state":"unproved","access":"unproved","abi":"unproved"}),0)),
            Code::View(v) => view_proof::prove(
                v,
                body,
                data,
                self.graph,
                self.linked.then_some(parsed),
                &self.summaries,
            )
            .unwrap_or_else(|e| {
                (
                    json!({"certified":false,"issues":[e],"calculation":"unproved",
                "access":"unproved","abi":"unproved","paths":"unsupported or invalid input"}),
                    0,
                )
            }),
            Code::Entry(e) => entry_proof::prove(
                e,
                body,
                data,
                self.linked.then_some(parsed),
                &self.summaries,
            )?,
            Code::Calls(c) => machine::prove(
                c,
                body,
                data,
                self.graph,
                self.linked.then_some(parsed),
                &self.summaries,
            )?,
            Code::Leaf(f) => {
                ensure(
                    body.relocations.is_empty(),
                    "relocation in a leaf without calls",
                )?;
                let path = Path::new(&unit.path).with_extension("json");
                let raw = String::from_utf8(read(&path)?).map_err(|e| e.to_string())?;
                ensure(raw.len() <= crate::source::MAX_BYTES, "contract too long")?;
                let c = Contract::parse(&raw, f.params.len())?;
                let region = proof::Region {
                    pc: body.start as usize,
                    body: crate::macho::Body {
                        offset: body.offset,
                        data,
                    },
                    target: target.triple(),
                    symbol: &symbol,
                    format: parsed.info["format"].as_str().unwrap(),
                };
                ensure(
                    body.start.checked_add(body.size as u64).is_some(),
                    "leaf address range overflows",
                )?;
                let r =
                    proof::audit_region(f, &unit.src, image, Some((&c, &raw)), None, Some(region));
                if r["certified"] != true {
                    return Err(format!(
                        "leaf rejected · {} {} {}",
                        r["properties"], r["witnesses"], r["issue"]
                    ));
                }
                ensure(r["body"]["padding_bytes"] == 0, "padding in leaf")?;
                (r, 0)
            }
        };
        if proof["certified"] == false {
            self.reports.insert(
                key.into(),
                json!({"proof":proof,"body":body,"sha256":digest(data)}),
            );
            return Ok(());
        }
        let hash = digest(data);
        let mut stable = proof.clone();
        stable.as_object_mut().unwrap().remove("audit_ns");
        let id = digest(
            json!([
                crate::rule::rules_hash(),
                target.triple(),
                key,
                digest(&unit.src),
                body,
                hash,
                stable
            ])
            .to_string(),
        );
        self.reports.insert(key.into(),json!({"symbol":symbol,"arity":unit.arity(),"body":body,
            "sha256":hash,"summary_sha256":id,"frame":unit.frame(),"max_stack":stack,"instructions":body.size/4,
            "source":unit.path,"source_sha256":digest(&unit.src),"proof":proof}));
        self.summaries
            .insert(key.into(), Summary { stack, hash, id });
        Ok(())
    }
}

fn compare(bytes: &[u8], original: &[u8], object: &Body, proof: &Value) -> Result<Vec<Value>> {
    ensure(
        bytes.len() == original.len(),
        "linked size differs from object",
    )?;
    let mut changes = vec![];
    for off in (0..bytes.len()).step_by(4) {
        let word = u32at(bytes, off)?;
        let before = u32at(original, off)?;
        if let Some(name) = object.relocations.get(&off) {
            let site = proof["sites"]
                .as_array()
                .and_then(|v| v.iter().find(|q| q["offset"] == off))
                .ok_or("relocation without a verified call")?;
            ensure(
                site["callee"] == *name && word >> 26 == 37 && before == 0x94000000,
                "target differs from relocation",
            )?;
            changes.push(
                json!({"offset":off,"from":format!("{before:08x}"),"to":format!("{word:08x}"),
                "target":site["target"],"relays":site["relays"],"name":name,"summary_sha256":site["summary_sha256"]}),
            );
        } else if word != before {
            return Err(format!("word changed outside a relocation at +{off:#x}"));
        }
    }
    Ok(changes)
}

pub(super) fn verify(g: &Graph, t: Target, d: &Path, image: Option<&Path>) -> Result<Value> {
    using(g, t, d, image, Input::Closed)
}

// Checked bodies never come from deserializing a purported certificate.
// They are constructed by the module verifier in this same process.
pub(super) enum Input {
    Closed,
    Conditional(BTreeMap<String, Summary>),
    Checked(BTreeMap<String, (std::path::PathBuf, Value)>),
}
pub(super) fn using(
    g: &Graph,
    t: Target,
    d: &Path,
    image: Option<&Path>,
    input: Input,
) -> Result<Value> {
    let mut objects = Pass::new(g, t, false);
    let mut checked = BTreeMap::new();
    match input {
        Input::Closed => (),
        Input::Conditional(imports) => objects.summaries = imports,
        Input::Checked(items) => checked = items,
    }
    let mut inputs = BTreeMap::new();
    for key in &g.order {
        let dir = checked.get(key).map(|x| x.0.as_path()).unwrap_or(d);
        let bytes = read(&dir.join(format!("{key}.o")))?;
        let p = parse(t, g, &bytes, Some(key)).map_err(|e| format!("{key}.o · {e}"))?;
        if let Some((_, verified)) = checked.get(key) {
            ensure(
                verified["object_sha256"] == digest(&bytes),
                "object changed after proof replay",
            )?;
            objects.reports.insert(key.clone(), verified.clone());
            inputs.insert(key, (bytes, p.bodies[key].clone()));
            continue;
        }
        objects
            .unit(key, &bytes, &p, None)
            .map_err(|e| format!("{key}.o · {e}"))?;
        if !objects.summaries.contains_key(key) {
            let r = &objects.reports[key];
            return Ok(
                json!({"certified":false,"issue":r["proof"]["issues"],"unit":key,
                "object_sha256":digest(&bytes),"object":r,"provenance":"unproved"}),
            );
        }
        let body = p.bodies[key].clone();
        let asm = read(&dir.join(format!("{key}.s")))?;
        // Text provenance only. Verification never invokes an assembler
        // or creates an object, even when replaying a module proof.
        ensure(
            asm == emit::assembly(t, &g.units[key])?.as_bytes(),
            "assembly differs from compiler output",
        )?;
        let r = objects.reports.get_mut(key).unwrap();
        r["container"] = p.info;
        r["object_sha256"] = json!(digest(&bytes));
        r["assembly_sha256"] = json!(digest(&asm));
        r["assembler_args"] = json!(assembler_args(t, key));
        inputs.insert(key, (bytes, body));
    }
    let mut report = json!({"schema":"zero.compose/1","zero":env!("CARGO_PKG_VERSION"),"target":t.triple(),
        "rules_sha256":crate::rule::rules_hash(),"order":g.order,"objects":objects.reports,"certified":true,
        "scope":if image.is_some(){"linked Zero functions"}else{"objects only, symbolic imports"},
        "abi":if t==Target::Mac{"Apple ARM64, integer subset"}else{"AAPCS64, integer subset"},
        "assumptions":["aligned valid incoming stack of at least max_stack bytes, valid LR, u64 inputs",
        "immutable text, correct loader and A64 semantics, trusted parser, verifier and ROBDD"],
        "outside":["Rust consumer","process startup","pointer validity","boot"]});
    if g.units.values().any(|u| matches!(u.code, Code::View(_))) {
        report["views"] = json!({
            "abi":"X0 base, X1 available bytes, optional X2 scalar, X0 result",
            "access":"architectural reads of stable normal RAM, not device memory",
            "evidence":"each path inherits the unit hypotheses and exclusions",
            "provenance":"generated assembly and audited objects, plus verified relocations for linked images",
            "tested_separately":["actual inputs","Rust adapter","serial and PC traces"]
        });
    }
    if g.units.values().any(|u| matches!(u.code, Code::Region(_))) {
        report["regions"] = json!({"trusted":"caller supplies actual RAM bounds, exclusive grant, stable inputs and disjoint stack",
            "model":"normal architectural execution, little-endian AArch64, no DMA, faults, concurrent changes or revocation",
            "outside":["native grant provenance","atomic visibility","crash recovery","physical isolation","speculation"]});
    }
    if t == Target::Boot {
        report["schema"] = json!("zero.boot/1");
        report["assumptions"] = json!([
            "QEMU virt-11.1, one little-endian AArch64 CPU, EL1h, DAIF masked, MMU off",
            "direct ELF loader, physical RAM, stable metadata and descriptors, exclusive grants, immutable code",
            "A64 semantics, correct parser, verifier and ROBDD, PL011 device responds to each transaction"
        ]);
        report["outside"] = json!([
            "firmware",
            "physical hardware",
            "interrupts and faults",
            "device progress and serial sink"
        ]);
    }
    if let Some(path) = image {
        let bytes = read(path)?;
        let mut p = parse(t, g, &bytes, None)?;
        let mut linked = Pass::new(g, t, true);
        let mut provenance = vec![];
        for key in &g.order {
            let (raw, obj) = &inputs[key];
            let entry = p.bodies.get_mut(key).unwrap();
            let symbol_size = entry.size;
            if t == Target::Mac && entry.size > obj.size {
                let extra = &entry.data(&bytes)?[obj.size..];
                ensure(
                    extra.len() <= 64
                        && extra
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .all(|w| *w == [0, 0, 0, 0] || *w == [31, 32, 3, 213]),
                    "unrecognized Mach-O padding",
                )?;
                entry.size = obj.size;
            }
            linked
                .unit(key, &bytes, &p, checked.get(key).map(|x| &x.1))
                .map_err(|e| format!("image · {key} · {e}"))?;
            let body = &p.bodies[key];
            let proof = &linked.reports[key]["proof"];
            // On a failed decode we can still identify unaccounted edits
            // outside BL sites. Only a successful linked proof can authorize BL.
            let failed = !linked.summaries.contains_key(key);
            let comparison = compare(
                body.data(&bytes)?,
                obj.data(raw)?,
                obj,
                if failed {
                    &objects.reports[key]["proof"]
                } else {
                    proof
                },
            );
            if matches!(g.units[key].code, Code::View(_) | Code::Region(_))
                && (failed || comparison.is_err())
            {
                return Ok(json!({"certified":false,"issue":proof["issues"],"unit":key,
                    "image":{"sha256":digest(&bytes)},"linked":linked.reports,
                    "rules_sha256":crate::rule::rules_hash(),"target":t.triple(),
                    "provenance":if comparison.is_err() {"refuted"}else{"unproved"},
                    "difference":comparison.err()}));
            }
            let patches = comparison.map_err(|e| format!("provenance · {key} · {e}"))?;
            let r = &objects.reports[key];
            let primitive = match g.units[key].code {
                Code::Entry(_) => {
                    "entry, bounded RAM, direct calls, volatile PL011, terminal waits"
                }
                Code::Region(_) => "validated byte copy under a caller grant",
                Code::View(_) => "bounded little-endian reads, field guards and scalar BL",
                Code::Leaf(_) => "integer predicate",
                Code::Calls(_) => {
                    "frame, u64 arguments, BL, optional conditional selection, restore"
                }
            };
            provenance.push(json!({"symbol":key,"section":if t==Target::Mac{"__TEXT,__text"}else{".text"},
                "source":r["source"],"source_sha256":r["source_sha256"],"assembly_sha256":r["assembly_sha256"],
                "primitive":primitive,
                "object":format!("{key}.o"),"object_sha256":r["object_sha256"],"object_body":obj,
                "linked_body":body,"linked_sha256":linked.reports[key]["sha256"],"relocations":patches,
                "padding":symbol_size-body.size}));
        }
        let max = linked.summaries.values().map(|s| s.stack).max().unwrap();
        report["image"] = json!({"sha256":digest(&bytes),"bytes":bytes.len(),"container":p.info});
        report["max_stack"] = json!(max);
        report["linked"] = json!(linked.reports);
        report["provenance"] = json!(provenance);
        report["provenance_verdict"] =
            json!("proved against supplied objects and allowed relocations");
        if matches!(t, Target::Bare | Target::Boot) {
            let n: usize = p.bodies.values().map(|b| b.size).sum();
            report["autonomy"] = json!({"certified":true,"entry":0,"boot":false,"libraries":[],"unresolved":[],"unattributed_rx_bytes":0,
                "code_bytes":n,"linker_added_code_bytes":0,"runtime":"none"});
        }
    }
    if image.is_some() && t == Target::Boot {
        report["scope"] =
            json!("whole RX, entry and reachable contracts under machine assumptions");
        report["autonomy"]["entry"] = report["image"]["container"]["entry"].clone();
        report["autonomy"].as_object_mut().unwrap().remove("boot");
        report["autonomy"]["execution"] = json!("requires separate observation");
        report["autonomy"]["reserved_stack"] = json!(entry::TOP - entry::BOTTOM);
        report["autonomy"]["before_call_stack"] = json!(g.units["_start"].frame());
    }
    Ok(report)
}

// Rebase the conditional proof. Only call displacement bits can change.
// Re-resolve every call, even when the new displacement equals the old one.
fn transport(
    object: &Value,
    body: &Body,
    data: &[u8],
    p: &Parsed,
    done: &BTreeMap<String, Summary>,
    frame: usize,
) -> Result<(Value, usize)> {
    let mut proof = object["proof"].clone();
    let mut peak = frame;
    let sites = proof["sites"]
        .as_array_mut()
        .ok_or("missing checked sites")?;
    for site in sites {
        let off = site["offset"].as_u64().ok_or("invalid site")? as usize;
        let pc = body.start + off as u64;
        let word = u32at(data, off)?;
        ensure(word >> 26 == 37, "linked call is not BL")?;
        let (key, relays) = machine::resolve(p, machine::branch_target(pc, word)?)?;
        ensure(
            site["callee"] == *key,
            &format!(
                "call at {pc:#x} · expected {}, reached {key} with a different contract",
                site["callee"]
            ),
        )?;
        let dep = done.get(key).ok_or("target has no linked proof")?;
        site["pc"] = json!(pc);
        site["lr"] = json!(pc + 4);
        site["relays"] = json!(relays);
        site["target"] = json!(p.bodies[key].start);
        site["body_sha256"] = json!(dep.hash);
        site["summary_sha256"] = json!(dep.id);
        site["stack_with_callee"] = json!(frame + dep.stack);
        peak = peak.max(frame + dep.stack);
    }
    let instructions = proof["instructions"]
        .as_array_mut()
        .ok_or("missing proof steps")?;
    ensure(
        data.len() == instructions.len() * 4,
        "consumer size changed",
    )?;
    for (i, item) in instructions.iter_mut().enumerate() {
        let pc = body.start + i as u64 * 4;
        let word = u32at(data, i * 4)?;
        if item["word"] != format!("{word:08x}") {
            let why = match item["op"].as_str() {
                Some("restore input" | "pass grant width in X2") => {
                    "consumer failed to preserve original arguments and granted extent"
                }
                _ => "unexplained change to consumer instruction",
            };
            ensure(
                item["word"] == "94000000" && word >> 26 == 37,
                &format!("at {pc:#x} · {why}"),
            )?;
        }
        item["word"] = json!(format!("{word:08x}"));
        item["pc"] = json!(pc);
        if let Some(target) = item["target"].as_u64() {
            item["target"] = json!(body.start + target);
        }
    }
    proof["transported_from"] = object["summary_sha256"].clone();
    Ok((proof, peak))
}
