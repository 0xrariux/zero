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
    fn unit(&mut self, key: &str, image: &[u8], parsed: &Parsed) -> Result<()> {
        let body = parsed.bodies.get(key).ok_or("missing export")?;
        let data = body.data(image)?;
        let unit = &self.graph.units[key];
        let target = self.target;
        let symbol = target.symbol(key);
        let (proof, stack) = match &unit.code {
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
    let mut objects = Pass::new(g, t, false);
    let mut inputs = BTreeMap::new();
    for key in &g.order {
        let bytes = read(&d.join(format!("{key}.o")))?;
        let p = parse(t, g, &bytes, Some(key)).map_err(|e| format!("{key}.o · {e}"))?;
        objects
            .unit(key, &bytes, &p)
            .map_err(|e| format!("{key}.o · {e}"))?;
        let body = p.bodies[key].clone();
        let asm = emit::assembly(t, &g.units[key])?;
        ensure(
            asm.as_bytes() == read(&d.join(format!("{key}.s")))?,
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
    if t == Target::Boot {
        report["schema"] = json!("zero.boot/1");
        report["assumptions"] = json!([
            "QEMU virt-11.1, one little-endian AArch64 CPU, EL1h, DAIF masked, MMU off",
            "direct ELF loader, physical RAM, read-only input stable and immutable code",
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
                .unit(key, &bytes, &p)
                .map_err(|e| format!("image · {key} · {e}"))?;
            let body = &p.bodies[key];
            let patches = compare(
                body.data(&bytes)?,
                obj.data(raw)?,
                obj,
                &linked.reports[key]["proof"],
            )
            .map_err(|e| format!("provenance · {key} · {e}"))?;
            let r = &objects.reports[key];
            provenance.push(json!({"symbol":key,"section":if t==Target::Mac{"__TEXT,__text"}else{".text"},
                "source":r["source"],"source_sha256":r["source_sha256"],"assembly_sha256":r["assembly_sha256"],
                "primitive":if matches!(g.units[key].code,Code::Entry(_)){"entry, bounded RAM, direct calls, volatile PL011, terminal waits"}else if g.units[key].frame()==0{"integer predicate"}else{"frame, u64 arguments, BL, optional conditional selection, restore"},
                "object":format!("{key}.o"),"object_sha256":r["object_sha256"],"object_body":obj,
                "linked_body":body,"linked_sha256":linked.reports[key]["sha256"],"relocations":patches,
                "padding":symbol_size-body.size}));
        }
        let max = linked.summaries.values().map(|s| s.stack).max().unwrap();
        report["image"] = json!({"sha256":digest(&bytes),"bytes":bytes.len(),"container":p.info});
        report["max_stack"] = json!(max);
        report["linked"] = json!(linked.reports);
        report["provenance"] = json!(provenance);
        if matches!(t, Target::Bare | Target::Boot) {
            let n: usize = p.bodies.values().map(|b| b.size).sum();
            report["autonomy"] = json!({"certified":true,"entry":0,"boot":false,"libraries":[],"unresolved":[],"unattributed_rx_bytes":0,
                "code_bytes":n,"linker_added_code_bytes":0,"runtime":"none"});
        }
    }
    if image.is_some() && t == Target::Boot {
        report["scope"] = json!("whole RX, entry and scalar contracts under machine assumptions");
        report["autonomy"]["entry"] = report["image"]["container"]["entry"].clone();
        report["autonomy"].as_object_mut().unwrap().remove("boot");
        report["autonomy"]["execution"] = json!("requires separate observation");
        report["autonomy"]["reserved_stack"] = json!(entry::TOP - entry::BOTTOM);
        report["autonomy"]["before_call_stack"] = json!(g.units["_start"].frame());
    }
    Ok(report)
}
