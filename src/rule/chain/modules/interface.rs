// SPDX-License-Identifier: GPL-3.0-only
//! A small, closed contract language. Every role expands to one RAM effect
//! relation. Textual descriptions are never used as evidence for code.
use super::*;
use chain::region::{Kind, Slot};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Layout {
    size: u16,
    order: String,
    fields: Vec<(String, u16, u16)>,
    validator_sha256: String,
    view_sha256: String,
    offset: Slot,
    count: Option<Slot>,
    field_source: Option<Slot>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Interface {
    format: u16,
    pub name: String,
    pub role: String,
    signature: String,
    abi: String,
    alignment: u16,
    pub limit: u16,
    grant: String,
    protect: String,
    effects: String,
    pub stack: usize,
    layout: Option<Layout>,
    restrict: Option<Slot>,
    #[serde(default, skip_serializing, rename = "comment")]
    _comment: Option<String>,
}

impl Interface {
    pub fn symbol(&self) -> &str {
        self.name.rsplit('.').next().unwrap()
    }
    pub fn load(path: &Path) -> Result<Self> {
        let v: Self = parse(path)?;
        v.validate()
            .map_err(|why| format!("{} · {} · {why}", path.display(), v.name))?;
        Ok(v)
    }
    fn validate(&self) -> Result<()> {
        let (ns, sym) = self
            .name
            .split_once('.')
            .ok_or("expected qualified export")?;
        ensure(
            ident(ns) && ident(sym) && (sym == "_start") == (self.role == "entry"),
            "invalid module or symbol",
        )?;
        ensure(
            self.format == 1 && self.abi == "a64-ram-v1",
            "unsupported interface format or ABI",
        )?;
        ensure(
            self.stack <= 16384 && self.stack.is_multiple_of(16),
            "invalid stack budget",
        )?;
        ensure((1..=4095).contains(&self.limit), "unsupported copy limit")?;
        ensure(
            self.grant == "caller-exclusive" && self.protect == "whole-source",
            "unsupported authority or protected range",
        )?;
        let (signature, effects, align) = match self.role.as_str() {
            "transfer" | "delegate" => ("bytes,grant,u64,u64->u64", "copy-or-refuse", 1),
            "payload" => ("bytes,bytes,grant->u64", "validate-copy-or-refuse", 8),
            "field" => ("bytes,grant->u64", "validate-record-or-deny", 8),
            "entry" => ("->never", "policy-and-console", 8),
            _ => return Err("unknown contract role".into()),
        };
        ensure(self.signature == signature, "signature mismatch")?;
        ensure(
            self.effects == effects,
            "unsupported return or access effects",
        )?;
        ensure(self.alignment == align, "incompatible alignment")?;
        if let Some((a, w)) = self.restrict {
            ensure(
                self.role == "delegate" && u32::from(a) + u32::from(w) <= 4095,
                "unsupported grant restriction",
            )?;
        }
        let needs_layout = matches!(self.role.as_str(), "payload" | "field");
        ensure(
            self.layout.is_some() == needs_layout,
            "missing or unexpected layout",
        )?;
        if let Some(l) = &self.layout {
            ensure(
                l.order == "little" && l.size > 0 && l.size <= 4095 && l.size.is_multiple_of(align),
                "incompatible binary layout",
            )?;
            let mut end = 0;
            let mut names = BTreeSet::new();
            for (name, start, width) in &l.fields {
                ensure(
                    ident(name)
                        && names.insert(name)
                        && *start >= end
                        && [2, 4, 8].contains(width)
                        && start.is_multiple_of(*width)
                        && *start <= l.size
                        && *width <= l.size - *start,
                    "invalid or overlapping field",
                )?;
                end = start + width;
            }
            ensure(
                l.count.is_some() == (self.role == "payload")
                    && l.field_source.is_some() == (self.role == "field"),
                "incorrect source of payload",
            )?;
            for slot in [Some(l.offset), l.count, l.field_source]
                .into_iter()
                .flatten()
            {
                ensure(
                    l.fields.iter().any(|(_, a, b)| (*a, *b) == slot),
                    "slot outside declared layout",
                )?;
            }
            for hash in [&l.validator_sha256, &l.view_sha256] {
                ensure(
                    hash.len() == 64
                        && hash
                            .bytes()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                    "invalid validator digest",
                )?;
            }
        }
        Ok(())
    }
    // Serialize the typed declaration, including null options. Order within
    // the field array is significant. Presentation comments are discarded.
    pub fn describe(&self, t: Target) -> Value {
        let key = json!({"declaration":self,"target":t.triple(),"profile":format!("{t:?}"),
            "pcs":if t==Target::Mac {"Apple ARM64"}else{"AAPCS64"}});
        let states = match self.role.as_str() {
            "entry" => {
                json!({"success":"one checked policy invocation and bounded console operations","error":"terminal wait"})
            }
            "payload" => {
                json!({"2":"short, no descriptor reads","0":"validator refusal or transfer refusal","1":"validated transfer"})
            }
            "field" => {
                json!({"2":"short, no descriptor reads","0":"validator inactive","3":"active but transfer refused","1":"exact validated field recorded"})
            }
            _ => {
                json!({"0":"refused, all data unchanged","1":"copied, including valid empty request"})
            }
        };
        json!({"contract_sha256":digest(key.to_string()),"canonical":key,"status":states,
            "resources":{"stack":self.stack,"alignment":16,"volatile":"X0..X17, NZCV","preserves":"SP, X18..X30, SIMD on return",
            "termination":"acyclic calls and bounded loops under the platform model"},
            "relation":{"requires":"stable, flat ordinary RAM, real non-wrapping extents, separate aligned descriptor, private disjoint stack, exclusive caller grant until return",
            "guard":"present == 1, restriction fits, n <= limit, n <= r, offset <= w, n <= w-offset, W disjoint from all S",
            "refused":"no payload read or data store even temporarily, descriptor validation is separate",
            "copied":"one read S[i] and one W[i] = initial S[i] per index, no destination read, preserve all else, either order",
            "zero":"empty transfer has no payload effects, presence still required",
            "outside":"native authority provenance, loader, alias-free physical mapping, concurrency, DMA, mid-call revocation, faults, speculation, MMIO through views"}})
    }
    pub fn check(&self, g: &Graph, import: Option<&Self>, t: Target) -> Result<()> {
        let u = g
            .units
            .get(self.symbol())
            .ok_or("missing public definition")?;
        if self.role == "entry" {
            let Code::Entry(e) = &u.code else {
                return Err("entry signature mismatch".into());
            };
            let dep = import.ok_or("policy needs a payload import")?;
            ensure(
                t == Target::Boot
                    && dep.role == "payload"
                    && e.region.as_deref() == Some(dep.symbol())
                    && e.imports.len() == 1
                    && dep.limit == self.limit
                    && dep.alignment <= 8,
                "incompatible policy import",
            )?;
            ensure(
                e.steps
                    .iter()
                    .filter(|s| matches!(s.op, chain::entry::Op::Call(_)))
                    .count()
                    == 1,
                "expected one policy call",
            )?;
            return Ok(());
        }
        // The validator must not introduce another status through a
        // scalar wrapper. Leaf predicates are proved separately. By DAG
        // induction a call or a slot holding a call also has range {0,1}.
        for unit in g.units.values() {
            if let Code::Calls(c) = &unit.code {
                let boolean = |expr: &Expr| match expr {
                    Expr::Call(_) => true,
                    Expr::Atom(Atom::Slot(i)) => *i >= c.params.len(),
                    Expr::Atom(Atom::Literal(n)) => *n <= 1,
                };
                ensure(
                    boolean(&c.result) && c.guard.as_ref().is_none_or(|a| boolean(&a.otherwise)),
                    "validator scalar can return a non-boolean value",
                )?;
            }
        }
        let Code::Region(r) = &u.code else {
            return Err("expected a region export".into());
        };
        let role = match r.kind {
            Kind::Direct if r.delegate.is_none() => "transfer",
            Kind::Direct => "delegate",
            Kind::Payload => "payload",
            Kind::Field => "field",
        };
        ensure(
            self.role == role && self.limit == r.limit && self.restrict == r.restrict,
            "contract role, limit or restriction mismatch",
        )?;
        ensure(
            r.refusal == if role == "field" { 3 } else { 0 },
            "wrong refusal effect",
        )?;
        if role == "transfer" {
            ensure(
                import.is_none() && r.validator().is_none(),
                "unexpected provider dependency",
            )?;
        } else {
            let dep = import.ok_or("missing qualified transfer import")?;
            ensure(
                dep.role == "transfer"
                    && dep.limit == self.limit
                    && r.delegate.as_deref() == Some(dep.symbol()),
                "wrong transfer signature, width or qualified import",
            )?;
        }
        if let Some(l) = &self.layout {
            let view = &g.units[r.validator().ok_or("missing verified validator")?];
            let Code::View(v) = &view.code else {
                return Err("expected a view".into());
            };
            let mut fields = v
                .fields
                .iter()
                .map(|f| (f.name.clone(), f.offset, f.width))
                .collect::<Vec<_>>();
            fields.sort_by_key(|x| x.1);
            ensure(
                v.size == l.size
                    && v.align == self.alignment
                    && fields == l.fields
                    && v.order == l.order
                    && r.offset == Some(l.offset)
                    && r.field_source == l.field_source
                    && r.count == l.count,
                "incompatible field layout or source",
            )?;
            ensure(
                digest(&view.src) == l.validator_sha256
                    && digest(read(&Path::new(&view.path).with_extension("json"))?)
                        == l.view_sha256,
                "wrong descriptor decision contract",
            )?;
        }
        Ok(())
    }
}
