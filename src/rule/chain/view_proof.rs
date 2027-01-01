// SPDX-License-Identifier: GPL-3.0-only
//! Decode a finite control-flow fragment. Terms are relative to the incoming
//! base. No register assignment or load order comes from the lowering pass.
use super::{machine::Summary, *};
use crate::source::chain::view::View;
use serde::Deserialize;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    structure: String,
    size: u16,
    align: u16,
    order: String,
    fields: Vec<(String, u16, u16)>,
    short: u64,
    reject: u64,
    requires: Vec<(String, u16)>,
    callee: String,
    arguments: Vec<String>,
    sources: BTreeMap<String, String>,
}

impl Spec {
    fn check(&self, v: &View, g: &Graph) -> Result<()> {
        let mut layout = v
            .fields
            .iter()
            .map(|f| (f.name.clone(), f.offset, f.width))
            .collect::<Vec<_>>();
        layout.sort_by_key(|f| f.1);
        ensure(
            self.fields == layout
                && self.order == "little"
                && self.size == v.size
                && self.align == v.align
                && self.structure == v.structure,
            "layout differs from reference",
        )?;
        ensure(
            self.short == 2
                && self.reject == 0
                && self.requires == v.requires
                && self.callee == v.callee()
                && self.arguments == v.arguments,
            "source decision or arguments differ from reference",
        )?;
        let mut reachable = vec![];
        Graph::visit(&g.units, &self.callee, &mut vec![], &mut reachable)?;
        let hashes = reachable
            .into_iter()
            .map(|k| {
                let hash = digest(&g.units[&k].src);
                (k, hash)
            })
            .collect::<BTreeMap<_, _>>();
        ensure(
            hashes == self.sources,
            "scalar dependencies differ from reference",
        )
    }
    fn term(&self, name: &str) -> Term {
        if name == "$arg" {
            return Term::Scalar;
        }
        let (_, offset, width) = self.fields.iter().find(|f| f.0 == name).unwrap();
        Term::Load {
            offset: *offset,
            width: *width,
            signed: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
enum Term {
    Unknown,
    Base,
    Available,
    Scalar,
    Load {
        offset: u16,
        width: u16,
        signed: bool,
    },
}

struct Decoder<'a> {
    start: u64,
    data: &'a [u8],
    at: usize,
    regs: [Term; 16],
    reads: Vec<(u16, u16)>,
    signed_load: bool,
    log: Vec<Value>,
}
impl Decoder<'_> {
    fn pc(&self) -> u64 {
        self.start + self.at as u64
    }
    fn peek(&self) -> Result<u32> {
        u32at(self.data, self.at)
    }
    fn take(&mut self, expected: &str, valid: bool) -> Result<u32> {
        let pc = self.pc();
        let word = self.peek()?;
        ensure(
            valid,
            &format!("{pc:#x} · unsupported word {word:08x}, expected {expected}"),
        )?;
        self.log
            .push(json!({"pc":pc,"word":format!("{word:08x}"),"op":expected}));
        self.at += 4;
        Ok(word)
    }
    fn exact(&mut self, op: &str, w: u32) -> Result<()> {
        self.take(op, self.peek()? == w).map(|_| ())
    }
    fn reg(&self, i: u32) -> Result<Term> {
        self.regs
            .get(i as usize)
            .copied()
            .filter(|v| *v != Term::Unknown)
            .ok_or_else(|| format!("{:#x} · invalid or undefined X{i}", self.pc()))
    }
    fn transfers(&mut self) -> Result<()> {
        loop {
            let w = self.peek()?;
            let rd = (w & 31) as usize;
            let term = if w & 0xffe0ffe0 == 0xaa0003e0 {
                let t = self.reg((w >> 16) & 31)?;
                self.take("MOV Xd, Xm", true)?;
                t
            } else {
                let (width, signed) = match w & 0xffc00000 {
                    0x79400000 => (2u16, false),
                    0xb9400000 => (4, false),
                    0xf9400000 => (8, false),
                    0x79800000 => (2, true),
                    0xb9800000 => (4, true),
                    _ => break,
                };
                let rn = (w >> 5) & 31;
                let base = self.reg(rn)?;
                self.take("scaled load from view", base == Term::Base)?;
                let offset = ((w >> 10) & 4095) as u16 * width;
                self.log.last_mut().unwrap()["base_register"] = json!(rn);
                self.signed_load |= signed;
                self.reads.push((offset, width));
                Term::Load {
                    offset,
                    width,
                    signed,
                }
            };
            let dst = self
                .regs
                .get_mut(rd)
                .ok_or("write outside volatile X0..X15")?;
            *dst = term;
            let last = self.log.last_mut().unwrap();
            last["rd"] = json!(rd);
            last["value"] = json!(term);
        }
        Ok(())
    }
    fn guard(&mut self, condition: u32, destination: usize) -> Result<(Term, u16)> {
        let w = self.peek()?;
        self.take("CMP Xn, imm12", w & 0xffc0001f == 0xf100001f)?;
        let value = self.reg((w >> 5) & 31)?;
        let imm = ((w >> 10) & 4095) as u16;
        let w = self.peek()?;
        let offset = ((w << 8) as i32 >> 13) as i64 * 4;
        let target = self.pc().checked_add_signed(offset);
        self.take(
            if condition == 3 {
                "B.LO short"
            } else {
                "B.NE reject"
            },
            w & 0xff00001f == 0x54000000 | condition
                && offset > 0
                && target == Some(self.start + destination as u64),
        )?;
        let last = self.log.last_mut().unwrap();
        last["compare"] = json!([value, imm]);
        last["target"] = json!(target);
        Ok((value, imm))
    }
    fn constant_return(&mut self, n: u64) -> Result<()> {
        self.exact("MOVZ X0, result", 0xd2800000 | ((n as u32) << 5))?;
        self.exact("RET", 0xd65f03c0)
    }
}

fn verdict(ok: bool) -> &'static str {
    if ok { "proved" } else { "refuted" }
}

pub(super) fn prove(
    v: &View,
    body: &Body,
    data: &[u8],
    g: &Graph,
    image: Option<&Parsed>,
    summaries: &BTreeMap<String, Summary>,
) -> Result<(Value, usize)> {
    let path = Path::new(&g.units[&v.name].path).with_extension("json");
    let raw = read(&path)?;
    ensure(
        raw.len() <= crate::source::MAX_BYTES,
        "view contract too long",
    )?;
    let mut spec: Spec =
        serde_json::from_slice(&raw).map_err(|e| format!("{} · {e}", path.display()))?;
    let ns = &g.units[&v.name].namespace;
    if !ns.is_empty() {
        spec.callee = format!("{ns}{}", spec.callee);
        spec.sources = spec
            .sources
            .into_iter()
            .map(|(k, h)| (format!("{ns}{k}"), h))
            .collect();
    }
    spec.check(v, g)?;
    ensure(
        data.len().is_multiple_of(4)
            && (32..=1024).contains(&data.len())
            && body.start.checked_add(data.len() as u64).is_some(),
        "unsupported view extent",
    )?;
    let short = data.len() - 8;
    let reject = short - 8;
    let mut d = Decoder {
        start: body.start,
        data,
        at: 0,
        regs: [Term::Unknown; 16],
        reads: vec![],
        signed_load: false,
        log: vec![],
    };
    d.regs[0] = Term::Base;
    d.regs[1] = Term::Available;
    if v.external.is_some() {
        d.regs[2] = Term::Scalar;
    }
    d.transfers()?;
    let early = d.reads.clone();
    let (length, bound) = d.guard(3, short)?;
    ensure(
        length == Term::Available,
        "length guard uses wrong register value",
    )?;
    d.transfers()?;
    let mut actual_tests = vec![];
    for _ in &spec.requires {
        actual_tests.push(d.guard(1, reject)?);
    }
    let before_args = d.reads.len();
    d.transfers()?;
    ensure(d.reads.len() == before_args, "late load in call setup")?;
    let actual_args = d.regs[..spec.arguments.len()].to_vec();
    d.exact("STP FP, LR, [SP, #-16]!", 0xa9bf7bfd)?;
    d.exact("MOV FP, SP", 0x910003fd)?;
    let pc = d.pc();
    let off = d.at;
    let bl = d.take("BL", d.peek()? >> 26 == 37)?;
    let (callee, target, relays) = if let Some(p) = image {
        let (key, relays) = machine::resolve(p, machine::branch_target(pc, bl)?)?;
        (key, Some(p.bodies[key].start), relays)
    } else {
        ensure(
            body.relocations.len() == 1 && bl == 0x94000000,
            "expected one unpatched call",
        )?;
        (
            body.relocations.get(&off).ok_or("missing BL relocation")?,
            None,
            vec![],
        )
    };
    ensure(callee == &spec.callee, "wrong scalar call target")?;
    let summary = summaries.get(callee).ok_or("missing scalar proof")?;
    let stack = 16 + summary.stack;
    d.exact("LDP FP, LR, [SP], #16", 0xa8c17bfd)?;
    d.exact("RET with scalar result", 0xd65f03c0)?;
    if !spec.requires.is_empty() {
        ensure(d.at == reject, "unexpected rejection block")?;
        d.constant_return(spec.reject)?;
    }
    ensure(d.at == short, "unexpected truncation block")?;
    d.constant_return(spec.short)?;
    ensure(d.at == data.len(), "unattributed code")?;

    let expected_tests = spec
        .requires
        .iter()
        .map(|(k, n)| (spec.term(k), *n))
        .collect::<Vec<_>>();
    let expected_args = spec
        .arguments
        .iter()
        .map(|k| spec.term(k))
        .collect::<Vec<_>>();
    let expected_reads = spec.fields.iter().map(|f| (f.1, f.2)).collect::<Vec<_>>();
    let mut actual_reads = d.reads.clone();
    actual_reads.sort_unstable();
    let exact = actual_reads == expected_reads;
    let gate = bound == spec.size;
    let short_safe = early.is_empty() && bound >= spec.size;
    let full_safe = early.is_empty() && exact;
    let access = short_safe && full_safe;
    let unsigned = !d.signed_load;
    let calc = gate && unsigned && actual_args == expected_args && actual_tests == expected_tests;
    let mut paths = vec![json!({"when":"available < decoded bound","bound":bound,
        "reads":early,"calls":[],"stack_bytes":0,"return":spec.short,
        "access":verdict(early.is_empty()),"calculation":verdict(gate),"abi":"proved"})];
    for i in 0..actual_tests.len() {
        paths.push(json!({"when":"available >= bound, previous tests equal, this test differs",
            "test":i,"reads":d.reads,"calls":[],"stack_bytes":0,"return":spec.reject,
            "access":verdict(access),"calculation":verdict(gate && actual_tests[..=i]==expected_tests[..=i]),
            "abi":"proved"}));
    }
    paths.push(
        json!({"when":"available >= bound and all tests equal","reads":d.reads,
        "calls":[callee],"return":"callee X0","stack_bytes":stack,
        "access":verdict(access),"calculation":verdict(calc),"abi":"proved"}),
    );
    let mut issues = vec![];
    if !gate {
        issues.push(format!(
            "wrong length bound {bound}, first mismatch at {}",
            bound.min(spec.size)
        ));
    }
    if !early.is_empty() {
        issues.push(format!("premature read at length 0: {early:?}"));
    }
    if !exact {
        issues.push(format!(
            "wrong field reads {actual_reads:?}, expected {expected_reads:?}"
        ));
    }
    if !unsigned {
        issues.push("signed extension".into());
    }
    if actual_args != expected_args {
        issues.push(format!(
            "wrong arguments {actual_args:?}, expected {expected_args:?}"
        ));
    }
    if actual_tests != expected_tests {
        issues.push(format!("wrong guards {actual_tests:?}"));
    }
    Ok((
        json!({
            "certified":access && calc,"issues":issues,"contract_sha256":digest(&raw),"spec":spec,
            "calculation":verdict(calc),"access":verdict(access),"abi":"proved",
            "hypotheses":["little-endian normal RAM, stable and readable for available bytes, no address wrap",
                "base aligned to layout for nonempty input, empty base unrestricted",
                "valid LR, aligned writable stack disjoint from view and text, immutable code"],
            "addressing":"Load(offset,width) reads [incoming X0 + offset, incoming X0 + offset + width)",
            "length_domain":"all unsigned X1 satisfying the memory hypotheses",
            "calculation_scope":"on returning memory operations, guard partition, scalar arguments and return",
            "outside":["fault handling","speculation and timing","host pointer validity","MMIO"],
            "termination":"forward branches, verified returning scalar call, exact FP/LR restore, RET",
            "writes":"private stack only on the scalar call path",
            "instructions":d.log,"decoded_tests":actual_tests,"paths":paths,
            "sites":[{"pc":pc,"offset":off,"callee":callee,"target":target,"relays":relays,"arguments":actual_args,
                "lr":pc+4,"sp_delta":-16,"stack_with_callee":stack,"body_sha256":summary.hash,"summary_sha256":summary.id}]
        }),
        stack,
    ))
}
