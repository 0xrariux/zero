// SPDX-License-Identifier: GPL-3.0-only
//! Three interpretations with a shared variable ordering. The verifier
//! uses neither the emitter’s register plan nor its assembly listing.
use super::{
    bdd::{self, Bdd, Proof, Word, boolean, constant},
    contract::Contract,
    machine::Program,
};
use crate::{
    macho::{self, executable::Image},
    native::digest,
    source::rule::{Op::*, Rel, Rule},
};
use serde_json::{Value, json};
use std::time::Instant;

const YES: &str = "proved";
const NO: &str = "refuted";
const UNKNOWN: &str = "unsupported";
const CODE: &[&str] = &[
    "body",
    "registers",
    "return_x0",
    "termination",
    "no_stack",
    "no_memory",
    "no_calls",
    "no_simd",
    "budget",
    "machine_source",
];

fn source_word(m: &mut Bdd, f: &Rule, args: &[Word], r: &mut Value) -> Proof<Word> {
    let mut values: Vec<Word> = vec![];
    let mut roots = vec![];
    for node in &f.nodes {
        let mut v = [0; 64];
        match node.op {
            Arg(k) => v = args[k],
            Const(n) => v = constant(n),
            Shl(a, k) => v[k as usize..].copy_from_slice(&values[a][..64 - k as usize]),
            Add(a, b) | Sub(a, b) => {
                let mut carry = 0;
                for (i, dest) in v.iter_mut().enumerate() {
                    let (x, y) = (values[a][i], values[b][i]);
                    let p = m.xor(x, y)?;
                    *dest = m.xor(p, carry)?;
                    // Majority carry for addition, borrow for subtraction.
                    let q = if matches!(node.op, Sub(..)) {
                        m.not(x)?
                    } else {
                        x
                    };
                    let gen_bit = m.and(q, y)?;
                    let prop = m.or(q, y)?;
                    let extra = m.and(prop, carry)?;
                    carry = m.or(gen_bit, extra)?;
                }
            }
            Compare(op, a, b) => {
                let (mut lt, mut eq) = (0, 1);
                for (&x, &y) in values[a].iter().zip(&values[b]) {
                    let diff = m.xor(x, y)?;
                    lt = m.ite(diff, y, lt)?;
                    eq = m.ite(diff, 0, eq)?;
                }
                let bit = match op {
                    Rel::Lt => lt,
                    Rel::Eq => eq,
                    Rel::Le => m.or(eq, lt)?,
                    Rel::Ge => m.not(lt)?,
                    Rel::Ne => m.not(eq)?,
                    Rel::Gt => {
                        let le = m.or(eq, lt)?;
                        m.not(le)?
                    }
                };
                v = boolean(bit);
            }
            And(a, b) => v = boolean(m.ite(values[a][0], values[b][0], 0)?),
            Select(c, a, b) => {
                for (i, dest) in v.iter_mut().enumerate() {
                    *dest = m.ite(values[c][0], values[a][i], values[b][i])?;
                }
            }
        }
        roots.push(json!(v.as_slice()));
        values.push(v);
    }
    r["source_roots"] = json!(roots);
    Ok(values[f.result])
}

fn caller(image: &Image<'_>, symbol: &str, target: usize) -> Proof<Value> {
    let (pc, body) = image.function(symbol)?;
    let w = u32::from_le_bytes(body.data.get(..4).ok_or("empty probe")?.try_into().unwrap());
    // An unconditional B preserves the argument registers and the
    // return address supplied by the caller of the probe.
    let dst = pc.checked_add_signed((((w << 6) as i32) >> 6) as isize * 4);
    if w >> 26 != 5 || dst != Some(target) {
        return Err(format!(
            "unsupported transfer from {symbol} to 0x{target:x}, first word {w:08x}"
        ));
    }
    Ok(
        json!({"symbol":symbol,"pc":pc,"word":format!("{w:08x}"),"target":target,
        "file_range":[body.offset,body.offset+4],"sha256":digest(&body.data[..4]),"preserves":["X0..X3","LR","SP"]}),
    )
}

struct Check<'a> {
    f: &'a Rule,
    contract: Option<&'a Contract>,
    m: Bdd,
    args: Vec<Word>,
    source: Word,
    expected: Option<Word>,
}

impl Check<'_> {
    fn compare(
        &mut self,
        key: &str,
        left: Word,
        right: Word,
        machine: Option<Word>,
        r: &mut Value,
    ) -> Proof<()> {
        if left == right {
            r["properties"][key] = json!(YES);
            return Ok(());
        }
        let bit = left.iter().zip(right).position(|(a, b)| *a != b).unwrap();
        let difference = self.m.xor(left[bit], right[bit])?;
        if difference == 0 {
            return Err("inconsistent ROBDD reduction".into());
        }
        let input = self
            .contract
            .and_then(|c| {
                c.probes
                    .iter()
                    .find(|p| self.m.value(&left, p) != self.m.value(&right, p))
            })
            .cloned()
            .unwrap_or_else(|| self.m.witness(difference));
        let a = self.m.value(&left, &input);
        let b = self.m.value(&right, &input);
        let eval = self.f.evaluate(&input);
        let expected = self.contract.map(|c| c.oracle(&input));
        if a == b
            || eval != self.m.value(&self.source, &input)
            || self.expected.map(|v| self.m.value(&v, &input)) != expected
        {
            return Err("witness disagrees with interpreter".into());
        }
        r["properties"][key] = json!(NO);
        r["witnesses"][key] = json!({"input":input,"source":eval,"contract":expected,
            "x0":machine.map(|x|self.m.value(&x,&input)),"lhs":a,"rhs":b,
            "first_different_bit":(a^b).trailing_zeros(),"pc":if machine.is_some(){r["last_pc"].clone()}else{Value::Null}});
        Ok(())
    }

    fn verify(
        &mut self,
        image: &[u8],
        probe: Option<&str>,
        region: Option<Region<'_>>,
        r: &mut Value,
    ) -> Proof<()> {
        self.args = self.m.inputs()?;
        self.source = source_word(&mut self.m, self.f, &self.args, r)?;
        r["source_output"] = json!(self.source.as_slice());
        if let Some(c) = self.contract {
            let expected = c.symbolic(&mut self.m, &self.args)?;
            self.expected = Some(expected);
            r["contract_output"] = json!(expected.as_slice());
            self.compare("source_contract", self.source, expected, None, r)?;
        }
        let symbol = format!("_{}", self.f.name);
        let executable = image.get(12..16) == Some(&2u32.to_le_bytes());
        let (start, body) = if let Some(region) = region {
            r["format"] = json!(region.format);
            r["abi"]["target"] = json!(region.target);
            r["abi"]["entry"] = json!(region.symbol);
            r["symbol"] = json!(region.symbol);
            r["assumptions"] = json!([
                "profile ARM64 ABI, u64 inputs, valid LR",
                "faithful immutable image, trusted frontend, object reader and ROBDD"
            ]);
            (region.pc, region.body)
        } else if executable {
            let mach = Image::parse(image)?;
            let pair = mach.function(&symbol)?;
            if let Some(name) = probe {
                r["caller"] = caller(&mach, name, pair.0)?;
                r["properties"]["caller"] = json!(YES)
            }
            pair
        } else {
            if probe.is_some() {
                return Err("linked probe requires an executable".into());
            }
            (0, macho::extract(image, &symbol)?)
        };
        if r["format"].is_null() {
            r["format"] = json!(if executable {
                "MH_EXECUTE"
            } else {
                "MH_OBJECT"
            });
        }
        r["symbol_sha256"] = json!(digest(body.data));
        let p = Program::parse(body.data, start, r)?;
        let len = 4 * p.count;
        r["body"] = json!({"pc_range":[p.start,p.start+len],"file_range":[body.offset,body.offset+len],
            "sha256":digest(&body.data[..len]),"instructions":p.count,"padding_bytes":body.data.len()-len});
        r["writes"] = json!({"gpr":p.writes.iter().map(|i|format!("X{i}")).collect::<Vec<_>>(),
            "nzcv":p.nzcv,"sp":false,"stack_bytes":0,"memory":[],"calls":[],"simd":[]});
        for key in [
            "body",
            "termination",
            "no_stack",
            "no_memory",
            "no_calls",
            "no_simd",
        ] {
            r["properties"][key] = json!(YES);
        }
        let budget = self.f.limits.max.is_none_or(|n| p.count <= n);
        r["properties"]["budget"] = json!(if budget { YES } else { NO });
        if !budget {
            r["witnesses"]["budget"] = json!({"instructions":p.count,"maximum":self.f.limits.max});
        }
        let out = p.run(&mut self.m, &self.args, r)?;
        r["properties"]["registers"] = json!(YES);
        r["properties"]["return_x0"] = json!(YES);
        r["machine_output"] = json!(out.as_slice());
        // Match by semantics. A value may span several words and the
        // emitter can choose the order and register assignment.
        for i in 0..p.count {
            if let Some(bits) = r["cfg"][i].get("roots") {
                let matches: Vec<_> = r["source_roots"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .enumerate()
                    .filter_map(|(id, root)| (bits == root).then_some(id))
                    .collect();
                r["cfg"][i]["equal_ir_nodes"] = json!(matches);
            }
        }
        self.compare("machine_source", out, self.source, Some(out), r)?;
        self.compare("normalized", out, boolean(out[0]), Some(out), r)?;
        if let Some(expected) = self.expected {
            self.compare("machine_contract", out, expected, Some(out), r)?;
            if let Some(w) = r["witnesses"].get_mut("source_contract") {
                let args: Vec<_> = w["input"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_u64().unwrap())
                    .collect();
                w["x0"] = json!(self.m.value(&out, &args));
            }
        }
        Ok(())
    }
}

pub(super) fn audit(
    f: &Rule,
    src: &str,
    image: &[u8],
    contract: Option<(&Contract, &str)>,
    probe: Option<&str>,
) -> Value {
    audit_region(f, src, image, contract, probe, None)
}

pub(super) struct Region<'a> {
    pub pc: usize,
    pub body: macho::Body<'a>,
    pub target: &'a str,
    pub symbol: &'a str,
    pub format: &'a str,
}

pub(super) fn audit_region(
    f: &Rule,
    src: &str,
    image: &[u8],
    contract: Option<(&Contract, &str)>,
    probe: Option<&str>,
    region: Option<Region<'_>>,
) -> Value {
    let start = Instant::now();
    let mut required = CODE.to_vec();
    required.extend(["source_contract", "machine_contract", "normalized"]);
    if probe.is_some() {
        required.push("caller")
    }
    let mut r = json!({"schema":"zero.pure/1","zero":env!("CARGO_PKG_VERSION"),"symbol":format!("_{}",f.name),
        "abi":super::abi(f),"ir":f.nodes,"result":f.result,"bindings":f.bindings,
        "source_sha256":digest(src),"contract_sha256":contract.map(|(_,s)|digest(s)),"image_sha256":digest(image),
        "rules_sha256":super::rules_hash(),"required":required,"properties":{},"witnesses":{},"issue":null,
        "method":"ROBDD, low bits first then argument, comparing all 64 result roots",
        "domain":"independent u64 inputs, source operations modulo 2^64, natural number contract sums",
        "assumptions":["Apple ARM64 ABI, integer arguments in X0..X3 as applicable, valid X30",
            "immutable text with common slide, trusted A64 semantics, frontend, Mach-O reader and ROBDD"],
        "outside":{"rust_consumer":"code beyond the requested probe is outside the model","arbitrary_memory_access":"unsupported","os_startup":"unsupported"},
        "certified":false,"translation_certified":false});
    for k in &required {
        r["properties"][k] = json!(UNKNOWN)
    }
    let mut proof = Check {
        m: Bdd::new(f.params.len()),
        f,
        contract: contract.map(|(c, _)| c),
        args: vec![],
        source: [0; 64],
        expected: None,
    };
    let res = proof.verify(image, probe, region, &mut r);
    if let Err(why) = &res {
        r["issue"] = json!({"status":UNKNOWN,"reason":why,"pc":r["last_pc"]})
    }
    r["bdd"] = json!({"variables":64*f.params.len(),"nodes":proof.m.len(),"ite_calls":proof.m.steps,
        "max_nodes":bdd::NODES,"max_steps":bdd::STEPS,"sha256":proof.m.hash()});
    r["translation_certified"] = json!(CODE.iter().all(|k| r["properties"][k] == YES));
    r["certified"] = json!(res.is_ok() && required.iter().all(|k| r["properties"][k] == YES));
    r["audit_ns"] = json!(start.elapsed().as_nanos());
    r
}
