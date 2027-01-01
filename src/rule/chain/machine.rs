// SPDX-License-Identifier: GPL-3.0-only
//! Relational proof by symbolic traces. Slot 0..arity denotes inputs,
//! arity+i denotes the (arbitrary) X0 returned by the i-th verified call.
//! Equality of traces includes the order and absence of calls on each arm.
use super::*;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct Event {
    callee: String,
    arguments: Vec<Atom>,
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct Trace {
    calls: Vec<Event>,
    condition: Option<(Atom, Atom, bool)>,
    result: Atom,
}
fn source(c: &Caller, take: bool) -> Trace {
    let event = |k: &Call| Event {
        callee: k.name.clone(),
        arguments: k.args.clone(),
    };
    let mut calls: Vec<_> = c.bindings.iter().map(|(_, x)| event(x)).collect();
    let condition = c.guard.as_ref().map(|g| (g.left, g.right, g.equal == take));
    let result = match if let Some(g) = &c.guard
        && !take
    {
        &g.otherwise
    } else {
        &c.result
    } {
        Expr::Atom(v) => *v,
        Expr::Call(k) => {
            let v = Atom::Slot(c.params.len() + calls.len());
            calls.push(event(k));
            v
        }
    };
    Trace {
        calls,
        condition,
        result,
    }
}

pub(super) struct Summary {
    pub stack: usize,
    pub hash: String,
    pub id: String,
}
struct Interpreter<'a> {
    caller: &'a Caller,
    body: &'a Body,
    words: &'a [u8],
    graph: &'a Graph,
    image: Option<&'a Parsed>,
    summaries: &'a BTreeMap<String, Summary>,
    seen: BTreeSet<usize>,
    sites: BTreeMap<usize, Value>,
    max_stack: usize,
}

impl Interpreter<'_> {
    fn path(&mut self, branch: bool) -> Result<(Trace, Value)> {
        let arity = self.caller.params.len();
        let mut regs = [None; 16];
        for (i, d) in regs.iter_mut().take(arity).enumerate() {
            *d = Some(Atom::Slot(i))
        }
        let mut frame = None;
        let mut slots = BTreeMap::<usize, Atom>::new();
        let mut fp = false;
        let mut restored = false;
        let mut flags = None;
        let mut condition = None;
        let mut calls = vec![];
        let mut log = vec![];
        let mut ip = 0usize;
        loop {
            let w = u32at(self.words, ip)
                .map_err(|_| format!("function exits without RET at +{ip:#x}"))?;
            let pc = self.body.start + ip as u64;
            self.seen.insert(ip);
            let d = (w & 31) as usize;
            let a = (w >> 5 & 31) as usize;
            let b = (w >> 16 & 31) as usize;
            let reg = |i: usize| {
                regs.get(i)
                    .copied()
                    .flatten()
                    .ok_or_else(|| format!("{pc:#x} · volatile, forbidden or uninitialized X{i}"))
            };
            let mut next = ip + 4;
            let mut op = json!({"pc":pc,"word":format!("{w:08x}")});
            if ip == 0 {
                ensure(
                    w & 0xffc07fff == 0xa9807bfd,
                    "missing initial pre-indexed FP/LR save",
                )?;
                let imm = (((w << 10) as i32) >> 25) * 8;
                ensure(
                    imm < 0 && (-imm) as usize == self.caller.frame() && imm % 16 == 0,
                    "invalid frame size or alignment",
                )?;
                let n = (-imm) as usize;
                frame = Some(n);
                self.max_stack = self.max_stack.max(n);
                op["save_fp_lr"] = json!({"bytes":n,"fp":0,"lr":8});
            } else if ip == 4 {
                ensure(w == 0x910003fd, "missing frame pointer link")?;
                fp = true;
                op["fp"] = json!("SP");
            } else if w == 0xd65f03c0 {
                ensure(
                    restored && frame.is_none() && !fp && ip + 4 == self.words.len(),
                    "return without frame restoration or incomplete body",
                )?;
                let result = reg(0)?;
                op["return_x0"] = json!(result);
                log.push(op);
                return Ok((
                    Trace {
                        calls,
                        condition,
                        result,
                    },
                    json!(log),
                ));
            } else {
                let n = frame.ok_or("expected RET X30 after restoration")?;
                if w & 0xffc07fff == 0xa8c07bfd {
                    let imm = (((w << 10) as i32) >> 25) * 8;
                    ensure(
                        imm as usize == n && fp,
                        "invalid FP/LR restoration or SP displacement",
                    )?;
                    fp = false;
                    frame = None;
                    restored = true;
                    op["restore_fp_lr"] = json!(n);
                } else if w & 0xffc003e0 == 0xf90003e0 || w & 0xffc003e0 == 0xf94003e0 {
                    let off = ((w >> 10) & 4095) as usize * 8;
                    ensure(
                        d < 16 && off >= 16 && off + 8 <= n,
                        "access outside local frame or across saved FP/LR",
                    )?;
                    if w >> 22 & 1 == 0 {
                        let value = reg(d)?;
                        slots.insert(off, value);
                        op["store"] = json!({"offset":off,"x":d,"value":value});
                    } else {
                        let value = *slots.get(&off).ok_or("uninitialized stack read")?;
                        regs[d] = Some(value);
                        op["load"] = json!({"offset":off,"x":d,"value":value});
                    }
                } else if w & 0xff800000 == 0xd2800000 || w & 0xff800000 == 0xf2800000 {
                    ensure(d < 16, "invalid destination for constant")?;
                    let shift = (w >> 21 & 3) * 16;
                    let old = if w >> 29 & 1 == 0 {
                        0
                    } else {
                        let Atom::Literal(v) = reg(d)? else {
                            return Err("MOVK on nonconstant".into());
                        };
                        v
                    };
                    let val = (old & !(65535u64 << shift)) | (((w >> 5 & 65535) as u64) << shift);
                    regs[d] = Some(Atom::Literal(val));
                    op["constant"] = json!({"x":d,"value":val});
                } else if w & 0xffe0fc1f == 0xeb00001f {
                    flags = Some((reg(a)?, reg(b)?, pc));
                    op["compare64"] = json!(flags);
                } else if w & 0xff00001e == 0x54000000 {
                    ensure(condition.is_none(), "multiple decisions outside model")?;
                    let (left, right, from) =
                        flags.ok_or("NZCV undefined or clobbered by a call")?;
                    let disp = ((w << 8) as i32 >> 13) as i64 * 4;
                    ensure(disp > 0, "backward conditional branch")?;
                    if branch {
                        next = ip + disp as usize
                    }
                    condition = Some((left, right, (w & 1 == 0) == branch));
                    op["decision"] = json!({"nzcv_pc":from,"taken":branch,"equal":condition.unwrap().2,"target":pc+disp as u64});
                } else if w >> 26 == 5 {
                    let disp = ((w << 6) as i32 >> 6) as i64 * 4;
                    ensure(disp > 0, "cycle or external branch")?;
                    next = ip + disp as usize;
                    op["jump"] = json!(pc + disp as u64);
                } else if w >> 26 == 37 {
                    ensure(fp && n % 16 == 0, "misaligned stack at BL")?;
                    let (callee, dst, relays) = if let Some(parsed) = self.image {
                        let dest = branch_target(pc, w)?;
                        let (key, relays) =
                            resolve(parsed, dest).map_err(|e| format!("BL at {pc:#x} · {e}"))?;
                        (key, Some(parsed.bodies[key].start), relays)
                    } else {
                        (
                            self.body
                                .relocations
                                .get(&ip)
                                .ok_or("BL without relocation")?,
                            None,
                            vec![],
                        )
                    };
                    let summary = self.summaries.get(callee).ok_or_else(|| {
                        format!("no verified summary for target {callee} at {pc:#x}")
                    })?;
                    let target = &self.graph.units[callee];
                    let arguments = (0..target.arity()).map(reg).collect::<Result<Vec<_>>>()?;
                    let event = Event {
                        callee: callee.clone(),
                        arguments,
                    };
                    let value = Atom::Slot(arity + calls.len());
                    let site = json!({"pc":pc,"offset":ip,"target":dst,"relays":relays,"callee":callee,"body_sha256":summary.hash,
                        "summary_sha256":summary.id,"sp_delta":-(n as i64),"stack_with_callee":n+summary.stack,
                        "lr":pc+4,"arguments":event.arguments,"return_x0":value});
                    self.sites.insert(ip, site.clone());
                    self.max_stack = self.max_stack.max(n + summary.stack);
                    op["bl"] = site;
                    calls.push(event);
                    // X16/X17 and X18 are never legal inputs to this model.
                    regs.fill(None);
                    flags = None;
                    regs[0] = Some(value);
                } else {
                    return Err(format!(
                        "{pc:#x} · unsupported word {w:08x}, check width, frame, restoration and return"
                    ));
                }
            }
            ensure(
                next > ip && next < self.words.len(),
                "branch outside body or missing RET",
            )?;
            op["next"] = json!(self.body.start + next as u64);
            log.push(op);
            ip = next;
        }
    }
}

pub(super) fn prove(
    c: &Caller,
    body: &Body,
    data: &[u8],
    graph: &Graph,
    parsed: Option<&Parsed>,
    summaries: &BTreeMap<String, Summary>,
) -> Result<(Value, usize)> {
    ensure(
        data.len().is_multiple_of(4)
            && data.len() <= 16384
            && body.start.checked_add(1 << 28).is_some(),
        "unsupported function range",
    )?;
    let count = data.len() / 4;
    ensure(
        c.budget.is_none_or(|k| count <= k),
        "instruction budget exceeded",
    )?;
    let mut vm = Interpreter {
        caller: c,
        body,
        words: data,
        graph,
        image: parsed,
        summaries,
        seen: BTreeSet::new(),
        sites: BTreeMap::new(),
        max_stack: 0,
    };
    let mut paths = vec![];
    for &branch in if c.guard.is_some() {
        &[false, true][..]
    } else {
        &[false][..]
    } {
        let (actual, log) = vm.path(branch)?;
        let expected = source(c, !branch);
        if actual != expected {
            return Err(format!(
                "trace mismatch in condition, calls, arguments or result · expected {expected:?}, got {actual:?}"
            ));
        }
        paths.push(json!({"source":expected,"machine":actual,"instructions":log}));
    }
    ensure(
        vm.seen.len() == count,
        "unreachable or unexplained instruction bytes",
    )?;
    ensure(
        parsed.is_some() || vm.sites.keys().eq(body.relocations.keys()),
        "BL sites differ from relocations",
    )?;
    let sites: Vec<_> = vm.sites.values().collect();
    Ok((
        json!({"certified":true,"properties":{"arguments":"proved","calls_and_guards":"proved","return_x0":"proved",
         "frame_and_lr":"proved","sp_alignment":"proved","stack_only":"proved","budget":"proved",
         "termination":"proved","volatile_liveness":"proved","coverage":"proved"},
         "ir":c,"paths":paths,"sites":sites,"frame":c.frame(),"max_stack":vm.max_stack,
         "instructions":count,"slot_semantics":"inputs in order, then X0 of each successive call",
         "effects":{"clobbered":["X0..X17","NZCV"],"preserved":["X18..X30","SP","V0..V31"],"data":"private frame and callee frames only"}}),
        vm.max_stack,
    ))
}

pub(super) fn branch_target(pc: u64, w: u32) -> Result<u64> {
    let disp = ((w << 6) as i32 >> 6) as i64 * 4;
    pc.checked_add_signed(disp)
        .ok_or_else(|| "branch target out of bounds".into())
}

// The closed bare profile has no space for veneers. A host linker may
// insert a B chain or a position independent ADRP/ADD/BR X16 veneer.
// Reject PLT/GOT loads, interior labels, unresolved or cyclic transfers.
pub(super) fn resolve(parsed: &Parsed, mut dest: u64) -> Result<(&String, Vec<Value>)> {
    let mut relays = vec![];
    let mut seen = BTreeSet::new();
    loop {
        if let Some((name, _)) = parsed.bodies.iter().find(|(_, b)| b.start == dest) {
            return Ok((name, relays));
        }
        let (base, code) = parsed
            .host_text
            .as_ref()
            .ok_or("target without standalone provenance")?;
        ensure(seen.len() < 8 && seen.insert(dest), "relay cycle or limit")?;
        let pos = dest.checked_sub(*base).ok_or("relay outside text")? as usize;
        let w = u32at(code, pos)?;
        let (target, size) = if w >> 26 == 5 {
            (branch_target(dest, w)?, 4)
        } else if w & 0x9f00001f == 0x90000010 {
            let add = u32at(code, pos + 4)?;
            ensure(
                add & 0xffc003ff == 0x91000210 && u32at(code, pos + 8)? == 0xd61f0200,
                "unrecognized X16 relay",
            )?;
            let imm = ((w >> 5 & 0x7ffff) << 2) | (w >> 29 & 3);
            let delta = (((imm << 11) as i32 >> 11) as i64) * 4096 + ((add >> 10) & 4095) as i64;
            (
                (dest & !4095)
                    .checked_add_signed(delta)
                    .ok_or("ADRP overflow")?,
                12,
            )
        } else {
            return Err(format!("unverified target {dest:#x} or relay {w:08x}"));
        };
        let raw = slice(code, pos, size)?;
        let end = dest.checked_add(size as u64).ok_or("relay end overflows")?;
        ensure(
            target.is_multiple_of(4)
                && parsed
                    .bodies
                    .values()
                    .all(|b| end <= b.start || dest >= b.start + b.size as u64),
            "relay inside a function or misaligned",
        )?;
        relays.push(
            json!({"pc":dest,"bytes":raw,"target":target,"writes":if size==12{"X16"}else{"none"}}),
        );
        dest = target;
    }
}

#[test]
fn linker_relays_preserve_lr_and_arguments() {
    // b +4, adrp x16, page, add x16,x16,#64, br x16.
    let words = [0x14000001u32, 0x90000010, 0x91010210, 0xd61f0200];
    let mut p = Parsed {
        bodies: BTreeMap::from([(
            "dest".to_string(),
            Body {
                start: 0x1040,
                offset: 64,
                size: 4,
                relocations: BTreeMap::new(),
            },
        )]),
        host_text: Some((
            0x1000,
            words.into_iter().flat_map(u32::to_le_bytes).collect(),
        )),
        info: Value::Null,
    };
    let (k, r) = resolve(&p, 0x1000).unwrap();
    assert_eq!(k, "dest");
    assert_eq!(r.len(), 2);
    p.host_text = Some((0x1000, 0x14000000u32.to_le_bytes().to_vec()));
    assert!(resolve(&p, 0x1000).is_err());
    p.host_text = None;
    assert!(resolve(&p, 0x1000).is_err());
}
