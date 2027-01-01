// SPDX-License-Identifier: GPL-3.0-only
//! Translation validation of the entry, independent of the assembly emitter.
//! Match each typed operation with decoded fields, including every transfer.
//! Stack slots are single-assignment. Nothing live across BL lives in a GPR.
use super::{machine::Summary, *};
use crate::source::chain::entry::{Entry, Op};

struct Decoder<'a> {
    pc: u64,
    data: &'a [u8],
    offset: usize,
    slots: usize,
    words: Vec<Value>,
}
impl Decoder<'_> {
    fn addr(&self) -> u64 {
        self.pc + self.offset as u64
    }
    fn read(&mut self, op: &str) -> Result<u32> {
        let w = u32at(self.data, self.offset)?;
        self.words
            .push(json!({"pc":self.addr(),"word":format!("{w:08x}"),"action":op}));
        self.offset += 4;
        Ok(w)
    }
    fn exact(&mut self, op: &str, want: u32) -> Result<()> {
        let pc = self.addr();
        let w = self.read(op)?;
        ensure(
            w == want,
            &format!("{pc:#x} · unsupported word {w:08x}, expected {op}"),
        )
    }
    fn constant(&mut self, r: u32, n: u64) -> Result<()> {
        let pc = self.addr();
        let w = self.read("MOVZ Xd, imm16")?;
        ensure(
            w & 0xffe0001f == (0xd2800000 | r),
            "expected 64-bit MOVZ without shift",
        )?;
        let mut v = (w >> 5 & 65535) as u64;
        for shift in 1..=3 {
            if (n >> (shift * 16)) & 65535 == 0 {
                continue;
            }
            let w = self.read("MOVK Xd, imm16, LSL")?;
            ensure(
                w & 0xffe0001f == (0xf2800000 | r | (shift << 21)),
                "invalid MOVK or shift",
            )?;
            v |= ((w >> 5 & 65535) as u64) << (shift * 16);
        }
        ensure(
            v == n,
            &format!("{pc:#x} · constant X{r} {v:#x} differs from {n:#x}"),
        )
    }
    fn value(&mut self, r: u32, a: Atom) -> Result<()> {
        match a {
            Atom::Slot(i) => {
                ensure(i < self.slots, "stack read before definition")?;
                self.exact("LDR Xd, [SP, slot]", 0xf94003e0 | ((i as u32) << 10) | r)
            }
            Atom::Literal(n) => self.constant(r, n),
        }
    }
    fn branch(&mut self, op: &str, base: u32, bits: u32, addr: u64) -> Result<()> {
        let pc = self.addr();
        let w = self.read(op)?;
        let shift = if bits == 26 { 0 } else { 5 };
        let mask = ((1 << bits) - 1) << shift;
        let delta = (((w << (32 - bits - shift)) as i32) >> (32 - bits)) as i64 * 4;
        ensure(
            w & !mask == base && pc.checked_add_signed(delta) == Some(addr),
            &format!("{pc:#x} · expected {op} to {addr:#x}"),
        )
    }
    fn dsb(&mut self) -> Result<()> {
        self.exact("DSB SY", 0xd5033f9f)
    }
}

fn policy(d: &mut Decoder<'_>, error: u64, guards: &mut Vec<u64>) -> Result<Value> {
    d.constant(12, entry::INPUT)?;
    let mut edges = vec![];
    for i in 0..6 {
        d.exact(
            "LDR bounded policy metadata",
            0xf9400180 | (i << 10) | (i + 1),
        )?;
    }
    let mut check = |d: &mut Decoder<'_>, rule: &str| -> Result<()> {
        guards.push(d.addr());
        edges.push(json!({"pc":d.addr(),"reason":rule}));
        d.branch("B.HI invalid policy", 0x54000008, 19, error)
    };
    d.exact("CMP available, #32", 0xf100803f)?;
    check(d, "descriptor extent")?;
    d.exact("CMP grant, #1", 0xf10004df)?;
    check(d, "presence")?;
    d.constant(9, 128)?;
    for (r, base, len) in [
        (2, "source start", "source length"),
        (4, "destination start", "destination length"),
    ] {
        d.exact("CMP start, arena size", 0xeb09001f | (r << 5))?;
        check(d, base)?;
        d.exact("SUB remaining, size, start", 0xcb00012a | (r << 16))?;
        d.exact("CMP length, remaining", 0xeb0a001f | ((r + 1) << 5))?;
        check(d, len)?;
    }
    d.exact("ADD X0, metadata, #48", 0x9100c180)?;
    d.exact("ADD X11, metadata, #96", 0x9101818b)?;
    d.exact("ADD X2, arena, source offset", 0x8b020162)?;
    d.exact("ADD X4, arena, destination offset", 0x8b040164)?;
    let b = entry::INPUT;
    Ok(json!({"metadata":[b,b+48],"descriptor":[b+48,b+80],
        "guards":[[b+80,b+96],[b+224,b+240]],"arena":[b+96,b+224],
        "failure_edges":edges,"error":error,"authorization":"independent trusted loader policy",
        "bounds":"both windows in arena, GRANT iff word 5 == 1, descriptor disjoint"}))
}

pub(super) fn prove(
    e: &Entry,
    body: &Body,
    data: &[u8],
    image: Option<&Parsed>,
    callees: &BTreeMap<String, Summary>,
) -> Result<(Value, usize)> {
    ensure(
        data.len() >= 32 && data.len().is_multiple_of(4) && data.len() <= 65536,
        "invalid entry size",
    )?;
    let error = body.start + data.len() as u64 - 16;
    let mut d = Decoder {
        pc: body.start,
        data,
        offset: 0,
        slots: 0,
        words: vec![],
    };
    let mut sites = vec![];
    let mut spans = vec![];
    let mut terminals = vec![];
    let mut guards = vec![];
    let mut max_reads = 0u64;
    let mut max_stack = e.frame();
    let mut sp_set = None;
    let mut final_sp = None;
    for step in &e.steps {
        let pc = d.addr();
        let mut effects = json!({});
        match &step.op {
            Op::Stack => {
                ensure(d.offset == 0, "late SP initialization")?;
                d.constant(9, entry::TOP)?;
                sp_set = Some(d.addr());
                d.exact("MOV SP, X9", 0x9100013f)?;
                d.exact("MOVZ X29, 0", 0xd280001d)?;
                ensure(
                    e.frame() <= 4095 && e.frame().is_multiple_of(16),
                    "misaligned entry frame",
                )?;
                if e.frame() > 0 {
                    d.exact("SUB SP, SP, frame", 0xd10003ff | ((e.frame() as u32) << 10))?;
                }
                final_sp = Some(entry::TOP - e.frame() as u64);
                effects = json!({"initial_sp_unused":true,"sp":final_sp,"stack_access":false,"top":entry::TOP});
            }
            Op::CurrentEl => {
                d.exact("MRS X0, CurrentEL", 0xd5384240)?;
                d.exact("LSR X0, X0, 2", 0xd342fc00)?;
            }
            Op::Load(off) => {
                ensure(
                    *off <= (if e.views.is_empty() { 24 } else { 8 }) && off.is_multiple_of(8),
                    "read outside input record",
                )?;
                d.constant(12, entry::INPUT)?;
                d.exact(
                    "LDR X0, [X12, input offset]",
                    0xf9400180 | ((*off as u32 / 8) << 10),
                )?;
                effects = json!({"read64_le":entry::INPUT+*off as u64,"region":if e.views.is_empty(){"input"}else{"metadata"}});
            }
            Op::Choose8(a, choices) => {
                d.value(9, *a)?;
                d.constant(0, choices[0].into())?;
                for (i, &v) in choices.iter().enumerate().skip(1) {
                    d.constant(10, v.into())?;
                    d.exact("CMP X9, choice", 0xf100013f | ((i as u32) << 10))?;
                    d.exact("CSEL X0, X10, X0, EQ", 0x9a800140)?;
                }
                effects = json!({"input":a,"bytes":choices,"default":choices[0]});
            }
            Op::Add8(a, n) => {
                d.value(0, *a)?;
                d.exact("ADD X0, X0, imm8", 0x91000000 | ((*n as u32) << 10))?;
                d.exact("AND X0, X0, 255", 0x92401c00)?;
            }
            Op::Call(c) => {
                let sp = final_sp.ok_or("BL before SP setup")?;
                ensure(sp.is_multiple_of(16), "misaligned SP at BL")?;
                if e.region.as_ref() == Some(&c.name) {
                    ensure(c.args.is_empty(), "policy has no user-supplied arguments")?;
                    effects = policy(&mut d, error, &mut guards)?;
                }
                let view = e.views.contains(&c.name);
                for (i, &a) in c.args.iter().enumerate() {
                    d.value(i as u32 + u32::from(view), a)?
                }
                if view {
                    d.exact("CMP X1, #48", 0xf100c03f)?;
                    guards.push(d.addr());
                    let guard_pc = d.addr();
                    d.branch("B.HI error", 0x54000008, 19, error)?;
                    d.constant(0, entry::INPUT + 16)?;
                    effects = json!({"base":entry::INPUT+16,"available":c.args[0],
                        "limit_exclusive":entry::INPUT+64,"unsigned_max":48,"guard_pc":guard_pc,"over_limit":error});
                }
                let at = d.addr();
                let off = d.offset;
                let dst = if let Some(p) = image {
                    let start = p.bodies.get(&c.name).ok_or("missing target")?.start;
                    d.branch("direct BL to imported symbol", 0x94000000, 26, start)
                        .map_err(|why| format!("call {} · {why}", c.name))?;
                    Some(start)
                } else {
                    ensure(
                        body.relocations.get(&off) == Some(&c.name),
                        "wrong relocation on entry call",
                    )?;
                    d.exact("BL with relocation", 0x94000000)?;
                    None
                };
                let proof = callees
                    .get(&c.name)
                    .ok_or("call without verified summary")?;
                max_stack = max_stack.max(e.frame() + proof.stack);
                sites.push(
                    json!({"pc":at,"offset":off,"callee":c.name,"target":dst,"relays":[],
                    "sp":sp,"stack_with_callee":e.frame()+proof.stack,"lr":at+4,"arguments":c.args,
                    "return_x0":d.slots,"body_sha256":proof.hash,"summary_sha256":proof.id}),
                );
            }
            Op::Require(a, n) => {
                d.value(9, *a)?;
                d.constant(10, *n as u64)?;
                d.exact("CMP X9, X10", 0xeb0a013f)?;
                guards.push(d.addr());
                d.branch("B.NE error", 0x54000001, 19, error)?;
                effects = json!({"unequal":error});
            }
            Op::Wait { offset, bit, limit } => {
                ensure(
                    *offset == 24 && matches!(bit, 3 | 5) && *limit > 0,
                    "invalid register or wait",
                )?;
                d.constant(12, entry::UART)?;
                d.constant(11, *limit as u64)?;
                let poll = d.addr();
                d.dsb()?;
                d.exact("LDR W10, [X12, FR]", 0xb940198a)?;
                d.dsb()?;
                d.branch(
                    "TBZ W10, bit, ready",
                    0x3600000a | ((*bit as u32) << 19),
                    14,
                    poll + 28,
                )?;
                d.exact("SUBS X11, X11, 1", 0xf100056b)?;
                d.branch("B.NE poll", 0x54000001, 19, poll)?;
                guards.push(d.addr());
                d.branch("B error", 0x14000000, 26, error)?;
                max_reads += *limit as u64;
                effects = json!({"volatile_read32":entry::UART+24,"max_reads":limit,"fresh_each_time":true,
                    "ready_when_clear":bit,"loop":poll,"ready":d.addr(),"timeout":error});
            }
            Op::Write(off, a) => {
                ensure(
                    matches!(off, 0 | 36 | 40 | 44 | 48 | 56),
                    "register is not writable",
                )?;
                d.constant(12, entry::UART)?;
                d.value(9, *a)?;
                d.dsb()?;
                d.exact(
                    "STR W9, [X12, UART register]",
                    0xb9000189 | ((*off as u32 / 4) << 10),
                )?;
                d.dsb()?;
                effects = json!({"volatile_write32":entry::UART+*off as u64,"value":a});
            }
            Op::Halt(status) => {
                if *status == 1 {
                    ensure(pc == error, "incorrect error path address")?
                }
                d.constant(0, *status as u64)?;
                d.dsb()?;
                let wait = d.addr();
                d.exact("WFI", 0xd503207f)?;
                d.branch("B wait", 0x14000000, 26, wait)?;
                terminals.push(json!({"status_x0":status,"start":pc,"wfi":wait,"resume":wait+4}));
            }
        }
        if step.binding.is_some() {
            ensure((d.slots + 1) * 8 <= e.frame(), "store outside entry frame")?;
            d.exact(
                "STR X0, [SP, new slot]",
                0xf90003e0 | ((d.slots as u32) << 10),
            )?;
            effects["defined_slot"] = json!(d.slots);
            d.slots += 1;
        }
        spans.push(json!({"line":step.line,"binding":step.binding,"op":step.op,"start":pc,"end":d.addr(),"effects":effects}));
    }
    ensure(
        d.offset == data.len() && d.slots == e.slots && terminals.len() == 2,
        "unattributed code or missing terminal path",
    )?;
    ensure(
        image.is_some() || sites.len() == body.relocations.len(),
        "relocation without call",
    )?;
    ensure(
        max_stack as u64 <= entry::TOP - entry::BOTTOM,
        "insufficient stack reservation",
    )?;
    Ok((
        json!({"certified":true,"entry_abi":"no caller, no input registers, never returns",
        "sp_set_at":sp_set,"sp":final_sp,"frame":e.frame(),"max_stack":max_stack,
        "lowest_sp":entry::TOP-max_stack as u64,"sites":sites,"steps":spans,"words":d.words,
        "failure_edges":guards,"failure_target":error,"terminals":terminals,"max_status_reads":max_reads,
        "data":if e.region.is_some() {"read-only metadata and descriptor, controlled arena stores, private stack, PL011"}else{"read-only input, initialized stack slots, whitelisted ordered MMIO"},
        "call_clobbers":["X0..X17","NZCV","LR"],"simd":false,
        "termination":"finite computation under returning MMIO and verified calls, then intentional WFI loop",
        "outside":["MMIO response and hardware correctness","interrupts","loader and observed output"]}),
        max_stack,
    ))
}
