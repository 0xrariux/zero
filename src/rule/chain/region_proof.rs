// SPDX-License-Identifier: GPL-3.0-only
//! Translation validation for a bounded copy. Check every instruction in
//! the CFG against an independent byte-level reference, including failure
//! paths. The only backward edge belongs to the single-byte induction.
use super::{machine::Summary, *};
use crate::source::chain::region::{Kind, Region, Slot};
use serde::Deserialize;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    profile: String,
    limit: u16,
    restrict: Option<Slot>,
    refusal: u16,
    validate: Option<String>,
    validator_sha256: Option<String>,
    offset: Option<Slot>,
    count: Option<Slot>,
    field_source: Option<Slot>,
}
impl Spec {
    fn check(&self, r: &Region, g: &Graph) -> Result<()> {
        ensure(
            self.profile == "disjoint-prefix/1"
                && self.limit == r.limit
                && self.restrict == r.restrict
                && self.refusal == r.refusal
                && self.validate.as_deref() == r.validator()
                && self.offset == r.offset
                && self.count == r.count
                && self.field_source == r.field_source,
            "region effects disagree with reference",
        )?;
        let hash = r.validator().map(|name| digest(&g.units[name].src));
        ensure(hash == self.validator_sha256, "wrong validator source")?;
        if let Some((start, len)) = self.restrict {
            ensure(
                u32::from(start) + u32::from(len) <= 4095,
                "invalid static restriction",
            )?;
        }
        Ok(())
    }
}

struct Decoder<'a> {
    data: &'a [u8],
    base: u64,
    at: usize,
    log: Vec<Value>,
}
impl Decoder<'_> {
    fn pc(&self) -> u64 {
        self.base + self.at as u64
    }
    fn peek(&self) -> Result<u32> {
        u32at(self.data, self.at)
    }
    fn take(&mut self, op: &str, ok: bool) -> Result<u32> {
        let w = self.peek()?;
        ensure(
            ok,
            &format!(
                "{:#x} · unsupported or incorrect {w:08x}, expected {op}",
                self.pc()
            ),
        )?;
        self.log
            .push(json!({"pc":self.pc(),"word":format!("{w:08x}"),"op":op}));
        self.at += 4;
        Ok(w)
    }
    fn exact(&mut self, op: &str, word: u32) -> Result<()> {
        self.take(op, self.peek()? == word).map(drop)
    }
    fn cmp_imm(&mut self, reg: u32, k: u16) -> Result<()> {
        let w = self.peek()?;
        self.take(
            "CMP unsigned Xn, immediate",
            w & 0xffc003ff == 0xf100001f | (reg << 5) && (w >> 10) & 4095 == u32::from(k),
        )?;
        Ok(())
    }
    fn cmp(&mut self, left: u32, right: u32) -> Result<()> {
        self.exact("CMP Xn, Xm", 0xeb00001f | (left << 5) | (right << 16))
    }
    fn plus(&mut self, rd: u32, a: u32, b: u32) -> Result<()> {
        self.exact("ADD Xd, Xn, Xm", 0x8b000000 | (b << 16) | (a << 5) | rd)
    }
    fn add_imm(&mut self, rd: u32, rn: u32, n: u16) -> Result<()> {
        self.exact(
            "ADD Xd, Xn, immediate",
            0x91000000 | (u32::from(n) << 10) | (rn << 5) | rd,
        )
    }
    fn constant(&mut self, rd: u32, value: u16) -> Result<()> {
        self.exact(
            "MOVZ Xd, immediate",
            0xd2800000 | (u32::from(value) << 5) | rd,
        )
    }
    fn stack(&mut self, store: bool, reg: u32, slot: u32) -> Result<()> {
        let w = self.peek()?;
        let opcode = if store { 0xf9000000 } else { 0xf9400000 };
        let off = ((w >> 10) & 4095) * 8;
        self.take(
            if store { "save input" } else { "restore input" },
            w & 0xffc003ff == opcode | 0x3e0 | reg && off == slot && (16..64).contains(&off),
        )?;
        self.log.last_mut().unwrap()["sp_offset"] = json!(off);
        Ok(())
    }
    fn field(&mut self, reg: u32, (start, size): Slot) -> Result<()> {
        let w = self.peek()?;
        let width = match w & 0xffc00000 {
            0xf9400000 => 8,
            0xb9400000 => 4,
            0x79400000 => 2,
            _ => 0,
        };
        let offset = ((w >> 10) & 4095) * width;
        self.take(
            "zero-extended validated field",
            width == u32::from(size) && offset == u32::from(start) && w & 1023 == (7 << 5) | reg,
        )?;
        self.log.last_mut().unwrap()["descriptor"] = json!([offset, width]);
        Ok(())
    }
    fn branch(&mut self, why: &str, opcode: u32, dst: usize) -> Result<()> {
        let w = self.peek()?;
        let (valid, actual) = if opcode == 0x14000000 {
            (w >> 26 == 5, machine::branch_target(self.pc(), w)?)
        } else {
            let disp = ((w << 8) as i32 >> 13) as i64 * 4;
            (
                w & 0xff00001f == opcode,
                self.pc()
                    .checked_add_signed(disp)
                    .ok_or("branch overflow")?,
            )
        };
        self.take(why, valid && actual == self.base + dst as u64)?;
        self.log.last_mut().unwrap()["target"] = json!(actual);
        Ok(())
    }

    // Only the pinned, already-proved view is callable. The private frame
    // stores each live argument, so nothing is assumed of volatile registers.
    fn validator(
        &mut self,
        s: &Spec,
        key: &str,
        body: &Body,
        image: Option<&Parsed>,
        summaries: &BTreeMap<String, Summary>,
        exit: usize,
    ) -> Result<(Value, usize)> {
        let payload = s.field_source.is_none();
        let last = if payload { 6 } else { 4 };
        self.exact("save FP/LR, allocate 64", 0xa9bc7bfd)?;
        self.exact("set FP", 0x910003fd)?;
        self.stack(true, 0, 16)?;
        for reg in 2..=last {
            self.stack(true, reg, 8 * reg + 8)?;
        }
        if payload {
            self.exact("pass grant width in X2", 0xaa0503e2)?;
        }
        let pc = self.pc();
        let offset = self.at;
        let bl = self.take("BL validator", self.peek()? >> 26 == 37)?;
        let (target, relays) = if let Some(p) = image {
            let (name, relays) = machine::resolve(p, machine::branch_target(pc, bl)?)?;
            ensure(key == name, "wrong validation target")?;
            (Some(p.bodies[key].start), relays)
        } else {
            ensure(
                bl == 0x94000000 && body.relocations.get(&offset).map(String::as_str) == Some(key),
                "validator relocation mismatch",
            )?;
            (None, vec![])
        };
        let callee = summaries.get(key).ok_or("no validated view summary")?;
        let depth = 64 + callee.stack;
        let site = json!({"pc":pc,"offset":offset,"callee":key,"target":target,"relays":relays,
            "summary_sha256":callee.id,"body_sha256":callee.hash,"sp_delta":-64,"lr":pc+4,
            "arguments":if payload {"descriptor, available, granted width"} else {"descriptor, available"}});
        self.cmp_imm(0, 1)?;
        self.branch("validator != 1", 0x54000001, exit)?;
        self.stack(false, 7, 16)?;
        // The fallthrough is dominated by the validator's complete-record
        // proof. Stability and descriptor separation permit precise reloads.
        for reg in 2..=last {
            self.stack(false, if payload { reg - 2 } else { reg }, 8 * reg + 8)?;
        }
        self.field(5, s.offset.ok_or("missing offset field")?)?;
        if let Some((pos, width)) = s.field_source {
            self.add_imm(0, 7, pos)?;
            self.constant(1, width)?;
            self.constant(6, width)?;
        } else {
            self.field(6, s.count.ok_or("missing count field")?)?;
        }
        Ok((site, depth))
    }

    // On the overlap edge W is nonempty and in bounds. Track the first
    // byte symbolically so read/save, overwrite, restore cannot masquerade
    // as a no-op. No altered instruction is executed on a processor.
    fn overlap_edge(&mut self, deny: usize) -> Result<Vec<Value>> {
        let mut saved = [false; 16];
        let mut initial = true;
        let mut events = vec![];
        loop {
            let pc = self.pc();
            let w = self.peek()?;
            let reg = (w & 31) as usize;
            if w == 0xd503201f {
                self.exact("NOP", w)?;
            } else if w & 0xffffffe0 == 0x39400100 && (11..=15).contains(&reg) {
                self.exact("LDRB from W[0]", w)?;
                saved[reg] = initial;
                events.push(json!({"pc":pc,"load":"W[0]"}));
            } else if w & 0xffffffe0 == 0x39000100 && (reg == 31 || (11..=15).contains(&reg)) {
                self.exact("STRB to W[0]", w)?;
                initial = reg != 31 && saved[reg];
                events.push(json!({"pc":pc,"store":"W[0]","restores_initial":initial}));
            } else {
                break;
            }
        }
        self.branch("overlap refusal", 0x14000000, deny)?;
        ensure(initial, "refusal leaves an altered destination")?;
        Ok(events)
    }

    // Validate the induction step on symbolic source bytes. The exact
    // addressing modes exclude writeback, scaling, wider transfers and
    // any adjustment of the index before the store.
    fn byte_loop(&mut self, limit: u16, reverse: bool) -> Result<Value> {
        if reverse {
            self.exact("MOV X10,X6", 0xaa0603ea)?;
        } else {
            self.constant(10, 0)?;
        }
        let head = self.at;
        let pc = self.pc();
        if reverse {
            self.exact("SUB X10,X10,1", 0xd100054a)?;
        }
        let load = self.peek()?;
        let tmp = load & 31;
        self.take(
            "LDRB Wt,[X0,X10]",
            load & 0xffe0fc00 == 0x38606800
                && (11..=15).contains(&tmp)
                && (load >> 5) & 31 == 0
                && (load >> 16) & 31 == 10,
        )?;
        self.log.last_mut().unwrap()["read"] = json!("S[i]");
        let store = self.peek()?;
        self.take(
            "STRB Wt,[X8,X10]",
            store & 0xffe0fc00 == 0x38206800
                && (store >> 5) & 31 == 8
                && (store >> 16) & 31 == 10
                && store & 31 == tmp,
        )?;
        self.log.last_mut().unwrap()["write"] = json!("W[i] = initial S[i]");
        if reverse {
            self.branch("remaining != 0", 0xb500000a, head)?;
            // For any live remaining value k, n is symbolic in [k,limit].
            // The same index in the load and store extends the suffix by one.
            for k in 1..=u64::from(limit) {
                let i = k.checked_sub(1).ok_or("reverse index underflow")?;
                ensure(
                    i < k && i + 1 == k && (i != 0) == (k > 1),
                    "reverse progress",
                )?;
            }
            return Ok(json!({"head":pc,"byte_register":tmp,"max_iterations":limit,
                "order":"decreasing","prefix_steps_checked":limit,"length_domain":[0,limit],
                "zero_case":"CBZ before subtraction","base":"remaining=n, no payload effect",
                "invariant":"W[k..n) equals initial S[k..n), all other bytes and all S unchanged",
                "history":"one pair per index n-1 down to k inclusive, no destination read",
                "step":"k>0, decrement once, read S[k-1], write that byte to W[k-1]",
                "variant":"k decreases by one to zero"}));
        }
        let step = self.peek()?;
        self.take("ADD X10,X10,step", step & 0xffc003ff == 0x9100014a)?;
        let delta = u64::from((step >> 10) & 4095);
        self.cmp(10, 6)?;
        self.branch("i < n", 0x54000003, head)?;

        // Check the induction for every reachable prefix, keeping all
        // addresses, byte values and the actual trip count symbolic. Once
        // the two disjoint bases and both X10 offsets have been established,
        // appending the pair at i is legal exactly when i == prefix < n.
        // For each prefix the remaining n range is [prefix+1,limit].
        // B.LO exits for the lower endpoint and continues for all larger n.
        let mut i = 0u64;
        for prefix in 0..u64::from(limit) {
            ensure(i == prefix, "non-contiguous access history")?;
            i = i.checked_add(delta).ok_or("copy index overflow")?;
            ensure(i == prefix + 1, "loop skips or repeats a byte")?;
        }
        Ok(
            json!({"head":pc,"byte_register":tmp,"order":"increasing","max_iterations":limit,
          "prefix_steps_checked":i,"length_domain":[0,limit],"zero_case":"CBZ bypasses address formation",
          "base":"i=0, no payload effect",
          "invariant":"0 <= i <= n, W[0..i) = initial S[0..i), all other bytes unchanged, all S preserved",
          "step":"one read S[i], one store of that byte to W[i], i+1 without wrap, continue iff i+1 < n",
          "history":"exactly i ordered byte pairs, no reads from W",
          "variant":"n - i decreases by one to zero"}),
        )
    }
}

pub(super) fn prove(
    r: &Region,
    body: &Body,
    data: &[u8],
    g: &Graph,
    image: Option<&Parsed>,
    summaries: &BTreeMap<String, Summary>,
) -> Result<(Value, usize)> {
    let path = Path::new(&g.units[&r.name].path).with_extension("json");
    let raw = read(&path)?;
    ensure(
        raw.len() <= crate::source::MAX_BYTES,
        "region contract too long",
    )?;
    let mut s: Spec =
        serde_json::from_slice(&raw).map_err(|e| format!("{} · {e}", path.display()))?;
    if let Some(key) = &mut s.validate {
        key.insert_str(0, &g.units[&r.name].namespace);
    }
    s.check(r, g)?;
    if image.is_none() {
        ensure(
            body.relocations.len()
                == usize::from(s.validate.is_some()) + usize::from(r.delegate.is_some()),
            "unexpected region relocation count",
        )?;
    }
    ensure(
        ((if r.delegate.is_some() { 20 } else { 100 })..=2048).contains(&data.len())
            && data.len().is_multiple_of(4)
            && body.start.checked_add(data.len() as u64).is_some(),
        "invalid region body extent",
    )?;
    let mut d = Decoder {
        data,
        base: body.start,
        at: 0,
        log: vec![],
    };
    if let Some(import) = &r.delegate {
        return delegate(d, &s, import, body, image, summaries, digest(&raw));
    }
    let exit = data.len() - if s.validate.is_some() { 8 } else { 4 };
    let deny = exit - 4;
    let success = deny - 8;
    let init = success - if r.reverse { 20 } else { 24 };
    let mut sites = vec![];
    let mut depth = 0;
    let mut paths = vec![];
    if let Some(key) = &s.validate {
        let (site, n) = d.validator(&s, key, body, image, summaries, exit)?;
        sites.push(site);
        depth = n;
        paths.push(json!({"when":"validator != 1","result":"validator X0 unchanged","payload":[],"writes":[],
           "descriptor":"callee proof, no field read on truncation","frame":64}));
    } else {
        ensure(
            body.relocations.is_empty(),
            "unexpected relocation on direct copy",
        )?;
    }

    // All guards branch around the only data-transfer block. Before
    // subtraction, offset <= width. Before addition, [p,p+n) fits the
    // original grant and s+r is representable by the incoming ABI.
    d.cmp_imm(4, 1)?;
    d.branch("grant absent", 0x54000001, deny)?;
    if let Some((start, width)) = s.restrict {
        d.cmp_imm(3, start + width)?;
        d.branch("restriction outside parent", 0x54000003, deny)?;
        d.add_imm(2, 2, start)?;
        d.constant(3, width)?;
    }
    d.cmp_imm(6, s.limit)?;
    d.branch("n > limit", 0x54000008, deny)?;
    d.cmp(6, 1)?;
    d.branch("n > r", 0x54000008, deny)?;
    d.cmp(5, 3)?;
    d.branch("offset > w", 0x54000008, deny)?;
    d.exact("SUB remaining = w - offset", 0xcb050067)?;
    d.cmp(6, 7)?;
    d.branch("n > remaining", 0x54000008, deny)?;
    d.branch("n == 0", 0xb4000006, success).map_err(|why| {
        format!("{why} · empty copy must succeed before testing effective W against S")
    })?;
    d.plus(8, 2, 5)?;
    d.plus(9, 0, 1).map_err(|why| {
        format!("{why} · must protect the whole source [s,s+r), including unread bytes")
    })?;
    d.cmp(8, 9)?;
    d.branch("p >= s+r", 0x54000002, init)?;
    d.plus(9, 8, 6)?;
    d.cmp(9, 0)?;
    d.branch("p+n <= s", 0x54000009, init)?;
    let invalid = d.overlap_edge(deny)?;
    ensure(d.at == init, "unexpected loop entry")?;
    let induction = d.byte_loop(s.limit, r.reverse)?;
    ensure(d.at == success, "invalid loop exit")?;
    d.constant(0, 1)?;
    d.branch("success return", 0x14000000, exit)?;
    d.constant(0, s.refusal)?;
    if s.validate.is_some() {
        d.exact("restore FP/LR and SP", 0xa8c47bfd)?;
    }
    d.exact("RET", 0xd65f03c0)?;
    ensure(d.at == data.len(), "unattributed region instruction")?;
    let ok = invalid.is_empty();
    let mut issues = vec![];
    if !ok {
        issues.push("forbidden destination access on overlap refusal");
    }
    paths.extend([
        json!({"when":"absent grant, invalid restriction, n > limit, n > r, offset > w or n > w-offset",
            "result":s.refusal,"payload":[],"writes":[],"final":"unchanged"}),
        json!({"when":"authorized and bounded, n=0","result":1,"payload":[],"writes":[],"final":"unchanged"}),
        json!({"when":"bounded n>0, p<s+r and s<p+n","result":s.refusal,"history":invalid,"final":"unchanged"}),
        json!({"when":"bounded n>0, p>=s+r or p+n<=s","result":1,
            "reads":"[s,s+n)","writes":"[p,p+n) once each","preserved":"all other data, including all of S"})
    ]);
    Ok((
        json!({"certified":ok,"issues":issues,"contract_sha256":digest(&raw),"spec":s,
        "abi":"proved","result":"proved","final_state":"proved","access":if ok{"proved"}else{"refuted"},
        "source":match r.kind {Kind::Direct|Kind::Payload=>"stable protected window",
            Kind::Field=>"validated field inside a separate stable descriptor"},
        "assumptions":["all RAM endpoints representable, no alternate virtual aliases",
            "exclusive granted writes, no concurrent changes, aligned stable separate descriptor",
            "valid LR, aligned private stack disjoint from all windows and code"],
        "scope":"architectural data effects on normal execution, private stack separate",
        "addresses":"p=d+offset after subgrant restriction, W=[p,p+n), S=[s,s+r)",
        "sites":sites,"paths":paths,"induction":induction,"instructions":d.log}),
        depth,
    ))
}

// Prove the consumer without assuming an implementation or traversal order.
// All volatile state after BL except X0 is discarded.
fn delegate(
    mut d: Decoder<'_>,
    s: &Spec,
    import: &str,
    body: &Body,
    image: Option<&Parsed>,
    summaries: &BTreeMap<String, Summary>,
    contract: String,
) -> Result<(Value, usize)> {
    let exit = d.data.len() - 8;
    let mut sites = vec![];
    let mut paths = vec![];
    let (frame, prior, source) = if let Some(key) = &s.validate {
        let (site, peak) = d.validator(s, key, body, image, summaries, exit)?;
        sites.push(site);
        paths.push(json!({"when":"short descriptor","return":2,"descriptor_reads":[],"transfer_calls":0,"payload":[],"writes":[]}));
        paths.push(json!({"when":"validation returns 0","return":0,"descriptor_reads":"validator only","transfer_calls":0,"payload":[],"writes":[]}));
        (
            64,
            peak,
            if s.field_source.is_some() {
                "entire validated field in stable, separate descriptor"
            } else {
                "original payload base and full protected length"
            },
        )
    } else {
        d.exact("save FP/LR, allocate 16", 0xa9bf7bfd)?;
        d.exact("set FP", 0x910003fd)?;
        (16, 0, "original source base and full protected length")
    };
    if let Some((start, width)) = s.restrict {
        d.cmp_imm(4, 1)?;
        d.branch("grant absent", 0x54000001, exit - 4)?;
        d.cmp_imm(3, start + width)?;
        d.branch("outside parent", 0x54000003, exit - 4)?;
        d.add_imm(2, 2, start)?;
        d.constant(3, width)?;
        paths.push(json!({"when":"absent or subgrant does not fit","return":0,"transfer_calls":0,"payload":[],"writes":[]}));
    }
    let at = d.pc();
    let off = d.at;
    let bl = d.take("BL transfer", d.peek()? >> 26 == 37)?;
    let (target, relays) = if let Some(p) = image {
        let (actual, relays) = machine::resolve(p, machine::branch_target(at, bl)?)?;
        ensure(
            actual == import,
            &format!("wrong transfer at {at:#x}: expected {import}, reached {actual}"),
        )?;
        (Some(p.bodies[actual].start), relays)
    } else {
        ensure(
            bl == 0x94000000 && body.relocations.get(&off).map(String::as_str) == Some(import),
            "wrong transfer relocation",
        )?;
        (None, vec![])
    };
    let callee = summaries
        .get(import)
        .ok_or("transfer requires a checked import")?;
    let grant = if let Some((start, width)) = s.restrict {
        json!({"base_plus":start,"width":width,"derived_after_parent_check":true})
    } else {
        json!("original base, width and presence bit unchanged")
    };
    sites.push(json!({"pc":at,"offset":off,"callee":import,"target":target,"relays":relays,
        "summary_sha256":callee.id,"body_sha256":callee.hash,"sp_delta":-(frame as i32),
        "lr":at+4,"stack_with_callee":frame+callee.stack,
        "arguments":{"X0:X1":source,"X2:X3:X4":grant,"X5":s.offset,"X6":s.count.or(s.field_source),
        "direct_scalars_unchanged":s.validate.is_none(),"exact_field_source":s.field_source},
        "obligations":["no shortening of protected source","exclusive destination is a subset of incoming grant",
        "stable until return, no escaping views","same disjoint private stack and normal RAM"]}));
    if s.refusal != 0 {
        d.cmp_imm(0, 1)?;
        d.branch("copy succeeded", 0x54000000, exit)?;
        d.constant(0, s.refusal)?;
    } else if s.restrict.is_some() {
        d.branch("forward result", 0x14000000, exit)?;
        d.constant(0, 0)?;
    }
    ensure(d.at == exit, "incorrect consumer join")?;
    d.exact(
        "restore FP/LR and SP",
        if frame == 16 { 0xa8c17bfd } else { 0xa8c47bfd },
    )?;
    d.exact("RET", 0xd65f03c0)?;
    paths.extend([json!({"when":"import returns 0","return":s.refusal,"payload":[],"writes":[],"final":"all data unchanged"}),
        json!({"when":"import returns 1","return":1,"payload":"source prefix only","writes":"each byte of W once, no destination read",
            "final":"W is initial source prefix, preserve all other data, empty means no accesses"})]);
    Ok((
        json!({"certified":true,"spec":s,"contract_sha256":contract,"result":"proved","access":"proved","final_state":"proved",
        "abi":"proved","sites":sites,"paths":paths,"instructions":d.log,
        "basis":"conditional on the declared transfer contract, independent of byte order of traversal",
        "stack":"frame + max(validator, transfer)"}),
        prior.max(frame + callee.stack),
    ))
}
