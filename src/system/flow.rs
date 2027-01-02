// SPDX-License-Identifier: GPL-3.0-only
//! Conditional CFG analysis on PT_LOAD bytes after relocation and provenance checks.
//! Only entry, tails, the verified leaf and canonical EL1h or lower AArch64 entries are supported.
use super::*;
use build::branch;

fn require(ok: bool, why: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(why.into()) }
}

struct Code<'a> {
    base: u64,
    raw: &'a [u8],
    obj: &'a emit::Object,
}
impl Code<'_> {
    fn index(&self, pc: u64) -> Result<usize> {
        require(
            pc >= self.base && pc & 3 == 0 && pc - self.base < self.raw.len() as u64,
            "branch outside system instructions",
        )?;
        Ok(((pc - self.base) / 4) as usize)
    }
    fn word(&self, pc: u64) -> Result<u32> {
        let i = self.index(pc)? * 4;
        Ok(u32::from_le_bytes(self.raw[i..i + 4].try_into().unwrap()))
    }
    fn symbol(&self, key: &str) -> u64 {
        self.base + self.obj.symbols[key].1
    }
    fn stop(&self, at: u64) -> Result<()> {
        let w = self.word(at + 4)?;
        require(
            self.word(at)? == 0xd503207f && w >> 26 == 5 && branch(at + 4, w) == at,
            "expected terminal WFI loop",
        )
    }
    fn guard(&self, at: u64) -> Result<u64> {
        let test = self.word(at + 12)?;
        let tail = self.word(at + 20)?;
        require(
            self.word(at)? == 0xd518d089
                && self.word(at + 4)? == 0x910003e9
                && self.word(at + 8)? == 0xf240353f
                && test & 0xff00001f == 0x54000001
                && branch(at + 12, test) == self.symbol("failed")
                && self.word(at + 16)? == 0xd538d089
                && tail >> 26 == 5,
            "expected SP guard before synchronous capture",
        )?;
        Ok(branch(at + 20, tail))
    }
    // Decode the integer pair fields and offset of every actual save/load.
    fn pair(&self, at: u64, reg: u32, load: bool) -> Result<()> {
        let w = self.word(at)?;
        require(
            w >> 22 == (0xa9000000u32 >> 22) + u32::from(load)
                && (w >> 15) & 127 == reg
                && (w >> 10) & 31 == reg + 1
                && (w >> 5) & 31 == 31
                && w & 31 == reg,
            "wrong register pair, SP or slot",
        )
    }
    fn slot(&self, at: u64, slot: u32, reg: u32, load: bool) -> Result<()> {
        let w = self.word(at)?;
        require(
            w >> 22 == (0xf9000000u32 >> 22) + u32::from(load)
                && (w >> 10) & 4095 == slot
                && (w >> 5) & 31 == 31
                && w & 31 == reg,
            "wrong saved system register or LR slot",
        )
    }
    fn context(&self, start: u64, save: bool) -> Result<(u64, u64)> {
        let mut pc = start;
        if save {
            pc += 4;
            for r in (0..30).step_by(2) {
                self.pair(pc, r, false)?;
                pc += 4;
            }
            self.slot(pc, 30, 30, false)?;
            pc += 4;
        }
        // SP_EL0, ELR_EL1, SPSR_EL1. ESR_EL1 and FAR_EL1 are diagnostic only.
        for slot in 31..if save { 36 } else { 34 } {
            let field = match slot {
                31 => 0x4100,
                32 => 0x4020,
                33 => 0x4000,
                34 => 0x5200,
                _ => 0x6000,
            };
            let sys = if save { 0xd5380009 } else { 0xd5180009 };
            let (access, mem) = if save { (pc, pc + 4) } else { (pc + 4, pc) };
            require(
                self.word(access)? == sys | field,
                "wrong exception register",
            )?;
            self.slot(mem, slot, 9, !save)?;
            pc += 8;
        }
        if !save {
            self.slot(pc, 30, 30, true)?;
            pc += 4;
            for r in (0..30).step_by(2).rev() {
                self.pair(pc, r, true)?;
                pc += 4;
            }
            require(self.word(pc + 4)? == 0xd69f03e0, "expected ERET")?;
        }
        let delta = self.word(if save { start } else { pc })?;
        let size = u64::from((delta >> 10) & 4095);
        require(
            delta & 0xffc003ff == if save { 0xd10003ff } else { 0x910003ff }
                && size == 36 * 8
                && size.is_multiple_of(16),
            "invalid exception frame",
        )?;
        Ok((if save { pc } else { pc + 8 }, size))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct State {
    pc: u64,
    masked: bool,
    vbar: bool,
    integer: bool,
    depth: u64,
}

pub(super) fn verify(p: &Program, obj: &emit::Object, raw: &[u8]) -> Result<Value> {
    let base = p.platform.area("kernel").0;
    let (bottom, len) = p.platform.area("stack");
    let top = bottom + len;
    let users = p.users();
    let kernel: Vec<_> = obj
        .lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.0 == "kernel")
        .collect();
    let c = Code { base, raw, obj };
    require(
        raw.len() == kernel.len() * 4 && top.is_multiple_of(16384),
        "unsupported stack layout",
    )?;
    let lo = c.word(base)?;
    let hi = c.word(base + 4)?;
    require(
        lo & 0xffe0001f == 0xd2800009
            && hi & 0xffe0001f == 0xf2a00009
            && u64::from(((hi >> 5 & 65535) << 16) | (lo >> 5 & 65535)) == top
            && c.word(base + 8)? == 0x9100013f,
        "set aligned SP before other operations",
    )?;
    c.stop(c.symbol("failed"))?;
    for &bytes in raw.as_chunks::<4>().0 {
        let w = u32::from_le_bytes(bytes);
        // A64 SIMD/FP major groups, including vector loads and stores.
        require(
            w >> 25 & 7 != 7 && w & 0x0e000000 != 0x0c000000,
            "FP/SIMD outside integer profile",
        )?;
    }
    let mut pending = vec![State {
        pc: base + 12,
        masked: true,
        vbar: false,
        integer: false,
        depth: 0,
    }];
    let mut entries = Map::new();
    let mut captures = Set::new();
    let mut peak = 0;
    let table = !obj.vectors.is_empty();
    if table {
        for (i, key) in obj.vectors.iter().enumerate() {
            let pc = c.symbol(key);
            entries.insert(key, pc);
            // EL1h faults while servicing EL0 terminate without touching SP.
            // Only exceptions from lower AArch64 can allocate a frame here.
            let sync = if users { 8 } else { 4 };
            if i != sync && i != sync + 1 {
                require(key == "failed", "unmodeled vector")?;
                continue;
            }
            if users && i == 9 && c.word(pc)? >> 26 == 5 {
                require(
                    branch(pc, c.word(pc)?) == c.symbol("failed"),
                    "invalid terminal IRQ vector",
                )?;
                continue;
            }
            let at = if i == 4 { c.guard(pc)? } else { pc };
            let (next, size) = c.context(at, true)?;
            require(captures.insert(at), "aliased captures")?;
            peak = peak.max(size);
            pending.push(State {
                pc: next,
                masked: true,
                vbar: true,
                integer: true,
                depth: size,
            });
        }
    }
    let mut reached = Set::new();
    let mut eligible = Set::new();
    let mut calls = Set::new();
    let mut returns = Set::new();
    let mut nested = Set::new();
    while let Some(mut s) = pending.pop() {
        if !reached.insert(s) {
            continue;
        }
        let pc = s.pc;
        let w = c.word(pc)?;
        let (index, (_, _, loc, op)) = kernel[c.index(pc)?];
        require(
            s.depth != 0 || !obj.frame_reads.contains(&index),
            "frame read without live capture",
        )?;
        if !s.masked {
            require(
                s.depth == 0 && table && s.vbar && s.integer,
                "IRQ with unprotected stack or context",
            )?;
            eligible.insert(pc);
        }
        if op == "ldr x9, [sp, #248]" {
            let (_, n) = c.context(pc, false)?;
            require(
                s.masked && s.depth == n && s.vbar && s.integer,
                "unbalanced exception return",
            )?;
            returns.insert(pc);
            continue;
        }
        // Decode a single unshifted SP adjustment at EL0 setup or teardown.
        if users && matches!(w & 0xffc003ff, 0xd10003ff | 0x910003ff) {
            require(
                u64::from((w >> 10) & 4095) == FRAME,
                "wrong dispatch frame size",
            )?;
            require(
                s.masked && s.vbar && s.integer,
                "frame transition without protected state",
            )?;
            if w >> 30 & 1 == 1 {
                require(s.depth == 0, "live frame at initial dispatch")?;
                s.depth = FRAME;
                peak = peak.max(s.depth);
            } else {
                require(s.depth == FRAME, "release without a live frame")?;
                s.depth = 0;
            }
            s.pc += 4;
            pending.push(s);
            continue;
        }
        if op.contains("sp,")
            || op.contains("[sp")
            || op.ends_with(", sp")
            || op == "eret"
            || op.contains("TPIDR")
        {
            return Err(format!("{loc}: unexpected stack or context transition"));
        }
        match op.as_str() {
            "wfi" => {
                require(s.masked, "unmasked terminal halt")?;
                c.stop(pc)?;
                continue;
            }
            "msr VBAR_EL1, x9" => s.vbar = true,
            "msr CPACR_EL1, x9" => s.integer = true,
            "msr DAIFClr, #2" | "msr DAIFSet, #2" => {
                require(
                    !users && s.depth == 0 && matches!(w, 0xd50342ff | 0xd50342df),
                    "mask change in handler",
                )?;
                s.masked = w == 0xd50342df;
            }
            "bl copy_checked" => {
                require(
                    s.masked && w >> 26 == 37 && branch(pc, w) == base + raw.len() as u64,
                    "only masked calls to the verified stackless leaf",
                )?;
                calls.insert((pc, s.depth));
            }
            _ if op.starts_with("svc ") => {
                require(
                    !users && table && s.vbar && s.integer && s.masked,
                    "unprotected synchronous call",
                )?;
                if s.depth != 0 {
                    nested.insert(pc);
                    // Hardware re-enters slot 4. The verified SP test is true and
                    // branches directly to failed, with no fall-through or return.
                    continue;
                }
            }
            _ => (),
        }
        if w >> 26 == 5 || w >> 24 == 0x54 {
            pending.push(State {
                pc: branch(pc, w),
                ..s
            });
            if w >> 26 == 5 {
                continue;
            }
        }
        s.pc += 4;
        pending.push(s);
    }
    require(!table || !returns.is_empty(), "no verified return")?;
    require(
        calls.len() == obj.calls.len(),
        "unreachable copy or ambiguous stack use",
    )?;
    if peak > p.manifest.stack_bytes {
        return Err(format!(
            "EL1 stack needs {peak} bytes, reserved {}",
            p.manifest.stack_bytes
        ));
    }
    Ok(json!({
        "bound":peak,"reserved":p.manifest.stack_bytes,"alignment":16,"top":top,
        "asynchronous":entries,"capture":captures,"resume":returns,
        "irq_eligible":eligible,"calls_and_live_bytes":calls,"nested_terminal":nested,
        "user_stack_bytes":if users {4096}else{0}, "user_sp_delta":0,
        "nesting":if users {"Only lower AArch64 entries capture. EL1 vectors halt without stack use."}else if table {"Live frame redirects synchronous faults to stackless halt. No recovery."} else {"No exception handling."},
        "assumptions":["Single EL1h CPU, IRQ masked on entry, no FIQ, SError or debug exceptions",
            "Working vectors, guard, terminal loop and fault-free windows before allocation and after release",
            "No other stack users, valid memory, trusted integer lowering and verified stackless copy"]
    }))
}
