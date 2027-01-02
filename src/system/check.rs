// SPDX-License-Identifier: GPL-3.0-only
//! Resolve types, cross-unit jumps and authority before generating code.
use super::*;

#[derive(Default, Serialize)]
pub(super) struct Checked {
    pub owners: Map<String, String>,
    pub effects: Map<String, Set<String>>,
    pub closure: Map<String, Set<String>>,
    pub edges: Vec<(String, String, String)>,
    pub functions: Map<String, Set<String>>,
    pub implicit: Map<String, Set<String>>,
}
struct Context<'a> {
    program: &'a Program,
    f: &'a Function,
    direct: &'a mut Set<String>,
    implicit: &'a mut Set<String>,
}
impl Context<'_> {
    fn privileged(&mut self, op: &str) -> Result<()> {
        if self.f.domain != "kernel" {
            return Err(format!("EL1 required for {op}"));
        }
        self.direct.insert(op.into());
        Ok(())
    }
    fn bank(&mut self, target: &Expr, write: bool) -> Result<()> {
        let key = target.name()?;
        let valid = match self.f.domain.as_str() {
            "kernel" => matches!(
                key,
                "state"
                    | "contexts"
                    | "frame"
                    | "input"
                    | "arena"
                    | "backing"
                    | "tables"
                    | "rodata"
                    | "data"
                    | "bss"
            ),
            role => matches!(key, "local" | "private_stack") || (role == "b" && key == "extra"),
        };
        if matches!(key, "rodata" | "data" | "bss")
            && !self
                .program
                .units
                .iter()
                .any(|(_, u)| u.data.contains_key(key))
        {
            return Err(format!("missing storage declaration for {key}"));
        }
        if !valid
            || (!self.program.users() && matches!(key, "contexts" | "backing" | "tables"))
            || (write
                && (matches!(key, "input" | "rodata") || key == "frame" && !self.program.users()))
        {
            return Err(format!("denied or read-only window {key}"));
        }
        self.direct
            .insert(format!("{}:{key}", if write { "write" } else { "read" }));
        Ok(())
    }
    fn location(&mut self, name: &str, key: &Expr, index: &Expr, depth: u8) -> Result<()> {
        self.bank(key, name.starts_with("put"))?;
        if let Ok(i) = index.literal() {
            let width = if name.ends_with('8') { 1 } else { 8 };
            if i >= self.program.platform.bank(key.name()?).1 / width {
                return Err("index outside fixed array".into());
            }
        }
        if index.literal().is_err() {
            self.implicit.insert(if self.f.domain == "kernel" {
                "dynamic bound, branch to failed on violation".into()
            } else {
                "dynamic bound, local BRK on violation".into()
            });
        }
        self.word(index, depth)
    }
    fn port(&mut self, key: &Expr, dir: &str) -> Result<u64> {
        let k = key.name()?;
        self.privileged(&format!("mmio32.{dir}:{k}"))?;
        let (addr, mode, mask) = self
            .program
            .platform
            .ports
            .get(k)
            .ok_or("unknown peripheral")?;
        if mode != dir || u64::from_str_radix(&addr[2..], 16).unwrap() % 4 != 0 {
            return Err("invalid MMIO direction or alignment".into());
        }
        self.implicit.insert("dsb sy".into());
        Ok(*mask)
    }
    fn word(&mut self, e: &Expr, depth: u8) -> Result<()> {
        if depth > 13 {
            return Err("split nested expression".into());
        }
        match e {
            Expr::Word(_) => Ok(()),
            Expr::Name(k) => Err(format!("undeclared local {k}")),
            Expr::Binary(_, a, b) => {
                self.word(a, depth)?;
                self.word(b, depth + 1)
            }
            Expr::Call(n, a) => match (n.as_str(), &a[..]) {
                ("get" | "get8", [key, i]) => self.location(n, key, i, depth),
                ("sys", [k])
                    if matches!(
                        k.name()?,
                        "CurrentEL" | "VBAR_EL1" | "CNTFRQ_EL0" | "CNTP_CTL_EL0"
                    ) || (self.program.users()
                        && matches!(
                            k.name()?,
                            "SCTLR_EL1" | "TTBR0_EL1" | "CPACR_EL1" | "TCR_EL1" | "MAIR_EL1"
                        )) =>
                {
                    self.privileged(&format!("mrs:{}", k.name()?))
                }
                ("read32", [key]) => self.port(key, "r").map(|_| ()),
                ("argument", [i]) if i.literal()? < 8 => Ok(()),
                _ => Err(format!("invalid u64 expression {n}")),
            },
        }
    }
    fn action(&mut self, n: &str, args: &[Expr]) -> Result<()> {
        let effect = match n {
            "mask" | "unmask" => Some("write DAIF.I"),
            "stack" | "release_frame" | "new_frame" => Some("write SP_EL1"),
            "invalidate" => Some("invalidate EL1 stage 1 translations"),
            "probe" | "fp_probe" => Some("test only, may fault synchronously"),
            "halt" => Some("wait, no normal return"),
            "guard_frame" => {
                Some("read SP_EL1, clobber TPIDR_EL1 and NZCV, branch to failed on nesting")
            }
            "device32" | "wait_clear" => Some("device access or terminal failure"),
            _ => None,
        };
        if let Some(desc) = effect {
            self.implicit.insert(desc.into());
        }
        match (n, args) {
            ("put" | "put8", [k, i, v]) => {
                self.word(v, 9)?;
                self.location(n, k, i, 10)
            }
            ("device32", [k, v]) => {
                let mask = self.port(k, "w")?;
                if v.literal().is_ok_and(|bits| bits & !mask != 0) {
                    return Err("reserved MMIO fields".into());
                }
                self.word(v, 9)
            }
            ("wait_clear", [k, bit, tries]) => {
                self.port(k, "r")?;
                if k.name()? != "uart_flags"
                    || !matches!(bit.literal()?, 8 | 32)
                    || !(1..=65535).contains(&tries.literal()?)
                {
                    return Err("invalid polling bound or field".into());
                }
                Ok(())
            }
            ("set_sys", [key, value]) => {
                let k = key.name()?;
                self.privileged(&format!("msr:{k}"))?;
                match k {
                    "VBAR_EL1" if value.literal()? == self.program.platform.area("vectors").0 => (),
                    "CPACR_EL1" if value.literal()? == 0 => (),
                    "CNTP_CTL_EL0" if value.literal()? <= 1 => (),
                    "TTBR0_EL1" if self.program.users() => (),
                    "MAIR_EL1" if self.program.users() && value.literal()? == 0x4ff => (),
                    "TCR_EL1" if self.program.users() && value.literal()? == 0x200803519 => (),
                    "CNTP_TVAL_EL0"
                        if value.literal().is_err()
                            || (1..=0x7fff_ffff).contains(&value.literal()?) => {}
                    _ => return Err(format!("unsupported register or fields {k}")),
                }
                self.word(value, 9)
            }
            ("svc", [code]) if code.literal()? < 65536 => {
                self.direct.insert("svc".into());
                self.implicit.insert("synchronous exception".into());
                Ok(())
            }
            ("invoke", [code, rest @ ..])
                if rest.len() == 5 && code.literal()? < 65536 && self.f.domain != "kernel" =>
            {
                if self.f.locals > 9 || rest.iter().any(Expr::volatile) {
                    return Err("save incoming arguments before invoke".into());
                }
                for e in rest {
                    self.word(e, 9)?
                }
                self.direct.insert("svc".into());
                self.implicit
                    .insert("arguments X0-X4 and synchronous exception".into());
                Ok(())
            }
            ("copy", [src, start, dst, offset, count]) => {
                self.privileged("transfer")?;
                if src.name()? == dst.name()?
                    || self.f.locals > 9
                    || src.name()? == "frame"
                    || dst.name()? == "frame"
                    || args.iter().any(Expr::volatile)
                {
                    return Err("copy requires disjoint banks and saved operands".into());
                }
                self.bank(src, false)?;
                self.bank(dst, true)?;
                for e in [start, offset, count] {
                    self.word(e, 9)?
                }
                self.implicit.insert(
                    "regions.copy_checked:bytes,grant,u64,u64->u64; clobbers X0-X17,LR,NZCV".into(),
                );
                Ok(())
            }
            ("capture" | "resume", []) => {
                self.privileged(n)?;
                self.implicit.insert(format!(
                    "{n}: SP_EL0 ELR_EL1 SPSR_EL1 GPR and {FRAME} stack bytes"
                ));
                if n == "capture" {
                    self.implicit.insert("mrs:ESR_EL1,FAR_EL1".into());
                }
                Ok(())
            }
            ("probe", [addr, kind]) if self.f.domain != "kernel" => {
                let mode = kind.name()?;
                if !matches!(mode, "read" | "write" | "execute")
                    || !matches!(
                        addr.literal()?,
                        0x40200000
                            | 0x41000000
                            | 0x41030000
                            | 0x42000000
                            | 0x41010000
                            | 0x42020000
                            | 0x42010000
                            | 0x40700000
                            | 0x09000000
                    )
                {
                    return Err("invalid exception probe".into());
                }
                self.direct.insert(format!("probe:{mode}"));
                Ok(())
            }
            ("fp_probe", []) if self.f.domain != "kernel" => {
                self.direct.insert(n.into());
                Ok(())
            }
            ("guard_frame", []) => {
                if self.program.platform.area("stack") != (0x40400000, 16384) {
                    return Err("unsupported stack guard layout".into());
                }
                self.direct.insert("tail:failed".into());
                self.privileged(n)
            }
            ("enable_mmu", []) if self.program.users() => {
                self.implicit.insert("read/write SCTLR_EL1.M".into());
                self.privileged(n)
            }
            ("new_frame" | "release_frame" | "invalidate", []) if self.program.users() => {
                self.privileged(n)
            }
            ("stack" | "halt" | "isb" | "dsb" | "mask" | "unmask", []) => self.privileged(n),
            _ => Err(format!(
                "unsupported effect, width or argument count for {n}"
            )),
        }
    }
    fn validate(
        &mut self,
        owner: &str,
        owners: &Map<String, String>,
        edges: &mut Vec<(String, String, String)>,
    ) -> Result<()> {
        if self.f.locals > REG.len() {
            return Err("excessive register locals".into());
        }
        let mut sync = false;
        for (i, (line, s)) in self.f.body.iter().enumerate() {
            if self.program.users()
                && let Stmt::Action(op, args) = s
                && op == "set_sys"
                && args.first().and_then(|a| a.name().ok()) == Some("TTBR0_EL1")
            {
                for (j, key) in ["dsb", "set_sys", "isb", "invalidate", "dsb", "isb"]
                    .iter()
                    .enumerate()
                {
                    if i == 0
                        || !matches!(self.f.body.get(i-1+j),Some((_,Stmt::Action(v,_))) if v==key)
                    {
                        return Err(format!("{owner}.zero:{line}: translation synchronization"));
                    }
                }
            }

            let at = |why: String| format!("{owner}.zero:{line}: {why}");
            if sync && !matches!(s,Stmt::Action(n,a) if n=="isb" && a.is_empty()) {
                return Err(at("missing ISB".into()));
            }
            sync = matches!(s,Stmt::Action(n,_) if n=="set_sys"||n=="enable_mmu");
            match s {
                Stmt::Set(_, e) => self.word(e, 9).map_err(at)?,
                Stmt::Action(n, a) => self.action(n, a).map_err(at)?,
                Stmt::Label(_) => (),
                Stmt::Jump(cond, target) => {
                    if let Some((a, _, b)) = cond {
                        self.word(a, 9).map_err(at)?;
                        self.word(b, 10).map_err(at)?
                    }
                    if !self.f.labels.contains(target) {
                        if self.program.manifest.domains.get(target) != Some(&self.f.domain) {
                            return Err(at(format!("unresolved or cross-domain jump {target}")));
                        }
                        if owners[target] != owner {
                            self.direct.insert(format!("tail:{target}"));
                        }
                    }
                    edges.push((self.f.name.clone(), self.f.domain.clone(), target.clone()))
                }
            }
        }
        Ok(())
    }
}
pub(super) fn check(p: &Program) -> Result<Checked> {
    let mut c = Checked::default();
    let mut domains = Map::new();
    let mut storage = Set::new();
    let mut vectors = false;
    for (name, u) in &p.units {
        for f in &u.functions {
            if !matches!(f.domain.as_str(), "kernel" | "a" | "b" | "service")
                || domains.insert(f.name.clone(), f.domain.clone()).is_some()
            {
                return Err(format!("invalid domain or duplicate function {}", f.name));
            }
            c.owners.insert(f.name.clone(), name.clone());
        }
    }
    if domains != p.manifest.domains
        || !["_start", "failed"]
            .iter()
            .all(|n| domains.get(*n).is_some_and(|d| d == "kernel"))
    {
        return Err("entry or exported domain contract mismatch".into());
    }
    for (name, u) in &p.units {
        if (!u.vectors.is_empty() || !u.data.is_empty())
            && u.functions.iter().any(|f| f.domain != "kernel")
        {
            return Err("user unit cannot declare privileged storage or vectors".into());
        }
        let direct = c.effects.entry(name.clone()).or_default();
        if !u.vectors.is_empty() {
            if vectors
                || u.vectors
                    .iter()
                    .any(|k| domains.get(k).is_none_or(|d| d != "kernel"))
            {
                return Err("duplicate or non-EL1 vector table".into());
            }
            vectors = true;
            direct.insert("vectors".into());
        }
        for (k, v) in &u.data {
            if !storage.insert(k)
                || !matches!(k.as_str(), "rodata" | "data" | "bss")
                || (k == "bss" && *v != p.platform.area("bss").1)
            {
                return Err("invalid static declaration".into());
            }
            direct.insert(format!("reserve:{k}"));
        }
        for f in &u.functions {
            let implicit = c.implicit.entry(f.name.clone()).or_default();
            let mut local = Set::new();
            let mut ctx = Context {
                program: p,
                f,
                direct: &mut local,
                implicit,
            };
            ctx.validate(name, &c.owners, &mut c.edges)?;
            direct.extend(local.iter().cloned());
            local.extend(implicit.iter().cloned());
            c.functions.insert(f.name.clone(), local);
        }
        let mut declared = p.manifest.imports[name].clone();
        declared.sort();
        if declared != direct.iter().cloned().collect::<Vec<_>>() {
            return Err(format!(
                "{name}: stale authority or undeclared effect, required {direct:?}"
            ));
        }
    }
    if p.users()
        && (!vectors
            || !["a", "b"]
                .iter()
                .all(|role| domains.values().any(|d| d == role)))
    {
        return Err("EL0 profile requires vectors and two clients".into());
    }
    if !vectors
        && c.effects.values().flatten().any(|e| {
            matches!(
                e.as_str(),
                "guard_frame" | "capture" | "resume" | "svc" | "unmask" | "read:frame"
            )
        })
    {
        return Err("exception operation requires a vector table".into());
    }
    let functions: Map<_, _> = p
        .units
        .iter()
        .flat_map(|(_, u)| &u.functions)
        .map(|f| (&f.name, f))
        .collect();
    let has_transfer = c.effects.values().any(|e| e.contains("transfer"));
    if has_transfer == p.manifest.transfer.is_empty()
        || (has_transfer && p.manifest.transfer.len() != 4)
    {
        return Err("expected exactly four J19 inputs for transfer".into());
    }
    c.closure = c.effects.clone();
    // Distinguish a local label from a function of the same name.
    loop {
        let mut changed = false;
        for (unit, u) in &p.units {
            for target in &u.vectors {
                let more = c.closure[&c.owners[target]].clone();
                let dst = c.closure.get_mut(unit).unwrap();
                let old = dst.len();
                dst.extend(more);
                changed |= old != dst.len();
            }
        }
        for (src, _, dst) in &c.edges {
            if functions[src].labels.contains(dst) {
                continue;
            }
            for (map, a, b) in [
                (&mut c.functions, src, dst),
                (&mut c.closure, &c.owners[src], &c.owners[dst]),
            ] {
                let more = map[b].clone();
                let entry = map.get_mut(a).unwrap();
                let n = entry.len();
                entry.extend(more);
                changed |= n != entry.len();
            }
        }
        if !changed {
            break;
        }
    }
    // Authority follows every tail, including intra-unit helpers. The
    // ordinary subset excludes hardware operations. Localized EL0 code can issue SVC.
    let mut ordinary = Set::new();
    for unit in &p.manifest.ordinary {
        let effects = c.closure.get(unit).ok_or("unknown ordinary unit")?;
        if !ordinary.insert(unit)
            || effects.iter().any(|e| {
                matches!(
                    e.as_str(),
                    "read:frame"
                        | "write:frame"
                        | "write:tables"
                        | "write:contexts"
                        | "write:backing"
                ) || !(p.manifest.local_units.contains_key(unit) && e == "svc")
                    && !e.starts_with("read:")
                    && !e.starts_with("write:")
                    && !e.starts_with("tail:")
            })
        {
            return Err(format!("{unit}: privileged import in ordinary unit"));
        }
    }
    Ok(c)
}
