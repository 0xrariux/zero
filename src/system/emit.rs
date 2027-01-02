// SPDX-License-Identifier: GPL-3.0-only
//! AArch64 lowering. Policy and control flow come from the checked units.
use super::*;
#[derive(Default, Serialize)]
pub(super) struct Object {
    pub sections: Map<String, u64>,
    pub symbols: Map<String, (String, u64, Set<String>)>,
    pub lines: Vec<(String, String, String, String)>,
    pub vectors: Vec<String>,
    pub data: Map<String, u64>,
    pub calls: Vec<usize>,
    pub frame_reads: Set<usize>,
    #[serde(skip)]
    pub text: String,
}
struct Lower<'a> {
    obj: &'a mut Object,
    p: &'a Platform,
    f: &'a Function,
    at: String,
    trap: String,
}
impl Lower<'_> {
    fn op(&mut self, ins: impl Into<String>) {
        let s = ins.into();
        self.obj.text.push_str(&format!("    {s}\n"));
        self.obj.lines.push((
            self.f.domain.clone(),
            self.f.name.clone(),
            self.at.clone(),
            s,
        ));
        *self.obj.sections.entry(self.f.domain.clone()).or_default() += 4;
    }
    fn constant(&mut self, r: u8, n: u64) {
        self.op(format!("movz x{r}, #{}", n & 65535));
        for shift in [16, 32, 48] {
            let v = (n >> shift) & 65535;
            if v != 0 {
                self.op(format!("movk x{r}, #{v}, lsl #{shift}"))
            }
        }
    }
    fn port(&mut self, key: &Expr, r: u8) -> u64 {
        let (addr, _, mask) = &self.p.ports[key.name().unwrap()];
        self.constant(r, u64::from_str_radix(&addr[2..], 16).unwrap());
        self.op("dsb sy");
        *mask
    }
    fn address(&mut self, key: &Expr, i: &Expr, r: u8, byte: bool) {
        let (start, size) = self.p.bank(key.name().unwrap());
        let shift = if byte { 0 } else { 3 };
        if let Ok(index) = i.literal() {
            self.constant(r, start + (index << shift));
            return;
        }
        self.expr(i, r);
        let b = r + 1;
        self.constant(b, size >> shift);
        self.op(format!("cmp x{r}, x{b}"));
        self.op(format!("b.hs {}", self.trap));
        self.constant(b, start);
        self.op(format!("add x{r}, x{b}, x{r}, lsl #{shift}"));
    }
    fn expr(&mut self, e: &Expr, r: u8) {
        match e {
            Expr::Word(Atom::Slot(i)) => self.op(format!("mov x{r}, x{}", REG[*i])),
            Expr::Word(Atom::Literal(v)) => self.constant(r, *v),
            Expr::Binary(op, a, b) => {
                self.expr(a, r);
                self.expr(b, r + 1);
                self.op(format!("{op} x{r}, x{r}, x{}", r + 1));
            }
            Expr::Call(n, a) => match n.as_str() {
                "get" | "get8" => {
                    self.address(&a[0], &a[1], r, n == "get8");
                    if a[0].name().unwrap() == "frame" {
                        self.obj.frame_reads.insert(self.obj.lines.len());
                    }
                    let load = if n == "get" { "ldr x" } else { "ldrb w" };
                    self.op(format!("{load}{r}, [x{r}]"))
                }
                "sys" => self.op(format!("mrs x{r}, {}", a[0].name().unwrap())),
                "read32" => {
                    self.port(&a[0], r);
                    self.op(format!("ldr w{r}, [x{r}]"));
                    self.op("dsb sy")
                }
                "argument" => self.op(format!("mov x{r}, x{}", a[0].literal().unwrap())),
                _ => unreachable!(),
            },
            _ => unreachable!(),
        }
    }
    fn context(&mut self, save: bool) {
        let system = ["SP_EL0", "ELR_EL1", "SPSR_EL1", "ESR_EL1", "FAR_EL1"];
        if save {
            self.op(format!("sub sp, sp, #{FRAME}"));
            for r in (0..30).step_by(2) {
                self.op(format!("stp x{r}, x{}, [sp, #{}]", r + 1, 8 * r))
            }
            self.op("str x30, [sp, #240]");
            for (i, key) in system.iter().enumerate() {
                self.op(format!("mrs x9, {key}"));
                self.op(format!("str x9, [sp, #{}]", 248 + 8 * i))
            }
        } else {
            for (i, key) in system[..3].iter().enumerate() {
                self.op(format!("ldr x9, [sp, #{}]", 248 + 8 * i));
                self.op(format!("msr {key}, x9"))
            }
            self.op("ldr x30, [sp, #240]");
            for r in (0..30).step_by(2).rev() {
                self.op(format!("ldp x{r}, x{}, [sp, #{}]", r + 1, 8 * r))
            }
            self.op(format!("add sp, sp, #{FRAME}"));
            self.op("eret");
        }
    }
    fn transfer(&mut self, a: &[Expr]) {
        for i in [0, 2] {
            let (base, n) = self.p.bank(a[i].name().unwrap());
            self.expr(&a[i + 1], 9);
            self.constant(10, n);
            self.op("cmp x9, x10");
            self.op(format!("b.hi {}", self.trap));
            self.op(format!("sub x{}, x10, x9", i + 1));
            self.constant(10, base);
            self.op(format!("add x{i}, x10, x9"));
        }
        self.expr(&a[4], 9);
        for r in [1, 3] {
            self.op(format!("cmp x9, x{r}"));
            self.op(format!("csel x{r}, x9, x{r}, lo"))
        }
        self.constant(4, 1);
        self.constant(5, 0);
        self.expr(&a[4], 9);
        self.op("mov x6, x9");
        self.obj.calls.push(self.obj.lines.len());
        self.op("bl copy_checked");
    }
    fn action(&mut self, n: &str, a: &[Expr]) {
        match n {
            "put" | "put8" => {
                if a[0].name().unwrap() == "frame" {
                    self.obj.frame_reads.insert(self.obj.lines.len());
                }
                self.expr(&a[2], 9);
                self.address(&a[0], &a[1], 10, n == "put8");
                self.op(if n == "put" {
                    "str x9, [x10]"
                } else {
                    "strb w9, [x10]"
                })
            }
            "invoke" => {
                for (i, e) in a[1..].iter().enumerate() {
                    self.expr(e, 9);
                    self.op(format!("mov x{}, x9", if i < 2 { 16 + i } else { i }))
                }
                self.op("mov x0, x16");
                self.op("mov x1, x17");
                self.op(format!("svc #{}", a[0].literal().unwrap()));
            }
            "copy" => self.transfer(a),
            "svc" => self.op(format!("svc #{}", a[0].literal().unwrap())),
            "capture" | "resume" => self.context(n == "capture"),
            "guard_frame" => {
                // The only legal empty SP is 16 KiB aligned. Preserve x9 in
                // the dedicated EL1 scratch register until capture saves it.
                self.op("msr TPIDR_EL1, x9");
                self.op("mov x9, sp");
                self.op("tst x9, #16383");
                self.op("b.ne failed");
                self.op("mrs x9, TPIDR_EL1");
            }
            "mask" => self.op("msr DAIFSet, #2"),
            "unmask" => self.op("msr DAIFClr, #2"),
            "fp_probe" => self.op("fmov d0, xzr"),
            "probe" => {
                self.constant(9, a[0].literal().unwrap());
                self.op(match a[1].name().unwrap() {
                    "read" => "ldr x10, [x9]",
                    "write" => "str xzr, [x9]",
                    _ => "br x9",
                });
            }
            "invalidate" => self.op("tlbi vmalle1"),
            "enable_mmu" => {
                self.op("mrs x9, SCTLR_EL1");
                self.op("orr x9, x9, #1");
                self.op("msr SCTLR_EL1, x9")
            }
            "new_frame" => self.op(format!("sub sp, sp, #{FRAME}")),
            "release_frame" => self.op(format!("add sp, sp, #{FRAME}")),
            "stack" => {
                let (base, size) = self.p.area("stack");
                self.constant(9, base + size);
                self.op("mov sp, x9")
            }
            "halt" => {
                self.op("wfi");
                self.op("b .-4")
            }
            "set_sys" => {
                self.expr(&a[1], 9);
                if a[0].name().unwrap() == "TTBR0_EL1" {
                    let (base, bytes) = self.p.area("tables");
                    self.constant(10, base);
                    self.op("sub x11, x9, x10");
                    self.op("tst x11, #0xffff");
                    self.op(format!("b.ne {}", self.trap));
                    self.op(format!("cmp x11, #{}, lsl #12", (bytes - 65536) >> 12));
                    self.op(format!("b.hi {}", self.trap));
                }
                if a[0].name().unwrap() == "CNTP_TVAL_EL0" {
                    self.op("sub x10, x9, #1");
                    self.constant(11, 0x7ffffffe);
                    self.op("cmp x10, x11");
                    self.op(format!("b.hi {}", self.trap));
                }
                self.op(format!("msr {}, x9", a[0].name().unwrap()))
            }
            "device32" => {
                let mask = self.port(&a[0], 16);
                self.expr(&a[1], 9);
                self.constant(10, mask);
                self.op("and x9, x9, x10");
                self.op("str w9, [x16]");
                self.op("dsb sy")
            }
            "wait_clear" => {
                self.port(&a[0], 16);
                self.constant(10, a[2].literal().unwrap());
                self.obj.text.push_str("1:\n");
                self.op("ldr w9, [x16]");
                self.op("dsb sy");
                self.op(format!("tst x9, #{}", a[1].literal().unwrap()));
                self.op("b.eq 2f");
                self.op("subs x10, x10, #1");
                self.op("b.ne 1b");
                self.op(format!("b {}", self.trap));
                self.obj.text.push_str("2:\n");
            }
            "dsb" => self.op("dsb sy"),
            "isb" => self.op("isb"),
            _ => unreachable!(),
        }
    }
    fn body(&mut self, unit: &str) {
        for (line, stmt) in &self.f.body {
            self.at = format!("{unit}.zero:{line}");
            match stmt {
                Stmt::Set(i, v) => {
                    self.expr(v, 9);
                    self.op(format!("mov x{}, x9", REG[*i]))
                }
                Stmt::Label(l) => self.obj.text.push_str(&format!("{}__{l}:\n", self.f.name)),
                Stmt::Jump(cond, target) => {
                    let dest = if self.f.labels.contains(target) {
                        format!("{}__{target}", self.f.name)
                    } else {
                        target.clone()
                    };
                    if let Some((a, c, b)) = cond {
                        self.expr(a, 9);
                        self.expr(b, 10);
                        self.op("cmp x9, x10");
                        self.op(format!("b.{c} {dest}"))
                    } else {
                        self.op(format!("b {dest}"))
                    }
                }
                Stmt::Action(n, a) => self.action(n, a),
            }
        }
    }
}
pub(super) fn lower(p: &Program) -> Result<Object> {
    let mut obj = Object::default();
    for (unit, u) in &p.units {
        obj.vectors.extend_from_slice(&u.vectors);
        for key in ["rodata", "data", "bss"] {
            if let Some(&v) = u.data.get(key) {
                let attrs = if key == "rodata" { "a" } else { "aw" };
                let (kind, storage) = if key == "bss" {
                    ("nobits", "zero")
                } else {
                    ("progbits", "quad")
                };
                obj.text.push_str(&format!(
                    ".section .{key},\"{attrs}\",%{kind}\n.{storage} {v}\n"
                ));
                obj.data.insert(key.into(), v);
            }
        }
        for f in &u.functions {
            let (name, sec) = (&f.name, &f.domain);
            let start = *obj.sections.get(sec).unwrap_or(&0);
            obj.symbols
                .insert(name.clone(), (sec.clone(), start, f.labels.clone()));
            obj.text.push_str(&format!(
                ".section .text.{sec},\"ax\",%progbits\n.global {name}\n{name}:\n"
            ));
            let trap = if sec == "kernel" {
                "failed".into()
            } else {
                format!(".Ltrap_{sec}")
            };
            Lower {
                obj: &mut obj,
                p: &p.platform,
                f,
                at: String::new(),
                trap,
            }
            .body(unit);
        }
    }
    if obj.symbols["_start"].1 != 0 {
        return Err("entry must start the kernel section".into());
    }
    for (sec, n) in &mut obj.sections {
        if sec != "kernel" {
            obj.text.push_str(&format!(
                ".section .text.{sec},\"ax\",%progbits\n.Ltrap_{sec}:\n    brk #0\n"
            ));
            obj.lines.push((
                sec.clone(),
                String::new(),
                format!("{sec} bounds violation"),
                "brk #0".into(),
            ));
            *n += 4;
        }
    }
    if !obj.vectors.is_empty() {
        obj.text.push_str(".section .vectors,\"ax\",%progbits\n");
        for dest in &obj.vectors {
            obj.text.push_str(&format!("    b {dest}\n    .zero 124\n"))
        }
    }
    Ok(obj)
}
