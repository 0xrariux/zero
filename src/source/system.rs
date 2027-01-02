// SPDX-License-Identifier: GPL-3.0-only
//! Register-local system units, using the Zero lexer, positions, names and atoms.
use super::{Parser, chain::Atom, tokenize};
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, String>;
#[derive(Debug)]
pub enum Expr {
    Word(Atom),
    Name(String),
    Binary(&'static str, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
}
impl Expr {
    pub fn literal(&self) -> Result<u64> {
        if let Self::Word(Atom::Literal(v)) = self {
            Ok(*v)
        } else {
            Err("expected u64 literal".into())
        }
    }
    pub fn name(&self) -> Result<&str> {
        if let Self::Name(s) = self {
            Ok(s)
        } else {
            Err("expected a resource name".into())
        }
    }
    pub fn volatile(&self) -> bool {
        match self {
            Self::Call(f, args) => {
                matches!(f.as_str(), "argument" | "sys" | "read32")
                    || args.iter().any(Self::volatile)
            }
            Self::Binary(_, a, b) => a.volatile() || b.volatile(),
            _ => false,
        }
    }
}
#[derive(Debug)]
pub enum Stmt {
    Label(String),
    Set(usize, Expr),
    Jump(Option<(Expr, &'static str, Expr)>, String),
    Action(String, Vec<Expr>),
}
pub struct Function {
    pub name: String,
    pub domain: String,
    pub locals: usize,
    pub labels: BTreeSet<String>,
    pub body: Vec<(usize, Stmt)>,
}
#[derive(Default)]
pub struct Unit {
    pub functions: Vec<Function>,
    pub data: BTreeMap<String, u64>,
    pub vectors: Vec<String>,
}

impl Unit {
    /// Lower the authority of an ordinary unit before resolving any imports.
    /// Only the symbolic state bank is rebound. Names of functions and labels
    /// and numerical expressions are unchanged. The new domain is checked again.
    pub fn localize(&mut self, role: &str) -> Result<()> {
        fn bind(e: &mut Expr) {
            match e {
                Expr::Name(n) if n == "state" => *n = "local".into(),
                Expr::Call(_, args) => args.iter_mut().for_each(bind),
                Expr::Binary(_, a, b) => {
                    bind(a);
                    bind(b);
                }
                _ => (),
            }
        }
        if !self.vectors.is_empty() || !self.data.is_empty() || self.functions.is_empty() {
            return Err("local unit cannot install vectors or storage".into());
        }
        for f in &mut self.functions {
            if f.domain != "kernel" {
                return Err("only ordinary kernel units can be localized".into());
            }
            f.domain = role.into();
            for (_, stmt) in &mut f.body {
                match stmt {
                    Stmt::Set(_, e) => bind(e),
                    Stmt::Action(_, args) => args.iter_mut().for_each(bind),
                    Stmt::Jump(Some((a, _, b)), _) => {
                        bind(a);
                        bind(b);
                    }
                    _ => (),
                }
            }
        }
        Ok(())
    }
}

impl Parser<'_> {
    fn resource(&mut self) -> Result<String> {
        self.name().map(str::to_owned)
    }
    fn sys_number(&mut self) -> Result<u64> {
        let s = self.peek();
        let n = if let Some(h) = s.strip_prefix("0x") {
            u64::from_str_radix(h, 16)
        } else {
            s.parse()
        };
        let v = n.map_err(|_| self.error("expected unsigned u64 literal"))?;
        self.pos += 1;
        Ok(v)
    }
    fn sys_args(&mut self, depth: usize) -> Result<Vec<Expr>> {
        let mut a = vec![];
        self.expect("(")?;
        if !self.take(")") {
            loop {
                a.push(self.sys_expr(0, depth + 1)?);
                if self.take(")") {
                    break;
                }
                self.expect(",")?;
            }
        }
        Ok(a)
    }
    fn sys_expr(&mut self, min: u8, depth: usize) -> Result<Expr> {
        if depth > super::MAX_DEPTH {
            return Err(self.error("expression too deep"));
        }
        let mut lhs = if self.take("(") {
            let v = self.sys_expr(0, depth + 1)?;
            self.expect(")")?;
            v
        } else if self
            .peek()
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_digit)
        {
            Expr::Word(Atom::Literal(self.sys_number()?))
        } else if let Some(&slot) = self.locals.get(self.peek()) {
            self.pos += 1;
            Expr::Word(Atom::Slot(slot))
        } else {
            let key = self.resource()?;
            if self.peek() == "(" {
                Expr::Call(key, self.sys_args(depth)?)
            } else {
                Expr::Name(key)
            }
        };
        let mut count = 0;
        loop {
            let (prec, op) = match self.peek() {
                "|" => (1, "orr"),
                "^" => (2, "eor"),
                "&" => (3, "and"),
                "<<" => (4, "lsl"),
                ">>" => (4, "lsr"),
                "+" => (5, "add"),
                "-" => (5, "sub"),
                "*" => (6, "mul"),
                _ => break,
            };
            if prec < min {
                break;
            }
            count += 1;
            if count > super::MAX_DEPTH {
                return Err(self.error("split long expression"));
            }
            self.pos += 1;
            lhs = Expr::Binary(
                op,
                Box::new(lhs),
                Box::new(self.sys_expr(prec + 1, depth + 1)?),
            );
        }
        Ok(lhs)
    }
    fn sys_function(&mut self) -> Result<Function> {
        self.expect("system")?;
        self.expect("fn")?;
        let name = self.resource()?;
        if name.contains("__") || name == "copy_checked" {
            return Err(self.error("reserved symbol"));
        }
        let domain = self.resource()?;
        self.expect("{")?;
        self.lines();
        if self.take("locals") {
            loop {
                let key = self.name()?;
                if matches!(key, "if" | "goto" | "system") {
                    return Err(self.error("reserved local"));
                }
                self.locals.insert(key, self.locals.len());
                if !self.take(",") {
                    break;
                }
            }
            self.end_statement()?;
        }
        let mut body = Vec::new();
        let mut labels = BTreeSet::new();
        while !self.take("}") {
            let line = self.tokens[self.pos].line;
            let stmt = if self.take("if") {
                let a = self.sys_expr(0, 0)?;
                let cond = match self.peek() {
                    "==" => "eq",
                    "!=" => "ne",
                    "<" => "lo",
                    "<=" => "ls",
                    ">" => "hi",
                    ">=" => "hs",
                    _ => return Err(self.error("expected unsigned comparison")),
                };
                self.pos += 1;
                let b = self.sys_expr(0, 0)?;
                self.expect("goto")?;
                Stmt::Jump(Some((a, cond, b)), self.resource()?)
            } else if self.take("goto") {
                Stmt::Jump(None, self.resource()?)
            } else if let Some(&slot) = self.locals.get(self.peek()) {
                self.pos += 1;
                self.expect("=")?;
                Stmt::Set(slot, self.sys_expr(0, 0)?)
            } else {
                let op = self.resource()?;
                if self.take(":") {
                    if !labels.insert(op.clone()) {
                        return Err(self.error("duplicate label"));
                    }
                    Stmt::Label(op)
                } else {
                    Stmt::Action(op, self.sys_args(0)?)
                }
            };
            body.push((line, stmt));
            self.end_statement()?;
        }
        match body.last() {
            Some((_, Stmt::Jump(None, _))) => (),
            Some((_, Stmt::Action(n, _))) if n == "halt" || n == "resume" => (),
            _ => return Err(self.error("expected terminal jump, halt or resume")),
        }
        let locals = self.locals.len();
        self.locals.clear();
        Ok(Function {
            name,
            domain,
            locals,
            labels,
            body,
        })
    }
}
pub fn parse(path: &str, src: &str) -> Result<Unit> {
    let mut p = Parser {
        file: path,
        tokens: tokenize(path, src, true)?,
        pos: 0,
        locals: Default::default(),
    };
    p.lines();
    let mut u = Unit::default();
    while p.peek() != "" {
        if p.take("storage") {
            let name = p.resource()?;
            let value = p.sys_number()?;
            if u.data.insert(name, value).is_some() {
                return Err(p.error("duplicate storage"));
            }
            p.end_statement()?;
        } else if p.take("vectors") {
            if !u.vectors.is_empty() {
                return Err(p.error("duplicate vectors"));
            }
            for _ in 0..16 {
                u.vectors.push(p.resource()?)
            }
            p.end_statement()?;
        } else {
            u.functions.push(p.sys_function()?);
            p.lines()
        }
    }
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn system_syntax_is_opt_in() {
        assert!(super::super::lex("ordinary.zero", "x * y").is_err());
        assert!(
            parse(
                "v.zero",
                "system fn f kernel {\nlocals v\nv = 0xff * 4 >> 1\ngoto f\n}\n"
            )
            .is_ok()
        );
        assert!(parse("v.zero", "system fn f kernel {\nlocals v, v\ngoto f\n}\n").is_err());
        assert!(
            parse(
                "v.zero",
                "system fn f kernel {\nresult(18446744073709551616)\ngoto f\n}\n"
            )
            .is_err()
        );
    }
}
