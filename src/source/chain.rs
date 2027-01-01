// SPDX-License-Identifier: GPL-3.0-only
//! Scalar calls use positional u64 values. Only an entry can supply a bytes view.
//! A binding is a strict call. Only one of the two tail expressions runs.
pub(crate) mod entry;
pub(crate) mod region;
pub(crate) mod view;
use super::{Parser, lex};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub(crate) enum Atom {
    Slot(usize),
    Literal(u64),
}

#[derive(Debug, Serialize)]
pub(crate) struct Call {
    pub name: String,
    pub args: Vec<Atom>,
    pub line: usize,
}
#[derive(Debug, Serialize)]
pub(crate) enum Expr {
    Atom(Atom),
    Call(Call),
}

#[derive(Debug, Serialize)]
pub(crate) struct Choice {
    pub left: Atom,
    pub right: Atom,
    pub equal: bool,
    pub otherwise: Expr,
}

#[derive(Debug, Serialize)]
pub(crate) struct Caller {
    pub name: String,
    pub imports: BTreeMap<String, usize>,
    pub params: Vec<String>,
    pub bindings: Vec<(String, Call)>,
    pub guard: Option<Choice>,
    pub result: Expr,
    pub budget: Option<usize>,
}
impl Caller {
    pub fn frame(&self) -> usize {
        (16 + 8 * (self.params.len() + self.bindings.len())).next_multiple_of(16)
    }
}

struct Reader<'a> {
    p: Parser<'a>,
    imports: BTreeMap<String, usize>,
}

pub(crate) fn parse(file: &str, src: &str) -> Result<Option<Caller>, String> {
    let mut p = Parser {
        file,
        tokens: lex(file, src)?,
        pos: 0,
        locals: Default::default(),
    };
    p.lines();
    if p.peek() != "import" {
        return Ok(None);
    }
    Reader {
        p,
        imports: BTreeMap::new(),
    }
    .parse()
    .map(Some)
}
impl<'a> Reader<'a> {
    fn name(&mut self) -> Result<&'a str, String> {
        let s = self.p.peek();
        if self.imports.contains_key(s) || matches!(s, "import" | "if" | "else") {
            return Err(self.p.error("name collision or reserved identifier"));
        }
        self.p.name()
    }
    fn atom(&mut self) -> Result<Atom, String> {
        let t = self.p.peek();
        let a = if let Some(&j) = self.p.locals.get(t) {
            Atom::Slot(j)
        } else if t.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            Atom::Literal(t.parse().map_err(|_| self.p.error("literal outside u64"))?)
        } else {
            return Err(self.p.error("expected parameter, binding or u64 literal"));
        };
        self.p.pos += 1;
        Ok(a)
    }
    fn call(&mut self) -> Result<Call, String> {
        let name = self.p.peek();
        let line = self.p.tokens[self.p.pos].line;
        let arity = *self
            .imports
            .get(name)
            .ok_or_else(|| self.p.error("call without imported signature"))?;
        self.p.pos += 1;
        self.p.expect("(")?;
        let mut args = vec![];
        if self.p.peek() != ")" {
            loop {
                args.push(self.atom()?);
                if !self.p.take(",") {
                    break;
                }
            }
        }
        if args.len() != arity {
            return Err(self.p.error(&format!(
                "{name} · expected {arity} u64 arguments, received {}",
                args.len()
            )));
        }
        self.p.expect(")")?;
        Ok(Call {
            name: name.into(),
            args,
            line,
        })
    }
    fn expr(&mut self) -> Result<Expr, String> {
        if self
            .p
            .tokens
            .get(self.p.pos + 1)
            .is_some_and(|t| t.text == "(")
            || self.imports.contains_key(self.p.peek())
        {
            self.call().map(Expr::Call)
        } else {
            self.atom().map(Expr::Atom)
        }
    }
    fn arm(&mut self) -> Result<Expr, String> {
        self.p.expect("{")?;
        self.p.lines();
        let e = self.expr()?;
        self.p.lines();
        self.p.expect("}")?;
        Ok(e)
    }
    fn imports(&mut self) -> Result<(), String> {
        self.read_imports(None)
    }
    fn read_imports(
        &mut self,
        mut views: Option<&mut std::collections::BTreeSet<String>>,
    ) -> Result<(), String> {
        while self.p.take("import") {
            self.p.expect("fn")?;
            let name = self.name()?;
            self.p.expect("(")?;
            let mut n = 0;
            loop {
                if n == 4 {
                    return Err(self.p.error("at most four u64 parameters"));
                }
                if n == 0 && self.p.take("bytes") {
                    views
                        .as_deref_mut()
                        .ok_or_else(|| self.p.error("bytes requires a bounded entry call"))?
                        .insert(name.into());
                } else {
                    self.p.expect("u64")?;
                }
                n += 1;
                if !self.p.take(",") {
                    break;
                }
            }
            for t in [")", "->", "u64"] {
                self.p.expect(t)?;
            }
            self.imports.insert(name.into(), n);
            self.p.end_statement()?;
        }
        Ok(())
    }
    fn parse(mut self) -> Result<Caller, String> {
        self.imports()?;
        let limits = self.p.contracts()?;
        if limits.no_stack {
            return Err(self.p.error("@no_stack conflicts with call frame"));
        }
        self.p.expect("export")?;
        self.p.expect("fn")?;
        if self.imports.contains_key(self.p.peek()) {
            return Err(self.p.error("direct recursion is unsupported"));
        }
        let name = self.name()?.to_string();
        self.p.expect("(")?;
        let mut params = vec![];
        loop {
            if params.len() == 4 {
                return Err(self.p.error("at most four u64 parameters"));
            }
            let arg = self.name()?;
            self.p.expect(":")?;
            self.p.expect("u64")?;
            self.p.locals.insert(arg, params.len());
            params.push(arg.into());
            if !self.p.take(",") {
                break;
            }
        }
        for t in [")", "->", "u64", "{"] {
            self.p.expect(t)?;
        }
        self.p.lines();
        let mut bindings = vec![];
        while self.p.take("let") {
            if bindings.len() >= 24 {
                return Err(self.p.error("at most 24 call bindings"));
            }
            let id = self.name()?;
            self.p.expect("=")?;
            let call = self.call()?;
            self.p.locals.insert(id, params.len() + bindings.len());
            bindings.push((id.into(), call));
            self.p.end_statement()?;
        }
        self.p.expect("return")?;
        let (guard, result) = if self.p.take("if") {
            let left = self.atom()?;
            let equal = if self.p.take("==") {
                true
            } else {
                self.p.expect("!=")?;
                false
            };
            let right = self.atom()?;
            let yes = self.arm()?;
            self.p.lines();
            self.p.expect("else")?;
            let otherwise = self.arm()?;
            (
                Some(Choice {
                    left,
                    right,
                    equal,
                    otherwise,
                }),
                yes,
            )
        } else {
            (None, self.expr()?)
        };
        self.p.end_statement()?;
        self.p.expect("}")?;
        self.p.lines();
        if self.p.peek() != "" {
            return Err(self.p.error("one export per file"));
        }
        Ok(Caller {
            name,
            params,
            bindings,
            imports: self.imports,
            result,
            guard,
            budget: limits.max,
        })
    }
}

impl Reader<'_> {
    fn imm(&mut self) -> Result<u16, String> {
        let n = self
            .p
            .peek()
            .parse()
            .map_err(|_| self.p.error("expected u16 immediate"))?;
        self.p.pos += 1;
        Ok(n)
    }
}
