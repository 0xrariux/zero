// SPDX-License-Identifier: GPL-3.0-only
//! Typed, pure scalar expressions. Each value refers only to earlier
//! values in the expression graph.
use super::{Contracts, Id, MAX_DEPTH, Parser, lex};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) enum Ty {
    U64,
    Bool,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) enum Rel {
    Lt,
    Le,
    Eq,
    Ne,
    Ge,
    Gt,
}

impl Rel {
    fn parse(t: &str) -> Option<Self> {
        Some(match t {
            "<" => Self::Lt,
            "<=" => Self::Le,
            "==" => Self::Eq,
            "!=" => Self::Ne,
            ">=" => Self::Ge,
            ">" => Self::Gt,
            _ => return None,
        })
    }
    fn test(self, a: u64, b: u64) -> bool {
        match self {
            Self::Lt => a < b,
            Self::Le => a <= b,
            Self::Eq => a == b,
            Self::Ne => a != b,
            Self::Ge => a >= b,
            Self::Gt => a > b,
        }
    }
}
#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) enum Op {
    Arg(usize),
    Const(u64),
    Shl(Id, u8),
    Add(Id, Id),
    Sub(Id, Id),
    Compare(Rel, Id, Id),
    And(Id, Id),
    Select(Id, Id, Id),
}
use Op::*;
impl Op {
    pub fn args(self) -> Vec<Id> {
        match self {
            Arg(_) | Const(_) => vec![],
            Shl(a, _) => vec![a],
            Add(a, b) | Sub(a, b) | Compare(_, a, b) | And(a, b) => vec![a, b],
            Select(a, b, c) => vec![a, b, c],
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) struct Node {
    pub ty: Ty,
    pub op: Op,
    pub line: usize,
    pub column: usize,
}
#[derive(Debug)]
pub(crate) struct Rule {
    pub name: String,
    pub params: Vec<String>,
    pub limits: Contracts,
    pub nodes: Vec<Node>,
    pub bindings: Vec<(String, Id)>,
    pub result: Id,
}

impl Rule {
    // The interpreter short-circuits && and if. Let bindings are strict.
    fn eval(&self, id: Id, inputs: &[u64], memo: &mut [Option<u64>]) -> u64 {
        if let Some(v) = memo[id] {
            return v;
        }
        let mut get = |j| self.eval(j, inputs, memo);
        let v = match self.nodes[id].op {
            Arg(i) => inputs[i],
            Const(n) => n,
            Shl(a, k) => get(a) << k,
            Add(a, b) => get(a).wrapping_add(get(b)),
            Sub(a, b) => get(a).wrapping_sub(get(b)),
            Compare(c, a, b) => u64::from(c.test(get(a), get(b))),
            And(a, b) => u64::from(get(a) != 0 && get(b) != 0),
            Select(c, a, b) => {
                if get(c) != 0 {
                    get(a)
                } else {
                    get(b)
                }
            }
        };
        memo[id] = Some(v);
        v
    }
    pub fn evaluate(&self, args: &[u64]) -> u64 {
        let mut memo = vec![None; self.nodes.len()];
        for &(_, i) in &self.bindings {
            self.eval(i, args, &mut memo);
        }
        self.eval(self.result, args, &mut memo)
    }
}

pub(crate) fn parse(file: &str, src: &str) -> Result<Rule, String> {
    let tokens = lex(file, src)?;
    let p = Parser {
        file,
        tokens,
        pos: 0,
        locals: Default::default(),
    };
    Front { p, nodes: vec![] }.function()
}
struct Front<'a> {
    p: Parser<'a>,
    nodes: Vec<Node>,
}

impl<'a> Front<'a> {
    fn name(&mut self) -> Result<&'a str, String> {
        if matches!(self.p.peek(), "if" | "else") {
            return Err(self.p.error("reserved word in rule"));
        }
        self.p.name()
    }
    fn node(&mut self, pos: usize, ty: Ty, op: Op) -> Result<Id, String> {
        if self.nodes.len() >= 512 {
            return Err(self.p.error("more than 512 scalar values"));
        }
        let tok = self.p.tokens[pos];
        self.nodes.push(Node {
            ty,
            op,
            line: tok.line,
            column: tok.column,
        });
        Ok(self.nodes.len() - 1)
    }
    fn require(&self, id: Id, want: Ty, pos: usize) -> Result<(), String> {
        if self.nodes[id].ty == want {
            return Ok(());
        }
        let str_ty = |t| if t == Ty::Bool { "bool" } else { "u64" };
        let t = self.p.tokens[pos];
        Err(format!(
            "{}:{}:{}: expected type {}, got {}",
            self.p.file,
            t.line,
            t.column,
            str_ty(want),
            str_ty(self.nodes[id].ty)
        ))
    }
    fn function(mut self) -> Result<Rule, String> {
        let limits = self.p.contracts()?;
        self.p.expect("export")?;
        self.p.expect("fn")?;
        let name = self.name()?.to_string();
        self.p.expect("(")?;
        let mut params = vec![];
        loop {
            self.p.lines();
            if params.len() == 4 || self.p.peek() == ")" {
                return Err(self.p.error("expected one to four u64 parameters"));
            }
            let pos = self.p.pos;
            let arg = self.name()?;
            self.p.expect(":")?;
            self.p.expect("u64")?;
            let id = self.node(pos, Ty::U64, Arg(params.len()))?;
            self.p.locals.insert(arg, id);
            params.push(arg.to_string());
            self.p.lines();
            if !self.p.take(",") {
                break;
            }
        }
        for word in [")", "->", "u64"] {
            self.p.expect(word)?
        }
        self.p.lines();
        self.p.expect("{")?;
        self.p.lines();
        let mut bindings = vec![];
        while self.p.take("let") {
            let local = self.name()?;
            self.p.expect("=")?;
            let id = self.expr(1, 0)?;
            self.p.locals.insert(local, id);
            bindings.push((local.into(), id));
            self.p.end_statement()?;
        }
        self.p.expect("return")?;
        let start = self.p.pos;
        let result = self.expr(1, 0)?;
        self.require(result, Ty::U64, start)?;
        self.p.end_statement()?;
        self.p.expect("}")?;
        self.p.lines();
        if self.p.peek() != "" {
            return Err(self.p.error("one export per file"));
        }
        Ok(Rule {
            name,
            params,
            limits,
            nodes: self.nodes,
            bindings,
            result,
        })
    }

    fn expr(&mut self, min: u8, depth: usize) -> Result<Id, String> {
        if depth > MAX_DEPTH {
            return Err(self.p.error("excessive expression depth"));
        }
        let start = self.p.pos;
        let mut left = if self.p.take("(") {
            let id = self.expr(1, depth + 1)?;
            self.p.expect(")")?;
            id
        } else if self.p.take("if") {
            let c = self.expr(1, depth + 1)?;
            self.require(c, Ty::Bool, start)?;
            self.p.expect("{")?;
            let a = self.expr(1, depth + 1)?;
            self.p.expect("}")?;
            self.p.expect("else")?;
            self.p.expect("{")?;
            let branch = self.p.pos;
            let b = self.expr(1, depth + 1)?;
            let ty = self.nodes[a].ty;
            self.require(b, ty, branch)?;
            self.p.expect("}")?;
            self.node(start, ty, Select(c, a, b))?
        } else if self
            .p
            .peek()
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_digit)
        {
            let n = self
                .p
                .peek()
                .parse()
                .map_err(|_| self.p.error("literal outside u64"))?;
            self.p.pos += 1;
            self.node(start, Ty::U64, Const(n))?
        } else {
            let id = *self
                .p
                .locals
                .get(self.p.peek())
                .ok_or_else(|| self.p.error("unknown name or missing expression"))?;
            self.p.pos += 1;
            id
        };
        loop {
            let op = self.p.peek();
            let prec = match op {
                "&&" => 1,
                "<" | "<=" | ">" | ">=" | "==" | "!=" => 2,
                "+" | "-" => 3,
                "<<" => 4,
                _ => break,
            };
            if prec < min {
                break;
            }
            let site = self.p.pos;
            let want = if op == "&&" { Ty::Bool } else { Ty::U64 };
            self.require(left, want, site)?;
            self.p.pos += 1;
            if op == "<<" {
                let n = self
                    .p
                    .peek()
                    .parse::<u8>()
                    .ok()
                    .filter(|&n| n < 64)
                    .ok_or_else(|| self.p.error("expected shift from 0 to 63"))?;
                self.p.pos += 1;
                left = self.node(site, Ty::U64, Shl(left, n))?;
                continue;
            }
            let right = self.expr(prec + 1, depth + 1)?;
            self.require(right, want, site)?;
            let (ty, node) = match op {
                "+" => (Ty::U64, Add(left, right)),
                "-" => (Ty::U64, Sub(left, right)),
                "&&" => (Ty::Bool, And(left, right)),
                _ => (Ty::Bool, Compare(Rel::parse(op).unwrap(), left, right)),
            };
            left = self.node(site, ty, node)?;
        }
        Ok(left)
    }
}

#[test]
fn lazy_reference() {
    let r = parse(
        "r.zero",
        "export fn f(x:u64)->u64 {return if x > 0 && x - 1 < 4 { x + 2 } else { 0 }}",
    )
    .unwrap();
    let mut trace = vec![None; r.nodes.len()];
    assert_eq!(r.eval(r.result, &[0], &mut trace), 0);
    for (node, v) in r.nodes.iter().zip(trace) {
        if matches!(node.op, Sub(..) | Add(..)) {
            assert_eq!(v, None)
        }
    }
    assert_eq!(r.evaluate(&[1]), 3);
}
