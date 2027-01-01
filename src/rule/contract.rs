// SPDX-License-Identifier: GPL-3.0-only
//! Positional contract. Each side is the mathematical sum of up to
//! 64 unsigned terms and therefore strictly below 2^70.
use super::bdd::{Bdd, Bit, Proof, Word, boolean};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Term {
    Literal(u64),
    Name(String),
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Clause {
    left: Vec<Term>,
    op: String,
    right: Vec<Term>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Contract {
    inputs: Vec<String>,
    all: Vec<Clause>,
    #[serde(default)]
    pub probes: Vec<Vec<u64>>,
}

impl Contract {
    pub fn parse(raw: &str, n: usize) -> Proof<Self> {
        let c: Self = serde_json::from_str(raw).map_err(|e| format!("invalid contract · {e}"))?;
        if c.inputs.len() != n
            || c.inputs
                .iter()
                .enumerate()
                .any(|(i, k)| k.is_empty() || c.inputs[..i].contains(k))
        {
            return Err("expected distinct names and matching input count".into());
        }
        if !(1..=64).contains(&c.all.len())
            || c.probes.len() > 64
            || c.probes.iter().any(|v| v.len() != n)
        {
            return Err("expected 1 to 64 clauses and at most 64 probes of matching arity".into());
        }
        for r in &c.all {
            if !matches!(r.op.as_str(), "<" | "<=" | ">" | ">=" | "==" | "!=") {
                return Err("unknown mathematical relation".into());
            }
            for expr in [&r.left, &r.right] {
                if !(1..=64).contains(&expr.len()) {
                    return Err("expected a sum of 1 to 64 terms".into());
                }
                for term in expr {
                    if let Term::Name(s) = term
                        && !c.inputs.contains(s)
                    {
                        return Err(format!("unknown contract parameter · {s}"));
                    }
                }
            }
        }
        Ok(c)
    }
    fn index(&self, s: &str) -> usize {
        self.inputs.iter().position(|v| v == s).unwrap()
    }

    pub fn oracle(&self, args: &[u64]) -> u64 {
        let sum = |e: &[Term]| {
            e.iter()
                .map(|t| {
                    u128::from(match t {
                        Term::Name(k) => args[self.index(k)],
                        Term::Literal(n) => *n,
                    })
                })
                .sum::<u128>()
        };
        u64::from(self.all.iter().all(|c| {
            let (a, b) = (sum(&c.left), sum(&c.right));
            match c.op.as_str() {
                "<" => a < b,
                "<=" => a <= b,
                ">" => a > b,
                ">=" => a >= b,
                "==" => a == b,
                "!=" => a != b,
                _ => unreachable!(),
            }
        }))
    }
    fn sum(&self, m: &mut Bdd, args: &[Word], e: &[Term]) -> Proof<[Bit; 128]> {
        let mut acc = [0; 128];
        for t in e {
            let mut carry = 0;
            for (i, x) in acc.iter_mut().enumerate() {
                let y = if i >= 64 {
                    0
                } else {
                    match t {
                        Term::Name(k) => args[self.index(k)][i],
                        Term::Literal(v) => ((v >> i) & 1) as Bit,
                    }
                };
                let pair = m.xor(*x, y)?;
                let a = m.and(*x, y)?;
                let b = m.and(pair, carry)?;
                *x = m.xor(pair, carry)?;
                carry = m.or(a, b)?;
            }
            if carry != 0 {
                return Err("contract sum exceeds u128".into());
            }
        }
        Ok(acc)
    }
    pub fn symbolic(&self, m: &mut Bdd, args: &[Word]) -> Proof<Word> {
        let mut all = 1;
        for c in &self.all {
            let a = self.sum(m, args, &c.left)?;
            let b = self.sum(m, args, &c.right)?;
            // The highest differing bit wins. Each new difference
            // overrides the decision for all lower bits.
            let (lt, eq, gt) = match c.op.as_str() {
                "<" => (1, 0, 0),
                "<=" => (1, 1, 0),
                "==" => (0, 1, 0),
                "!=" => (1, 0, 1),
                ">" => (0, 0, 1),
                ">=" => (0, 1, 1),
                _ => unreachable!(),
            };
            let mut result = eq;
            for (x, y) in a.into_iter().zip(b) {
                let yes = m.ite(y, result, gt)?;
                let no = m.ite(y, lt, result)?;
                result = m.ite(x, yes, no)?;
            }
            all = m.and(all, result)?;
        }
        Ok(boolean(all))
    }
}
