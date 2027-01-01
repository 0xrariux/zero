// SPDX-License-Identifier: GPL-3.0-only
//! Shared ROBDDs interleave parameters from low to high bits.
//! Hitting a resource limit aborts the proof.
use sha2::{Digest, Sha256};
use std::collections::HashMap;
pub(super) type Bit = u32;
pub(super) type Word = [Bit; 64];
pub(super) type Proof<T> = Result<T, String>;
pub(super) const NODES: usize = 600_000;
pub(super) const STEPS: usize = 6_000_000;
type Key = (u16, Bit, Bit);
pub(super) struct Bdd {
    nodes: Vec<Key>,
    unique: HashMap<Key, Bit>,
    cache: HashMap<(Bit, Bit, Bit), Bit>,
    pub steps: usize,
    arity: usize,
}
impl Bdd {
    pub fn new(arity: usize) -> Self {
        Self {
            arity,
            nodes: vec![(u16::MAX, 0, 0), (u16::MAX, 1, 1)],
            unique: HashMap::new(),
            cache: HashMap::new(),
            steps: 0,
        }
    }
    pub fn len(&self) -> usize {
        self.nodes.len()
    }
    pub fn hash(&self) -> String {
        let mut h = Sha256::new();
        for &(k, l, r) in &self.nodes {
            h.update(k.to_le_bytes());
            h.update(l.to_le_bytes());
            h.update(r.to_le_bytes());
        }
        format!("{:x}", h.finalize())
    }
    fn intern(&mut self, k: u16, l: Bit, h: Bit) -> Proof<Bit> {
        if l == h {
            return Ok(l);
        }
        let key = (k, l, h);
        if let Some(&v) = self.unique.get(&key) {
            return Ok(v);
        }
        if self.len() >= NODES {
            return Err("ROBDD node limit".into());
        }
        debug_assert!(self.nodes[l as usize].0 > k && self.nodes[h as usize].0 > k);
        let id = self.len() as Bit;
        self.nodes.push(key);
        self.unique.insert(key, id);
        Ok(id)
    }
    pub fn inputs(&mut self) -> Proof<Vec<Word>> {
        let mut out = vec![[0; 64]; self.arity];
        for (i, word) in out.iter_mut().enumerate() {
            for (j, bit) in word.iter_mut().enumerate() {
                *bit = self.intern((j * self.arity + i) as u16, 0, 1)?;
            }
        }
        Ok(out)
    }
    pub fn ite(&mut self, c: Bit, t: Bit, e: Bit) -> Proof<Bit> {
        self.steps += 1;
        if self.steps > STEPS {
            return Err("ROBDD step limit".into());
        }
        if c == 1 || t == e {
            return Ok(t);
        }
        if c == 0 {
            return Ok(e);
        }
        if t == 1 && e == 0 {
            return Ok(c);
        }
        let key = (c, t, e);
        if let Some(&v) = self.cache.get(&key) {
            return Ok(v);
        }
        let nodes = [c, t, e].map(|i| self.nodes[i as usize]);
        let k = nodes[0].0.min(nodes[1].0).min(nodes[2].0);
        let mut l = [c, t, e];
        let mut h = l;
        for (i, (v, a, b)) in nodes.into_iter().enumerate() {
            if v == k {
                l[i] = a;
                h[i] = b
            }
        }
        let low = self.ite(l[0], l[1], l[2])?;
        let high = self.ite(h[0], h[1], h[2])?;
        let out = self.intern(k, low, high)?;
        self.cache.insert(key, out);
        Ok(out)
    }
    pub fn not(&mut self, x: Bit) -> Proof<Bit> {
        self.ite(x, 0, 1)
    }
    pub fn and(&mut self, x: Bit, y: Bit) -> Proof<Bit> {
        self.ite(x, y, 0)
    }
    pub fn or(&mut self, x: Bit, y: Bit) -> Proof<Bit> {
        self.ite(x, 1, y)
    }
    pub fn xor(&mut self, x: Bit, y: Bit) -> Proof<Bit> {
        if x == y {
            return Ok(0);
        }
        let n = self.not(y)?;
        self.ite(x, n, y)
    }
    pub fn eval(&self, mut v: Bit, args: &[u64]) -> Bit {
        while v > 1 {
            let (k, l, h) = self.nodes[v as usize];
            let j = k as usize;
            v = if args[j % self.arity] >> (j / self.arity) & 1 == 0 {
                l
            } else {
                h
            };
        }
        v
    }
    pub fn value(&self, word: &Word, args: &[u64]) -> u64 {
        word.iter()
            .enumerate()
            .fold(0, |v, (j, &b)| v | (u64::from(self.eval(b, args)) << j))
    }
    pub fn witness(&self, mut v: Bit) -> Vec<u64> {
        debug_assert!(v != 0);
        let mut args = vec![0; self.arity];
        while v > 1 {
            let (k, l, h) = self.nodes[v as usize];
            let j = k as usize;
            if l != 0 {
                v = l
            } else {
                args[j % self.arity] |= 1u64 << (j / self.arity);
                v = h
            }
        }
        args
    }
}

pub(super) fn constant(n: u64) -> Word {
    std::array::from_fn(|j| ((n >> j) & 1) as Bit)
}
pub(super) fn boolean(b: Bit) -> Word {
    let mut x = [0; 64];
    x[0] = b;
    x
}

#[test]
fn canonical_truth_tables() {
    let mut m = Bdd::new(3);
    let inputs = m.inputs().unwrap();
    let (a, b, c) = (inputs[0][0], inputs[1][0], inputs[2][63]);
    let x = m.ite(a, b, c).unwrap();
    let l = m.and(a, b).unwrap();
    let na = m.not(a).unwrap();
    let r = m.and(na, c).unwrap();
    assert_eq!(m.or(l, r).unwrap(), x);
    for v in 0u64..8 {
        let args = [v & 1, v >> 1 & 1, (v >> 2) << 63];
        assert_eq!(
            m.eval(x, &args),
            if v & 1 == 1 {
                (v >> 1 & 1) as Bit
            } else {
                (v >> 2) as Bit
            }
        );
    }
    assert_eq!(m.eval(x, &m.witness(x)), 1);
    m.steps = STEPS;
    assert!(m.or(a, b).is_err());
}
