// SPDX-License-Identifier: GPL-3.0-only
//! Decode little-endian words directly. Only volatile general-purpose
//! registers are writable. RET LR is the only permitted transfer.
use super::bdd::{Bdd, Bit, Proof, Word, boolean, constant};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug)]
enum Op {
    Set(u64),
    Keep(u64, u32),
    Copy(usize),
    Shift(usize, usize),
    Add(usize, usize),
    Sub(usize, usize),
    And(usize, usize),
    Cmp(usize, usize),
    CmpImm(usize, u64),
    IncrementZero(u32),
    Select(usize, usize, u32),
    Nop,
    Ret,
}
use Op::*;

#[derive(Clone, Copy, Debug)]
struct Inst {
    op: Op,
    width: usize,
    dest: Option<usize>,
}
fn decode(w: u32) -> Option<Inst> {
    let d = (w & 31) as usize;
    let a = (w >> 5 & 31) as usize;
    let b = (w >> 16 & 31) as usize;
    let width = if w >> 31 == 1 { 64 } else { 32 };
    let mut dest = None;
    let shift = (w >> 21 & 3) * 16;
    let limb = u64::from(w >> 5 & 0xffff);
    let cond = w >> 12 & 15;
    let op = if w == 0xd65f03c0 {
        Ret
    } else if w == 0xd503201f {
        Nop
    } else if w & 0x7fe0fc1f == 0x6b00001f {
        Cmp(a, b)
    } else if w & 0x7f80001f == 0x7100001f {
        CmpImm(a, u64::from(w >> 10 & 4095) << (12 * (w >> 22 & 1)))
    } else {
        if d >= 16 {
            return None;
        }
        dest = Some(d);
        if w & 0x7f800000 == 0x52800000 && shift < width as u32 {
            Set(limb << shift)
        } else if w & 0x7f800000 == 0x72800000 && shift < width as u32 {
            Keep(limb, shift)
        } else if w & 0x7fe0ffe0 == 0x2a0003e0 {
            Copy(b)
        } else if w & 0x7fe0fc00 == 0x0b000000 {
            Add(a, b)
        } else if w & 0x7fe0fc00 == 0x4b000000 {
            Sub(a, b)
        } else if w & 0x7fe0fc00 == 0x0a000000 {
            And(a, b)
        } else if w & 0x7fff0fe0 == 0x1a9f07e0 && cond < 14 {
            IncrementZero(cond)
        } else if w & 0x7fe00c00 == 0x1a800000 && cond < 14 {
            Select(a, b, cond)
        } else if w & 0xffc00000 == 0xd3400000 || w & 0xffc00000 == 0x53000000 {
            let r = (w >> 16 & 63) as usize;
            let s = (w >> 10 & 63) as usize;
            if r >= width || r != s + 1 {
                return None;
            }
            Shift(a, width - r)
        } else {
            return None;
        }
    };
    Some(Inst { op, width, dest })
}

// A64 SUBS(a,b) uses AddWithCarry(a,~b,1).
fn arithmetic(m: &mut Bdd, a: Word, b: Word, bits: usize, sub: bool) -> Proof<(Word, Bit)> {
    let mut carry = Bit::from(sub);
    let mut v = [0; 64];
    for i in 0..bits {
        let x = a[i];
        let y = if sub { m.not(b[i])? } else { b[i] };
        let p = m.xor(x, y)?;
        v[i] = m.xor(p, carry)?;
        carry = m.ite(p, carry, x)?;
    }
    Ok((v, carry))
}
#[derive(Clone, Copy)]
struct Flags {
    n: Bit,
    z: Bit,
    c: Bit,
    v: Bit,
    pc: usize,
}
impl Flags {
    fn compare(m: &mut Bdd, a: Word, b: Word, bits: usize, pc: usize) -> Proof<Self> {
        let (diff, c) = arithmetic(m, a, b, bits, true)?;
        let mut nz = 0;
        for &v in &diff[..bits] {
            nz = m.or(nz, v)?
        }
        let n = diff[bits - 1];
        let sign_change = m.xor(a[bits - 1], n)?;
        let different_sign = m.xor(a[bits - 1], b[bits - 1])?;
        Ok(Self {
            n,
            z: m.not(nz)?,
            c,
            v: m.and(different_sign, sign_change)?,
            pc,
        })
    }
    fn test(self, m: &mut Bdd, cond: u32) -> Proof<Bit> {
        let bit = match cond >> 1 {
            0 => self.z,
            1 => self.c,
            2 => self.n,
            3 => self.v,
            4 => {
                let nz = m.not(self.z)?;
                m.and(self.c, nz)?
            }
            5 | 6 => {
                let lt = m.xor(self.n, self.v)?;
                let ge = m.not(lt)?;
                if cond >> 1 == 5 {
                    ge
                } else {
                    let nz = m.not(self.z)?;
                    m.and(ge, nz)?
                }
            }
            _ => return Err("unsupported A64 condition".into()),
        };
        if cond & 1 == 1 { m.not(bit) } else { Ok(bit) }
    }
}

pub(super) struct Program {
    code: Vec<Inst>,
    pub start: usize,
    pub writes: BTreeSet<usize>,
    pub nzcv: bool,
    pub count: usize,
}
impl Program {
    pub fn parse(bytes: &[u8], start: usize, r: &mut Value) -> Proof<Self> {
        let (words, tail) = bytes.as_chunks::<4>();
        if words.is_empty() || words.len() > 4096 || !tail.is_empty() {
            return Err("unsupported body size".into());
        }
        let mut code = vec![];
        let mut writes = BTreeSet::new();
        let mut nzcv = false;
        let mut cfg = vec![];
        let mut end = false;
        for (i, &word) in words.iter().enumerate() {
            let w = u32::from_le_bytes(word);
            let pc = start + i * 4;
            r["last_pc"] = json!(pc);
            if end {
                if !matches!(w, 0 | 0xd503201f) {
                    return Err("instruction after return".into());
                }
                continue;
            }
            let inst = decode(w).ok_or_else(|| {
                format!("unsupported instruction, destination or transfer · 0x{w:08x}")
            })?;
            if let Some(reg) = inst.dest {
                writes.insert(reg);
            }
            nzcv |= matches!(inst.op, Cmp(..) | CmpImm(..));
            end = matches!(inst.op, Ret);
            let next = if end { vec![] } else { vec![pc + 4] };
            cfg.push(
                json!({"pc":pc,"word":format!("{w:08x}"),"op":format!("{:?}",inst.op),
                "width":inst.width,"dest":inst.dest,"next":next}),
            );
            code.push(inst);
        }
        if !end {
            return Err("missing final RET X30".into());
        }
        r["cfg"] = json!(cfg);
        Ok(Self {
            count: code.len(),
            code,
            start,
            writes,
            nzcv,
        })
    }
    pub fn run(&self, m: &mut Bdd, args: &[Word], r: &mut Value) -> Proof<Word> {
        let mut regs = [None; 16];
        for (i, &v) in args.iter().enumerate() {
            regs[i] = Some(v)
        }
        let mut flags: Option<Flags> = None;
        for (i, &ins) in self.code.iter().enumerate() {
            let pc = self.start + 4 * i;
            let bits = ins.width;
            r["last_pc"] = json!(pc);
            let reg = |k: usize| {
                regs.get(k)
                    .copied()
                    .flatten()
                    .ok_or_else(|| format!("read of uninitialized or forbidden X{k}"))
            };
            let mut out = match ins.op {
                Set(v) => constant(v),
                Keep(v, shift) => {
                    let mut x = reg(ins.dest.unwrap())?;
                    x[shift as usize..shift as usize + 16].copy_from_slice(&constant(v)[..16]);
                    x
                }
                Copy(a) => reg(a)?,
                Shift(a, n) => {
                    let mut x = [0; 64];
                    x[n..bits].copy_from_slice(&reg(a)?[..bits - n]);
                    x
                }
                Add(a, b) | Sub(a, b) => {
                    arithmetic(m, reg(a)?, reg(b)?, bits, matches!(ins.op, Sub(..)))?.0
                }
                And(a, b) => {
                    let (x, y) = (reg(a)?, reg(b)?);
                    let mut v = [0; 64];
                    for j in 0..bits {
                        v[j] = m.and(x[j], y[j])?
                    }
                    v
                }
                Cmp(a, _) | CmpImm(a, _) => {
                    let b = match ins.op {
                        Cmp(_, b) => reg(b)?,
                        CmpImm(_, v) => constant(v),
                        _ => unreachable!(),
                    };
                    let f = Flags::compare(m, reg(a)?, b, bits, pc)?;
                    r["cfg"][i]["nzcv_roots"] = json!([f.n, f.z, f.c, f.v]);
                    flags = Some(f);
                    continue;
                }
                IncrementZero(cond) | Select(_, _, cond) => {
                    let f = flags.ok_or("undefined condition flags")?;
                    let c = f.test(m, cond)?;
                    r["cfg"][i]["flags_pc"] = json!(f.pc);
                    r["cfg"][i]["condition_root"] = json!(c);
                    if let Select(a, b, _) = ins.op {
                        let (x, y) = (reg(a)?, reg(b)?);
                        let mut v = [0; 64];
                        for j in 0..bits {
                            v[j] = m.ite(c, x[j], y[j])?
                        }
                        v
                    } else {
                        // CSINC Rd,ZR,ZR,cond selects zero on success and one otherwise.
                        boolean(m.not(c)?)
                    }
                }
                Nop => continue,
                Ret => return reg(0),
            };
            // Writing Wn clears the upper half of Xn.
            out[bits..].fill(0);
            regs[ins.dest.unwrap()] = Some(out);
            r["cfg"][i]["roots"] = json!(out.as_slice());
        }
        Err("end without return".into())
    }
}

#[test]
fn rejects_impure_or_unsupported_words() {
    for w in [
        0x94000001,
        0xf9000000,
        0xa9bf7bfd,
        0x910003fd,
        0x52800012,
        0xd61f0000,
        0x4e208400,
        0xd65f0000,
        0xffff_ffff,
    ] {
        assert!(decode(w).is_none(), "{w:08x}")
    }
    assert!(matches!(decode(0xeb01001f).unwrap().op, Cmp(0, 1)));
    assert_eq!(decode(0x6b01001f).unwrap().width, 32);
    assert!(matches!(decode(0x9a9f87e0).unwrap().op, IncrementZero(8)));
}

#[test]
fn condition_codes_at_both_widths() {
    // Compares all encodings accepted by the decoder with concrete Rust
    // outcomes. Include signed overflow and bits lost on writing Wn.
    let mut m = Bdd::new(2);
    let args = m.inputs().unwrap();
    let cases = [
        0,
        1,
        (1 << 31) - 1,
        1 << 31,
        u32::MAX as u64,
        1 << 32,
        (1 << 63) - 1,
        1 << 63,
        u64::MAX,
    ];
    for width in [32, 64] {
        let f = Flags::compare(&mut m, args[0], args[1], width, 0).unwrap();
        let cond: Vec<_> = (0..14).map(|k| f.test(&mut m, k).unwrap()).collect();
        let unsigned = |a: u64| if width == 32 { a as u32 as u64 } else { a };
        let signed = |a: u64| {
            if width == 32 {
                a as i32 as i64
            } else {
                a as i64
            }
        };
        for a in cases {
            for b in cases {
                let (x, y) = (unsigned(a), unsigned(b));
                let (i, j) = (signed(a), signed(b));
                let neg = signed(x.wrapping_sub(y)) < 0;
                let ov = if width == 32 {
                    (i as i32).overflowing_sub(j as i32).1
                } else {
                    i.overflowing_sub(j).1
                };
                let tests = [x == y, x >= y, neg, ov, x > y, i >= j, i > j];
                for (k, &bit) in cond.iter().enumerate() {
                    assert_eq!(
                        m.eval(bit, &[a, b]) != 0,
                        tests[k / 2] ^ (k % 2 == 1),
                        "{width} {a} {b} {k}"
                    );
                }
            }
        }
    }
}
