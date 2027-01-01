// SPDX-License-Identifier: GPL-3.0-only
//! Single-allocation caller for the subgrant fixture.
use std::fmt::Write as _;
use std::io::BufRead;

unsafe extern "C" {
    fn write_band(
        s: *const u8,
        r: usize,
        d: *mut u8,
        w: usize,
        present: u64,
        off: u64,
        n: u64,
    ) -> u64;
}

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.split_ascii_whitespace();
        let input = parts.next().unwrap();
        assert_eq!(input.len(), 160);
        let mut arena = [0u8; 80];
        for (byte, pair) in arena.iter_mut().zip(input.as_bytes().chunks_exact(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        let [s, r, d, w, grant, offset, n]: [usize; 7] = parts
            .map(|v| v.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        assert!(s <= 80 && r <= 80 - s && d <= 80 && w <= 80 - d && grant <= 1);
        let base = arena.as_mut_ptr();
        // SAFETY: both endpoints fit this exclusive arena. Keep any
        // overlapping windows raw and let the audited code decide.
        let rc = unsafe {
            write_band(
                base.add(s),
                r,
                base.add(d),
                w,
                grant as u64,
                offset as u64,
                n as u64,
            )
        };
        let mut out = format!("{rc} ");
        for b in arena {
            write!(out, "{b:02x}").unwrap();
        }
        println!("{out}");
    }
}
