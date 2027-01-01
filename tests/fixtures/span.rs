// SPDX-License-Identifier: GPL-3.0-only
//! Native driver for the independent padding fixture. Stdin holds inputs only.
use std::io::BufRead;

unsafe extern "C" {
    fn check_span(base: *const u8, available: usize) -> u64;
}

#[repr(align(8))]
struct Record([u8; 40]);

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let (n, hex) = line.split_once(' ').unwrap();
        let mut data = Record([0; 40]);
        assert_eq!(hex.len(), 2 * data.0.len());
        for (byte, pair) in data.0.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        let bytes = &data.0[..n.parse::<usize>().unwrap()];
        // SAFETY: this live prefix of the aligned allocation supplies both
        // raw parameters. The audited call reads stable RAM synchronously.
        let result = unsafe { check_span(bytes.as_ptr(), bytes.len()) };
        println!("{result}");
    }
}
