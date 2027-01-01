// SPDX-License-Identifier: GPL-3.0-only
//! No expected byte sequences or statuses are embedded in this driver.
mod adapter;
#[path = "../rules/transition.rs"]
mod transition;
use adapter::{Error, Windows};
use std::fmt::Write as _;

#[repr(align(8))]
struct Record([u8; 64]);

fn bytes(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert!(s.len().is_multiple_of(2));
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn hex(data: &[u8]) -> String {
    let mut out = String::new();
    for b in data {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

// Compress only repeated, byte-identical observations on the serial link.
// Every invocation reaches Zero even if the previous output was identical.
#[derive(Default)]
struct Runs {
    n: usize,
    code: u64,
    after: Vec<u8>,
}
impl Runs {
    fn flush(&mut self) {
        if self.n != 0 {
            println!("RUN {} {} {}", self.n, self.code, hex(&self.after));
            self.n = 0;
        }
    }
    fn observe(&mut self, code: u64, arena: &[u8]) {
        if self.code != code || self.after != arena {
            self.flush();
            self.code = code;
            self.after = arena.to_vec();
        }
        self.n += 1;
    }
}

#[derive(Default)]
struct Counts {
    inactive: usize,
    written: usize,
    short: usize,
    denied: usize,
}
impl Counts {
    fn observe(&mut self, status: u64) {
        match status {
            0 => self.inactive += 1,
            1 => self.written += 1,
            2 => self.short += 1,
            3 => self.denied += 1,
            _ => panic!("invalid sample result"),
        }
    }
}

fn frame(tracker: &mut transition::Tracker, id: usize, count: usize, delta: u64) {
    let mut slots = [0u8; 32768];
    let mut totals = Counts::default();
    for k in 0..4096 {
        let mut sample = Record([0; 64]);
        let score = if k < count { 256 * delta } else { 0 };
        for (buf, n) in sample
            .0
            .chunks_exact_mut(8)
            .zip([8 * k as u64, 32768, score, 5120])
        {
            buf.copy_from_slice(&n.to_le_bytes());
        }
        let status = adapter::record(&sample.0[..32], Some(&mut slots)).unwrap();
        totals.observe(status);
        if status != 0 {
            println!("DECISION {id} {k} {status}");
        }
    }
    // Sparse lossless representation of the entire final frame, including
    // writes to the wrong slot. Missing indices denote eight zero bytes.
    for (k, slot) in slots.chunks_exact(8).enumerate() {
        if slot != [0; 8] {
            println!("SLOT {id} {k} {}", hex(slot));
        }
    }
    let alert = tracker.advance(totals.written as u64);
    println!(
        "STATE {id} {} {} {} {} {alert} {} {} {}",
        totals.written,
        tracker.high,
        tracker.low,
        tracker.armed,
        totals.inactive,
        totals.short,
        totals.denied
    );
}

// Reset the same allocation before each call. Only the grant changes.
fn boundary() {
    let mut arena = [0xa5; 128];
    arena[8..16].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x80, 0xfe, 0xff, 0x00]);
    let initial = arena;
    let mut message = Record([0; 64]);
    message.0[0] = 56;
    message.0[8] = 8;
    message.0[12] = 1;
    for (width, present) in [(64, true), (63, true), (0, true), (64, false)] {
        let win = Windows {
            source: (8, 8),
            target: (32, width),
            present,
        };
        let flag = u8::from(present);
        arena = initial;
        let code = win.copy_in(&mut arena, 56, 8).unwrap();
        println!("BOUNDARY D {width} {flag} {code} {}", hex(&arena));
        arena = initial;
        let code = win.message_in(&mut arena, &message.0[..16]).unwrap();
        println!("BOUNDARY M {width} {flag} {code} {}", hex(&arena));
    }
}

fn separate() {
    let mut m = Record([0; 64]);
    m.0[0] = 1;
    m.0[8] = 3;
    m.0[12] = 1;
    let src = [0x21, 0x82, 0xfa];
    let mut data = [0xcc; 6];
    let a = adapter::message(&m.0[..16], &src, Some(&mut data)).unwrap();
    let b = adapter::copy(&src, None, 0, 0);
    let c = adapter::copy(&src, Some(&mut data[4..]), 0, 2);
    println!("SEPARATE {a} {b} {c} {}", hex(&data));
    assert_eq!(
        adapter::record(&m.0[1..], Some(&mut data)),
        Err(Error::Misaligned)
    );
    assert_eq!(
        adapter::message(&m.0[..16], &m.0[10..20], Some(&mut data)),
        Err(Error::DescriptorAlias)
    );
    let invalid = Windows {
        source: (1, usize::MAX),
        target: (0, 1),
        present: true,
    };
    assert_eq!(
        invalid.copy_in(&mut data, 0, 0),
        Err(Error::OutsideAllocation)
    );
}

fn main() {
    #[cfg(target_os = "linux")]
    if std::process::id() == 1 && std::env::args().nth(1).is_none() {
        let status = std::process::Command::new("/init")
            .arg("regions")
            .status()
            .unwrap();
        println!("CHILD_EXIT\t{status}");
        println!(
            "{}",
            if status.success() {
                "ZERO_LINUX_OK"
            } else {
                "ZERO_LINUX_ERROR"
            }
        );
        loop {
            std::thread::park();
        }
    }
    println!(
        "PLATFORM {} {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!(
        "ADDRESS {} {} {}",
        adapter::copy_message as *const () as usize,
        adapter::record_sample as *const () as usize,
        adapter::copy_checked as *const () as usize
    );
    separate();
    boundary();
    let mut arena = vec![];
    let mut runs = Runs::default();
    let mut injected = Counts::default();
    let mut calls = 0usize;
    let mut tracker = transition::Tracker::new();
    for line in include_str!(env!("VECTORS")).lines() {
        let a = line.split_ascii_whitespace().collect::<Vec<_>>();
        let num = |i: usize| a[i].parse::<usize>().unwrap();
        if a[0] == "F" {
            runs.flush();
            frame(&mut tracker, num(1), num(2), num(3) as u64);
            continue;
        }
        if a[1] != "=" {
            arena = bytes(a[1]);
        }
        let win = Windows {
            source: (num(2), num(3)),
            target: (num(4), num(5)),
            present: num(6) == 1,
        };
        let rc = if a[0] == "D" {
            win.copy_in(&mut arena, num(7) as u64, num(8) as u64)
                .unwrap()
        } else {
            let storage = bytes(a[8]);
            let mut raw = Record([0; 64]);
            raw.0[..storage.len()].copy_from_slice(&storage);
            let desc = &raw.0[..storage.len()][..num(7)];
            let result = match a[0] {
                "M" => win.message_in(&mut arena, desc).unwrap(),
                "S" => {
                    let (d, w) = win.target;
                    let dest = arena.get_mut(d..).unwrap().get_mut(..w).unwrap();
                    let status = adapter::record(desc, win.present.then_some(dest)).unwrap();
                    injected.observe(status);
                    status
                }
                _ => panic!("unexpected vector kind"),
            };
            assert_eq!(raw.0[..storage.len()], storage);
            result
        };
        calls += 1;
        runs.observe(rc, &arena);
    }
    runs.flush();
    println!(
        "SAMPLES {} {} {} {}",
        injected.inactive, injected.written, injected.short, injected.denied
    );
    println!("CALLS {calls}");
    println!("ZERO_REGIONS_OK");
}
