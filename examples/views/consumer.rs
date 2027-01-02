// SPDX-License-Identifier: GPL-3.0-only
//! All expected decisions live in the separate Python host oracle.
#[path = "../rules/transition.rs"]
mod transition;
use std::ffi::c_void;

unsafe extern "C" {
    fn check_message(base: *const u8, available: usize, capacity: u64) -> u64;
    fn check_sample(base: *const u8, available: usize) -> u64;
    fn getpagesize() -> i32;
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64)
    -> *mut c_void;
    fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
}

#[derive(Debug, PartialEq, Eq)]
enum Error {
    Misaligned,
    Truncated,
    Unexpected(u64),
}

fn decide(bytes: &[u8], capacity: Option<u64>) -> Result<bool, Error> {
    let ptr = bytes.as_ptr();
    if !bytes.is_empty() && !ptr.cast::<u64>().is_aligned() {
        return Err(Error::Misaligned);
    }
    // SAFETY: the live shared slice supplies both bounds. Normal RAM stays
    // immutable through this synchronous call. The audited ABI accepts any
    // empty base, returns before short reads and never retains the pointer.
    let code = unsafe {
        match capacity {
            Some(cap) => check_message(ptr, bytes.len(), cap),
            None => check_sample(ptr, bytes.len()),
        }
    };
    match code {
        0 => Ok(false),
        1 => Ok(true),
        2 => Err(Error::Truncated),
        n => Err(Error::Unexpected(n)),
    }
}

fn label(bytes: &[u8], capacity: Option<u64>) -> char {
    match decide(bytes, capacity) {
        Ok(false) => '0',
        Ok(true) => '1',
        Err(Error::Truncated) => '2',
        Err(e) => panic!("input error {e:?}"),
    }
}

#[repr(align(8))]
struct Aligned<const N: usize>([u8; N]);

fn guarded(bytes: &[u8], capacity: Option<u64>) -> char {
    // SAFETY: two owned anonymous pages. The validated, aligned prefix ends
    // exactly at PROT_NONE, even when it contains zero bytes. No reference
    // outlives the mapping. Seal the data page read-only before calling.
    unsafe {
        let page = usize::try_from(getpagesize()).unwrap();
        assert!(bytes.len() <= page && page >= 4096);
        let anon = if cfg!(target_os = "macos") {
            0x1000
        } else {
            0x20
        };
        let base = mmap(std::ptr::null_mut(), 2 * page, 3, 2 | anon, -1, 0);
        assert_ne!(base as isize, -1);
        assert!(!base.is_null());
        let end = base.cast::<u8>().add(page);
        let start = end.sub(bytes.len());
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), start, bytes.len());
        assert_eq!(mprotect(end.cast(), page, 0), 0);
        assert_eq!(mprotect(base, page, 1), 0);
        let result = label(std::slice::from_raw_parts(start, bytes.len()), capacity);
        assert_eq!(munmap(base, 2 * page), 0);
        result
    }
}

fn frame(tracker: &mut transition::Tracker, id: usize, count: usize, delta: u64) {
    let mut decisions = String::new();
    let mut active = 0u64;
    for k in 0..4096 {
        let mut sample = Aligned([0; 32]);
        let score = if k < count { 256 * delta } else { 0 };
        for (dst, word) in sample
            .0
            .chunks_exact_mut(8)
            .zip([8 * k as u64, 32768, score, 5120])
        {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        let yes = decide(&sample.0, None).expect("sample decode error");
        active += u64::from(yes);
        decisions.push(if yes { '1' } else { '0' });
    }
    for (i, chunk) in decisions.as_bytes().chunks(256).enumerate() {
        println!("BITS {id} {i} {}", std::str::from_utf8(chunk).unwrap());
    }
    let alert = tracker.advance(active);
    println!(
        "STATE {id} {active} {} {} {} {alert}",
        tracker.high, tracker.low, tracker.armed
    );
}

fn main() {
    #[cfg(target_os = "linux")]
    if std::process::id() == 1 && std::env::args().nth(1).is_none() {
        let status = std::process::Command::new("/init")
            .arg("views")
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
            std::thread::park()
        }
    }
    println!(
        "PLATFORM {} {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!(
        "ADDRESS {} {}",
        check_message as *const () as usize, check_sample as *const () as usize
    );
    let aligned = Aligned([0u8; 128]);
    for capacity in [None, Some(64)] {
        assert_eq!(decide(&aligned.0[1..], capacity), Err(Error::Misaligned));
    }
    println!("MISALIGNED rejected");
    let mut tracker = transition::Tracker::new();
    for (index, line) in include_str!(env!("VECTORS")).lines().enumerate() {
        let items: Vec<_> = line.split_ascii_whitespace().collect();
        if items[0] == "frame" {
            frame(
                &mut tracker,
                items[1].parse().unwrap(),
                items[2].parse().unwrap(),
                items[3].parse().unwrap(),
            );
            continue;
        }
        let capacity = match items[0] {
            "m" => Some(items[3].parse().unwrap()),
            "s" => None,
            _ => panic!("invalid vector"),
        };
        let n: usize = items[1].parse().unwrap();
        let mut raw = Aligned([0u8; 128]);
        let mut used = 0;
        if items[2] != "-" {
            for pair in items[2].as_bytes().as_chunks::<2>().0 {
                raw.0[used] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
                used += 1;
            }
        }
        let input = &raw.0[..used][..n];
        let value = label(input, capacity);
        let guard = if n.is_multiple_of(8) {
            guarded(input, capacity)
        } else {
            '-'
        };
        println!("CASE {index} {value} {guard}");
    }
    println!("ZERO_VIEWS_OK");
}
