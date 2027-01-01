// SPDX-License-Identifier: GPL-3.0-only
//! Host application for macOS or static Linux/musl. Excluded from the bare metal link.

unsafe extern "C" {
    fn range_fits(offset: u64, length: u64, capacity: u64) -> u64;
    fn tile_changed(score: u64, threshold: u64) -> u64;
    fn sample_event(offset: u64, capacity: u64, score: u64, threshold: u64) -> u64;
    #[cfg(target_os = "linux")]
    fn getauxval(key: usize) -> usize;
}

// SAFETY for the three wrappers: only linked against the audited graph
// with these symbols and integer signatures. No pointer crosses the ABI.
fn range(a: u64, b: u64, c: u64) -> u64 {
    unsafe { range_fits(a, b, c) }
}
fn tile(a: u64, b: u64) -> u64 {
    unsafe { tile_changed(a, b) }
}
fn event(a: u64, b: u64, c: u64, d: u64) -> u64 {
    unsafe { sample_event(a, b, c, d) }
}

fn replay() {
    const RANGE: [u64; 17] = [
        0,
        1,
        2,
        15,
        16,
        17,
        63,
        64,
        65,
        4095,
        4096,
        (1 << 32) - 1,
        1 << 32,
        (1 << 63) - 1,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    const TILE: [u64; 15] = [
        0,
        1,
        2,
        4864,
        5119,
        5120,
        5121,
        5376,
        65279,
        65280,
        65281,
        65535,
        1 << 32,
        1 << 63,
        u64::MAX,
    ];
    let mut counts = [0usize; 2];
    for a in RANGE {
        for b in RANGE {
            for c in RANGE {
                let expected = u64::from(a as u128 + b as u128 <= c as u128);
                assert_eq!(range(a, b, c), expected, "range({a}, {b}, {c})");
                counts[0] += 1;
            }
        }
    }
    for score in TILE {
        for threshold in TILE {
            let expected = u64::from(threshold > 0 && threshold <= score && score <= 256 * 255);
            assert_eq!(
                tile(score, threshold),
                expected,
                "tile({score}, {threshold})"
            );
            counts[1] += 1;
        }
    }
    assert_eq!(counts, [4913, 225]);
    println!(
        "SCALARS\t{}\t{}\t{}",
        counts[0],
        counts[1],
        counts[0] + counts[1]
    );
}

fn cases() {
    for (a, b, c, d, expected) in [
        (56, 64, 5120, 5120, [1, 1, 1]),
        (57, 64, 5120, 5120, [0, 1, 0]),
        (u64::MAX, 64, 5120, 5120, [0, 1, 0]),
        (56, 64, 5119, 5120, [1, 0, 0]),
        (56, 64, 65280, 65280, [1, 1, 1]),
        (56, 64, 65281, 5120, [1, 0, 0]),
        (56, 64, 5120, 0, [1, 0, 0]),
        (0, 7, 0, 1, [0, 0, 0]),
    ] {
        let r = range(a, 8, b);
        let t = tile(c, d);
        let e = event(a, b, c, d);
        assert_eq!([r, t, e], expected);
        println!("CASE\t{a}\t{b}\t{c}\t{d}\t{r}\t{t}\t{e}");
    }
}

fn sensor() {
    let frames = [
        (0, 0),
        (7, 255),
        (8, 19),
        (8, 20),
        (8, 21),
        (8, 20),
        (8, 20),
        (0, 0),
        (0, 0),
        (0, 0),
        (8, 32),
        (8, 32),
        (8, 32),
    ];
    let mut grid = [0u64; 4096];
    let capacity = std::mem::size_of_val(&grid) as u64;
    assert_eq!(capacity, 32768);
    let mut armed = true;
    let (mut high, mut low) = (0, 0);
    let mut alerts = vec![];
    for (i, (n, delta)) in frames.into_iter().enumerate() {
        grid.fill(0);
        grid[..n].fill(256 * delta);
        let mut active = 0;
        for (k, &score) in grid.iter().enumerate() {
            let e = event(8 * k as u64, capacity, score, 5120);
            assert_eq!(e, u64::from(k < n && delta >= 20));
            active += e;
        }
        let mut alert = false;
        if active >= 8 {
            high += 1;
            low = 0;
            if armed && high == 3 {
                alerts.push(i + 1);
                armed = false;
                alert = true;
            }
        } else {
            low += 1;
            high = 0;
            if low == 3 {
                armed = true
            }
        }
        println!(
            "GRID\t{}\t{n}\t{delta}\t{active}\t{high}\t{low}\t{armed}\t{alert}",
            i + 1
        );
    }
    assert_eq!(alerts, [6, 13]);
    println!("ALERTS\t{}\t{}", alerts[0], alerts[1]);
}
fn main() {
    #[cfg(target_os = "linux")]
    if std::process::id() == 1 && std::env::args().nth(1).is_none() {
        // Only in the isolated Linux test initramfs. Observe a real process exit.
        let status = std::process::Command::new("/init")
            .arg("sensor")
            .status()
            .unwrap();
        println!("CHILD_EXIT\t{status}");
        if status.success() {
            println!("ZERO_LINUX_OK")
        } else {
            println!("ZERO_LINUX_ERROR")
        }
        loop {
            std::thread::park()
        }
    }
    println!(
        "HOST\t{}\t{}\t{}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::process::id()
    );
    #[cfg(target_os = "linux")]
    // SAFETY: Linux AT_PHDR, AT_PAGESZ and AT_ENTRY are numeric auxv fields.
    unsafe {
        println!("AUXV\t{}\t{}\t{}", getauxval(3), getauxval(6), getauxval(9))
    };
    println!("ADDRESS\trange_fits\t{}", range_fits as *const () as usize);
    println!(
        "ADDRESS\ttile_changed\t{}",
        tile_changed as *const () as usize
    );
    println!(
        "ADDRESS\tsample_event\t{}",
        sample_event as *const () as usize
    );
    replay();
    cases();
    sensor();
    println!("ZERO_SENSOR_OK");
}
