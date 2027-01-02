// SPDX-License-Identifier: GPL-3.0-only
unsafe extern "C" {
    fn write_slot(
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
    println!("ADDRESS {}", write_slot as *const () as usize);
    for (s, r, d) in [
        (1usize, 18usize, 24usize),
        (12, 16, 5),
        (21, 16, 8),
        (27, 12, 16),
    ] {
        for width in [18, 19, 20, 32] {
            for present in 0..=1 {
                for off in 0..=13 {
                    for count in 0..=13 {
                        let mut arena: [u8; 64] =
                            std::array::from_fn(|i| (i * 29 + count as usize) as u8);
                        assert!(s + r <= arena.len() && d + width <= arena.len());
                        let p = arena.as_mut_ptr();
                        // SAFETY: both pointers come from the same exclusive
                        // owner and the full physical windows were checked.
                        let status = unsafe {
                            write_slot(p.add(s), r, p.add(d), width, present, off, count)
                        };
                        print!("{status} ");
                        for value in arena {
                            print!("{value:02x}");
                        }
                        println!();
                    }
                }
            }
        }
    }
}
