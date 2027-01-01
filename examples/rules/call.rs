// SPDX-License-Identifier: GPL-3.0-only
//! Build with scripts/try.sh on Apple silicon.
pub mod tile {
    include!(env!("ZERO_BINDING"));
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn check_tile(score: u64, threshold: u64) -> u64 {
    tile::call(score, threshold)
}

fn main() {
    let value = check_tile(65280, 65280);
    assert_eq!(value, 1);
    assert_eq!(check_tile(65281, 65280), 0);
    println!("Rust called tile_changed(65280, 65280) and got {value}");
}
