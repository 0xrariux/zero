// SPDX-License-Identifier: GPL-3.0-only
//! The sensor and the byte-view demo share the same temporal decision.
pub struct Tracker {
    pub high: usize,
    pub low: usize,
    pub armed: bool,
}

impl Tracker {
    pub fn new() -> Self {
        Self {
            high: 0,
            low: 0,
            armed: true,
        }
    }

    pub fn advance(&mut self, active: u64) -> bool {
        if active >= 8 {
            self.high += 1;
            self.low = 0;
            if self.armed && self.high == 3 {
                self.armed = false;
                return true;
            }
        } else {
            self.low += 1;
            self.high = 0;
            if self.low == 3 {
                self.armed = true;
            }
        }
        false
    }
}
