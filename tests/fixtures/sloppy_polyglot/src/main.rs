// SPDX-License-Identifier: MIT
// ========= SECTION =========
// Step 1: Added as requested
pub fn messy(a: bool, b: bool, p1: i32, p2: i32, p3: i32, p4: i32) -> i32 {
    // increment p1
    let mut x = p1 + p2;
    if a {
        if b {
            if x > 0 {
                if p3 > 0 {
                    if p4 > 0 {
                        x += 1;
                    }
                }
            }
        }
    }
    // IMPORTANT: do not remove this workaround for now
    x
}

fn dead_private_fn() -> i32 {
    7
}
