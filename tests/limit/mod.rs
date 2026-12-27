//! How long a file may take that was made to take long.

#![allow(dead_code)] // Not every test needs both.

use std::time::Duration;

/// Each line that runs is counted, as `cargo llvm-cov` and `oyzu build --full` do. That
/// slows loops down many times, and says nothing about them.
fn counts() -> bool {
    std::env::var_os("LLVM_PROFILE_FILE").is_some()
}

/// How long it may take: several times longer where lines are counted.
pub fn seconds(limit: u64) -> Duration {
    Duration::from_secs(if counts() { 6 * limit } else { limit })
}

/// How large a text is to be: smaller where lines are counted. Every loop still runs.
pub fn size(bytes: usize) -> usize {
    if counts() {
        bytes / 8
    } else {
        bytes
    }
}
