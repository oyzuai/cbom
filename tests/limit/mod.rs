//! How long a file may take that was made to take long.

use std::time::Duration;

/// Several times longer where each line that runs is counted, as `cargo llvm-cov` and
/// `oyzu build --full` do. That slows the loops down, and says nothing about them.
pub fn seconds(limit: u64) -> Duration {
    let counts = std::env::var_os("LLVM_PROFILE_FILE").is_some();
    Duration::from_secs(if counts { 6 * limit } else { limit })
}
