//! The machine the binary runs on: architecture, cores, memory. No external crates, no shelling out.

use serde::Serialize;

/// What `aemu info` prints.
#[derive(Debug, Clone, Serialize)]
pub struct HostInfo {
    pub os: String,
    pub arch: String,
    pub cores: usize,
    pub memory_mb: u64,
    pub recommended_profile: String,
}

/// Total physical memory in MiB, from `/proc/meminfo` where it exists; 0 means "unknown".
pub fn memory_mb() -> u64 {
    memory_mb_from(&std::fs::read_to_string("/proc/meminfo").unwrap_or_default())
}

/// The parsing half of [`memory_mb`], so it is testable without the host's real numbers.
pub fn memory_mb_from(meminfo: &str) -> u64 {
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
            return kb / 1024;
        }
    }
    0
}

/// Logical CPUs. Falls back to 1, which only makes the recommendation more conservative, never wrong-looking.
pub fn cores() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
}

pub fn info() -> HostInfo {
    let memory_mb = memory_mb();
    let cores = cores();
    HostInfo {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cores,
        memory_mb,
        recommended_profile: crate::profile::recommend(memory_mb, cores).id().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meminfo_is_parsed_in_mib() {
        assert_eq!(4096, memory_mb_from("MemTotal:        4194304 kB\nMemFree: 100 kB\n"));
        assert_eq!(0, memory_mb_from("nothing useful\n"));
        assert_eq!(0, memory_mb_from(""));
    }

    #[test]
    fn host_info_is_always_producible() {
        let info = info();
        assert!(info.cores >= 1);
        assert!(!info.os.is_empty());
        assert!(!info.recommended_profile.is_empty());
    }
}
