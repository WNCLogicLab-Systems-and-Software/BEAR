use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Runtime clock abstraction providing both monotonic and wall-clock time sources.
pub trait Clock: Send + Sync {
    /// Monotonic timestamp in seconds, immune to wall-clock adjustments.
    fn monotonic_nanos(&self) -> u64;

    /// Wall-clock timestamp in seconds since UNIX epoch, used for audit records.
    fn wall_time_secs(&self) -> u64;
}

/// Standard production clock backed by OS monotonic Instant and SystemTime.
pub struct SystemMonotonicClock {
    epoch: Instant,
}

impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }
}

impl SystemMonotonicClock {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Clock for SystemMonotonicClock {
    fn monotonic_nanos(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn wall_time_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Deterministic fake clock for testing authority expiration and monotonic deadlines.
#[derive(Clone, Debug)]
pub struct FakeClock {
    monotonic_nanos: Arc<AtomicU64>,
    wall_time_secs: Arc<AtomicU64>,
}

impl FakeClock {
    pub fn new(initial_mono_secs: u64, initial_wall_secs: u64) -> Self {
        Self {
            monotonic_nanos: Arc::new(AtomicU64::new(
                initial_mono_secs.saturating_mul(1_000_000_000),
            )),
            wall_time_secs: Arc::new(AtomicU64::new(initial_wall_secs)),
        }
    }

    pub fn advance_secs(&self, secs: u64) {
        self.monotonic_nanos
            .fetch_add(secs.saturating_mul(1_000_000_000), Ordering::SeqCst);
        self.wall_time_secs.fetch_add(secs, Ordering::SeqCst);
    }

    pub fn advance_monotonic_only(&self, secs: u64) {
        self.monotonic_nanos
            .fetch_add(secs.saturating_mul(1_000_000_000), Ordering::SeqCst);
    }

    pub fn set_wall_time(&self, wall_secs: u64) {
        self.wall_time_secs.store(wall_secs, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn monotonic_nanos(&self) -> u64 {
        self.monotonic_nanos.load(Ordering::SeqCst)
    }

    fn wall_time_secs(&self) -> u64 {
        self.wall_time_secs.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_clock_monotonic_and_wall_time_can_diverge() {
        let clock = FakeClock::new(100, 1_700_000_000);
        assert_eq!(clock.monotonic_nanos(), 100_000_000_000);
        assert_eq!(clock.wall_time_secs(), 1_700_000_000);

        // Wall time jumps backward (e.g. NTP sync)
        clock.set_wall_time(1_600_000_000);
        assert_eq!(clock.monotonic_nanos(), 100_000_000_000);
        assert_eq!(clock.wall_time_secs(), 1_600_000_000);

        // Monotonic time advances
        clock.advance_monotonic_only(30);
        assert_eq!(clock.monotonic_nanos(), 130_000_000_000);
        assert_eq!(clock.wall_time_secs(), 1_600_000_000);
    }
}
