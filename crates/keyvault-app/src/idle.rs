//! Idle detection for auto-lock: the time since the last keyboard, mouse button, wheel, IME or
//! touch input in the keyvault window. Merely moving the pointer across the window does not
//! count, nor does activity in other programs.

use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct IdleTracker {
    last: Instant,
}

impl IdleTracker {
    pub fn new(now: Instant) -> Self {
        Self { last: now }
    }

    /// The user did something.
    pub fn touch(&mut self, now: Instant) {
        self.last = now;
    }

    pub fn idle_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last)
    }

    /// Whether the user has been idle for at least `timeout`.
    pub fn due(&self, now: Instant, timeout: Duration) -> bool {
        self.idle_for(now) >= timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity_restarts_the_countdown() {
        let t0 = Instant::now();
        let five = Duration::from_secs(300);
        let mut idle = IdleTracker::new(t0);
        assert!(!idle.due(t0 + Duration::from_secs(299), five));
        assert!(idle.due(t0 + five, five));
        idle.touch(t0 + Duration::from_secs(200));
        assert!(!idle.due(t0 + five, five));
        assert!(idle.due(t0 + Duration::from_secs(500), five));
        // A clock reading before the last activity is not "idle".
        assert_eq!(idle.idle_for(t0), Duration::ZERO);
    }
}
