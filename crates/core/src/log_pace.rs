//! Pacing for a counter log line written from the path that bumps the
//! counters, so an idle process logs nothing and needs no timer.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

/// How often the gates log their decision counters while they are busy.
pub const STATS_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Says when the next log line is due.
pub struct LogPace {
    last: Mutex<Option<Instant>>,
    every: Duration,
}

impl LogPace {
    /// A pace of one line per `every`.
    #[must_use]
    pub const fn every(every: Duration) -> Self {
        Self {
            last: Mutex::new(None),
            every,
        }
    }

    /// Whether a line is due: none has been yet, or the interval has passed
    /// since the last `true`. Of several concurrent callers at most one gets
    /// `true`.
    pub fn due(&self) -> bool {
        let Ok(mut last) = self.last.try_lock() else {
            return false;
        };
        let now = Instant::now();
        let due = last.is_none_or(|at| now.duration_since(at) >= self.every);

        if due {
            *last = Some(now);
        }

        due
    }
}
