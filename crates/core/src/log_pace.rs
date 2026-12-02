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

    /// Whether a line is due: the interval has passed since the last `true`,
    /// or since the first call. Of several concurrent callers at most one
    /// gets `true`.
    pub fn due(&self) -> bool {
        let Ok(mut last) = self.last.try_lock() else {
            return false;
        };
        let now = Instant::now();
        let due = last.is_some_and(|at| now.duration_since(at) >= self.every);

        if due || last.is_none() {
            *last = Some(now);
        }

        due
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::LogPace;

    #[test]
    fn a_line_is_due_once_per_interval() {
        let pace = LogPace::every(Duration::from_millis(30));

        assert!(!pace.due(), "the first call starts the interval");
        assert!(!pace.due());
        std::thread::sleep(Duration::from_millis(40));
        assert!(pace.due());
        assert!(!pace.due(), "the line just written restarts the interval");
    }
}
