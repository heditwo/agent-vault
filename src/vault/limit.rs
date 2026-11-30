//! The limit on wrong master passwords. One limit for the whole vault, so every way to unlock
//! (the control socket, a paired desktop) counts against the same attempts.

use std::time::{Duration, Instant};

const FREE_ATTEMPTS: u32 = 5;
const FIRST_WAIT: Duration = Duration::from_secs(30);
const MAX_WAIT: Duration = Duration::from_secs(600);

#[derive(Default)]
pub struct Limit {
    wrong: u32,
    wait_until: Option<Instant>,
}

impl Limit {
    /// `Err` holds the time until the next attempt is allowed.
    pub fn check(&self, now: Instant) -> Result<(), Duration> {
        match self.wait_until {
            Some(until) if until > now => Err(until - now),
            _ => Ok(()),
        }
    }

    pub fn wrong_password(&mut self, now: Instant) {
        self.wrong += 1;
        if let Some(extra) = self.wrong.checked_sub(FREE_ATTEMPTS) {
            let wait = FIRST_WAIT.saturating_mul(2u32.saturating_pow(extra.min(16))).min(MAX_WAIT);
            self.wait_until = Some(now + wait);
        }
    }

    pub fn right_password(&mut self) {
        *self = Limit::default();
    }
}
