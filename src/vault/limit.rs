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

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::Limit;

    #[test]
    fn five_wrong_passwords_are_free_then_the_wait_doubles_to_ten_minutes() {
        let mut limit = Limit::default();
        let now = Instant::now();
        for _ in 0..4 {
            limit.wrong_password(now);
            assert!(limit.check(now).is_ok());
        }
        limit.wrong_password(now);
        assert_eq!(limit.check(now), Err(Duration::from_secs(30)));
        assert!(limit.check(now + Duration::from_secs(30)).is_ok());

        let mut waits = Vec::new();
        for _ in 0..6 {
            limit.wrong_password(now);
            waits.push(limit.check(now).unwrap_err().as_secs());
        }
        assert_eq!(waits, [60, 120, 240, 480, 600, 600]);

        limit.right_password();
        assert!(limit.check(now).is_ok());
    }
}
