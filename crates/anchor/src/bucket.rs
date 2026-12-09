//! Token buckets of the anchor service (DDR-008 decisions 4, 5, 11, 15).
//!
//! A bucket holds at most `burst` tokens and gains `per_day` tokens a day,
//! by the TPM clock. Levels are kept in integer units: one token is
//! `DAY_MS` units and a bucket gains `per_day` units per millisecond, so a
//! level recomputed from the ledger is exactly the level the service had,
//! with no rounding to drift apart.
//!
//! The level is never stored. At start the service replays every spend the
//! ledger records, in ledger order, from a full bucket; a restart therefore
//! neither fills nor empties one. The TPM clock runs only while the TPM is
//! powered, so time switched off refills nothing. A clock reading lower
//! than a time already seen (the TPM can lose the last part of its clock in
//! a power loss without orderly shutdown) refills nothing either: such an
//! entry counts as made at the time already seen, which can only lower the
//! level.

pub const DAY_MS: u128 = 86_400_000;

/// Rate and size of one bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    pub per_day: u64,
    pub burst: u64,
}

/// The first table of DDR-008 decision 4: E = 500 000, L = 10 years.
pub const GATEWAY: Limit = Limit { per_day: 27, burst: 20 };
pub const SHARED: Limit = Limit { per_day: 89, burst: 20 };
pub const EPOCH: Limit = Limit { per_day: 6, burst: 3 };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bucket {
    limit: Limit,
    units: u128,
    /// The latest clock reading this bucket has seen.
    at: Option<u64>,
}

impl Bucket {
    /// A full bucket, as at the creation of the ledger.
    pub fn full(limit: Limit) -> Self {
        Bucket { limit, units: limit.burst as u128 * DAY_MS, at: None }
    }

    fn refilled(&self, now: u64) -> (u128, u64) {
        let cap = self.limit.burst as u128 * DAY_MS;
        match self.at {
            None => (self.units, now),
            Some(at) => {
                let dt = now.saturating_sub(at) as u128;
                ((self.units + dt * self.limit.per_day as u128).min(cap), now.max(at))
            }
        }
    }

    /// Whole tokens available at `now`.
    pub fn tokens(&self, now: u64) -> u64 {
        (self.refilled(now).0 / DAY_MS) as u64
    }

    /// Take one token at `now`; `false`, and nothing changed, if there is
    /// none.
    pub fn take(&mut self, now: u64) -> bool {
        let (units, at) = self.refilled(now);
        if units < DAY_MS {
            return false;
        }
        self.units = units - DAY_MS;
        self.at = Some(at);
        true
    }

    /// Replay one spend the ledger records. A spend is replayed even if the
    /// level says there was no token: the ledger is what happened, and a
    /// level below zero is clamped to zero.
    pub fn replay(&mut self, clock: u64) {
        let (units, at) = self.refilled(clock);
        self.units = units.saturating_sub(DAY_MS);
        self.at = Some(at);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 3_600_000;

    #[test]
    fn burst_then_rate() {
        let mut b = Bucket::full(SHARED);
        for _ in 0..20 {
            assert!(b.take(0));
        }
        assert!(!b.take(0));
        // 89 a day: one token every 86400/89 s, about 970.8 s
        assert!(!b.take(970_000));
        assert!(b.take(971_000));
        assert!(!b.take(971_000));
    }

    #[test]
    fn never_above_burst() {
        let mut b = Bucket::full(EPOCH);
        assert!(b.take(0));
        assert_eq!(b.tokens(1000 * 24 * HOUR), 3);
    }

    #[test]
    fn clock_going_back_refills_nothing() {
        let mut b = Bucket::full(EPOCH);
        for _ in 0..3 {
            assert!(b.take(10 * HOUR));
        }
        // the clock reads lower after a power loss: no tokens appear, however
        // far back it reads (a step back of 10 h is 2.5 tokens at 6 a day)
        assert_eq!(b.tokens(9 * HOUR), 0);
        assert_eq!(b.tokens(0), 0);
        assert!(!b.take(0));
        // and the time already seen is where refilling starts
        assert_eq!(b.tokens(14 * HOUR), 1);
    }

    #[test]
    fn replay_equals_live() {
        let mut live = Bucket::full(GATEWAY);
        let mut seen = Vec::new();
        let mut t = 0;
        for i in 0..200u64 {
            t += (i * 7919) % 3_000_000;
            if live.take(t) {
                seen.push(t);
            }
        }
        let mut again = Bucket::full(GATEWAY);
        for &c in &seen {
            again.replay(c);
        }
        assert_eq!(again, live);
    }
}
