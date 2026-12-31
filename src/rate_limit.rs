//! In-memory per-token rate limiting using continuous-refill token buckets.
//!
//! Each configured token identity gets its own bucket. The bucket capacity is
//! the effective per-minute limit (the burst), and it refills continuously at
//! `limit / 60` tokens per second. State lives in process memory only, so it
//! resets on restart and is per replica.

use std::sync::Mutex;
use std::time::Instant;

/// Outcome of a rate-limit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// The request may proceed.
    Allowed,
    /// The request must be rejected with HTTP 429 and this `Retry-After`.
    Limited { retry_after_secs: u64 },
}

/// Per-identity token buckets plus one optional process-local bucket for
/// unauthenticated failures. `limits[index] == 0` disables limiting for that
/// identity and consumes no memory for a bucket.
pub struct RateLimiter {
    buckets: Vec<Option<Mutex<TokenBucket>>>,
    auth_failures: Option<Mutex<TokenBucket>>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("buckets", &self.buckets.len())
            .field("auth_failures_enabled", &self.auth_failures.is_some())
            .finish()
    }
}

impl RateLimiter {
    /// Build a limiter from effective per-minute limits, one entry per token
    /// identity (in token-set order). A limit of `0` disables limiting. The
    /// failed-auth throttle uses [`crate::auth::DEFAULT_AUTH_FAILURE_RATE_LIMIT_PER_MIN`].
    #[must_use]
    pub fn new(limits: &[u32]) -> Self {
        Self::with_auth_failure_limit(limits, crate::auth::DEFAULT_AUTH_FAILURE_RATE_LIMIT_PER_MIN)
    }

    /// Build a limiter with an explicit failed-auth throttle. `0` disables the
    /// failed-auth throttle.
    #[must_use]
    pub fn with_auth_failure_limit(limits: &[u32], auth_failure_limit_per_min: u32) -> Self {
        let now = Instant::now();
        let buckets = limits
            .iter()
            .map(|&limit| {
                if limit == 0 {
                    None
                } else {
                    Some(Mutex::new(TokenBucket::new(limit, now)))
                }
            })
            .collect();
        let auth_failures = if auth_failure_limit_per_min == 0 {
            None
        } else {
            Some(Mutex::new(TokenBucket::new(
                auth_failure_limit_per_min,
                now,
            )))
        };
        Self {
            buckets,
            auth_failures,
        }
    }

    /// Check and, if allowed, consume one token for `index`.
    #[must_use]
    pub fn check(&self, index: usize) -> RateLimitDecision {
        self.check_at(index, Instant::now())
    }

    fn check_at(&self, index: usize, now: Instant) -> RateLimitDecision {
        let Some(Some(bucket)) = self.buckets.get(index) else {
            return RateLimitDecision::Allowed;
        };
        let mut bucket = bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        bucket.try_acquire(now)
    }

    /// Check and, if allowed, consume one token from the dedicated
    /// unauthenticated-failure bucket. This bucket is independent of every
    /// token identity bucket.
    #[must_use]
    pub fn check_auth_failure(&self) -> RateLimitDecision {
        self.check_auth_failure_at(Instant::now())
    }

    fn check_auth_failure_at(&self, now: Instant) -> RateLimitDecision {
        let Some(bucket) = &self.auth_failures else {
            return RateLimitDecision::Allowed;
        };
        let mut bucket = bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        bucket.try_acquire(now)
    }
}

struct TokenBucket {
    limit: u32,
    tokens: f64,
    last_refill: Instant,
}

impl std::fmt::Debug for TokenBucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenBucket")
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl TokenBucket {
    fn new(limit: u32, now: Instant) -> Self {
        Self {
            limit,
            tokens: f64::from(limit),
            last_refill: now,
        }
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn try_acquire(&mut self, now: Instant) -> RateLimitDecision {
        let capacity = f64::from(self.limit);
        let rate_per_second = capacity / 60.0;
        let elapsed_seconds = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed_seconds * rate_per_second).min(capacity);
        self.last_refill = now;

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return RateLimitDecision::Allowed;
        }

        let wait_seconds = ((1.0 - self.tokens) / rate_per_second).ceil();
        let retry_after_secs = if wait_seconds.is_finite() && wait_seconds >= 1.0 {
            wait_seconds as u64
        } else {
            1
        };
        RateLimitDecision::Limited { retry_after_secs }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn at(base: Instant, millis: u64) -> Instant {
        base + Duration::from_millis(millis)
    }

    #[test]
    fn disabled_limit_allows_everything() {
        let limiter = RateLimiter::new(&[0, 0]);
        for _ in 0..100 {
            assert_eq!(limiter.check(0), RateLimitDecision::Allowed);
            assert_eq!(limiter.check(1), RateLimitDecision::Allowed);
        }
        // Out-of-range indexes also never block internally.
        assert_eq!(
            limiter.check_at(99, Instant::now()),
            RateLimitDecision::Allowed
        );
    }

    #[test]
    fn burst_then_limit_with_retry_after() {
        let base = Instant::now();
        let limiter = RateLimiter::new(&[60]);
        // Capacity 60 = one token per second refill. Same instant: exhaust burst.
        for _ in 0..60 {
            assert_eq!(limiter.check_at(0, base), RateLimitDecision::Allowed);
        }
        assert_eq!(
            limiter.check_at(0, base),
            RateLimitDecision::Limited {
                retry_after_secs: 1
            }
        );
        // Half a second later: only 0.5 tokens refilled, still limited.
        assert_eq!(
            limiter.check_at(0, at(base, 500)),
            RateLimitDecision::Limited {
                retry_after_secs: 1
            }
        );
        // A full second after the burst, one token is available.
        assert_eq!(
            limiter.check_at(0, at(base, 1_000)),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_at(0, at(base, 1_000)),
            RateLimitDecision::Limited {
                retry_after_secs: 1
            }
        );
    }

    #[test]
    fn continuous_refill_fractional_tokens_accumulate() {
        let base = Instant::now();
        // Limit 30/min = 0.5 tokens per second.
        let limiter = RateLimiter::new(&[30]);
        for _ in 0..30 {
            assert_eq!(limiter.check_at(0, base), RateLimitDecision::Allowed);
        }
        let decision = limiter.check_at(0, base);
        assert_eq!(
            decision,
            RateLimitDecision::Limited {
                retry_after_secs: 2
            }
        );
        // At 1 second: 0.5 tokens, still limited with 1 second remaining.
        assert_eq!(
            limiter.check_at(0, at(base, 1_000)),
            RateLimitDecision::Limited {
                retry_after_secs: 1
            }
        );
        // At 2 seconds: a full token has accumulated.
        assert_eq!(
            limiter.check_at(0, at(base, 2_000)),
            RateLimitDecision::Allowed
        );
    }

    #[test]
    fn single_request_per_minute_retry_after_is_bounded() {
        let base = Instant::now();
        let limiter = RateLimiter::new(&[1]);
        assert_eq!(limiter.check_at(0, base), RateLimitDecision::Allowed);
        assert_eq!(
            limiter.check_at(0, base),
            RateLimitDecision::Limited {
                retry_after_secs: 60
            }
        );
        assert_eq!(
            limiter.check_at(0, at(base, 59_500)),
            RateLimitDecision::Limited {
                retry_after_secs: 1
            }
        );
        assert_eq!(
            limiter.check_at(0, at(base, 60_000)),
            RateLimitDecision::Allowed
        );
    }

    #[test]
    fn refill_is_capped_at_burst_capacity() {
        let base = Instant::now();
        let limiter = RateLimiter::new(&[5]);
        for _ in 0..5 {
            assert_eq!(limiter.check_at(0, base), RateLimitDecision::Allowed);
        }
        // Wait a very long time: bucket refills to capacity, not beyond.
        let later = at(base, 24 * 60 * 60 * 1_000);
        for _ in 0..5 {
            assert_eq!(limiter.check_at(0, later), RateLimitDecision::Allowed);
        }
        assert!(matches!(
            limiter.check_at(0, later),
            RateLimitDecision::Limited { .. }
        ));
    }

    #[test]
    fn auth_failure_bucket_is_independent_and_can_be_disabled() {
        let base = Instant::now();
        let limiter = RateLimiter::with_auth_failure_limit(&[1], 2);
        for _ in 0..2 {
            assert_eq!(
                limiter.check_auth_failure_at(base),
                RateLimitDecision::Allowed
            );
        }
        assert_eq!(
            limiter.check_auth_failure_at(base),
            RateLimitDecision::Limited {
                retry_after_secs: 30
            }
        );
        // Token bucket is unaffected by the exhausted failure bucket.
        assert_eq!(limiter.check_at(0, base), RateLimitDecision::Allowed);

        let disabled = RateLimiter::with_auth_failure_limit(&[0], 0);
        for _ in 0..100 {
            assert_eq!(
                disabled.check_auth_failure_at(base),
                RateLimitDecision::Allowed
            );
        }
    }

    #[test]
    fn buckets_are_independent() {
        let base = Instant::now();
        let limiter = RateLimiter::new(&[1, 2, 0]);
        assert_eq!(limiter.check_at(0, base), RateLimitDecision::Allowed);
        assert!(matches!(
            limiter.check_at(0, base),
            RateLimitDecision::Limited { .. }
        ));
        // Index 1 has its own bucket with capacity 2.
        assert_eq!(limiter.check_at(1, base), RateLimitDecision::Allowed);
        assert_eq!(limiter.check_at(1, base), RateLimitDecision::Allowed);
        assert!(matches!(
            limiter.check_at(1, base),
            RateLimitDecision::Limited { .. }
        ));
        // Index 2 is disabled.
        for _ in 0..10 {
            assert_eq!(limiter.check_at(2, base), RateLimitDecision::Allowed);
        }
    }
}
