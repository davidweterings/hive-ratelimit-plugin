//! Sliding window counters, kept in memory or in Redis.
//!
//! Both stores follow the same rules, which the property tests at the end of
//! this file check against a simple reference model.
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    sync::{
        Mutex, MutexGuard, PoisonError, TryLockError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use crate::schema::Rule;

/// A SHA-256 hash that identifies a caller or a bucket.
pub type Key = [u8; 32];

/// The number of slots per window.
///
/// Charges are grouped into slots of 1/64 of their window. This keeps the
/// state of a bucket small, however busy it is. A charge counts until its
/// slot ends plus one window. So a charge can expire up to one slot late,
/// but never early.
pub const SLOTS_PER_WINDOW: u64 = 64;

/// The start and expiry, in ms, of the slot that holds a charge made at `at`
/// ms with a window of `window` ms. The Lua scripts use the same formula.
pub fn slot(at: u64, window: u64) -> (u64, u64) {
    let size = (window / SLOTS_PER_WINDOW).max(1);
    let start = at / size * size;
    (start, start + size + window)
}

/// Units to charge to one bucket.
pub struct Charge<'a> {
    /// The bucket.
    pub key: Key,
    /// The rule that sets the bucket's limit and window.
    pub rule: &'a Rule,
    /// Units to add, at least 1.
    pub cost: u64,
}

/// Units to give back to one bucket. Owned, so that it can outlive the
/// request.
#[derive(Clone, Debug)]
pub struct Refund {
    pub key: Key,
    pub cost: u64,
    pub window: Duration,
}

/// Why a store rejected an operation. A rejected operation is not charged.
#[derive(Debug, PartialEq)]
pub enum Denial {
    /// The charge at this index would take its bucket over the limit.
    Exceeded(usize),
    /// The operation needs new buckets, but the caller already holds
    /// `max_caller_buckets`.
    CallerBuckets,
    /// The store can't decide, because memory is full or Redis failed.
    Unavailable,
}

/// Where and when an operation was charged, so that a refund can find the
/// right slots.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Receipt {
    /// Charged in memory at this time, in ms since the store started.
    Memory(u64),
    /// Charged in Redis at this server time, in ms since the Unix epoch.
    #[cfg(feature = "redis")]
    Redis(u64),
    /// Admitted without a charge, because Redis failed and
    /// `redis.on_error` is `allow`.
    Uncharged,
}

/// Where counters are kept.
pub enum Store {
    /// In this process only.
    Memory(Memory),
    /// In Redis, with a fallback for when Redis fails.
    #[cfg(feature = "redis")]
    Redis {
        redis: Box<crate::shared::Redis>,
        fallback: Fallback,
        breaker: Breaker,
    },
}

/// A circuit breaker for Redis.
///
/// After Redis fails, requests skip it for a pause and use the fallback at
/// once, instead of each waiting for the timeout. The pause starts at 250ms
/// and doubles while Redis keeps failing, up to 10s. A success resets it.
#[cfg(feature = "redis")]
pub struct Breaker {
    epoch: Instant,
    retry_at: std::sync::atomic::AtomicU64,
    pause: std::sync::atomic::AtomicU64,
}

#[cfg(feature = "redis")]
impl Default for Breaker {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            retry_at: Default::default(),
            pause: Default::default(),
        }
    }
}

#[cfg(feature = "redis")]
impl Breaker {
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Whether Redis should be skipped for now.
    fn is_open(&self) -> bool {
        self.now() < self.retry_at.load(Ordering::Relaxed)
    }

    /// Records a failure and starts or extends the pause. Returns `true` if
    /// Redis was healthy until now.
    fn trip(&self) -> bool {
        let pause = (self.pause.load(Ordering::Relaxed) * 2).clamp(250, 10_000);
        self.retry_at.store(self.now() + pause, Ordering::Relaxed);
        self.pause.swap(pause, Ordering::Relaxed) == 0
    }

    /// Records a success. Returns `true` if Redis was failing until now.
    fn reset(&self) -> bool {
        self.pause.load(Ordering::Relaxed) != 0 && self.pause.swap(0, Ordering::Relaxed) != 0
    }
}

/// What to do with protected operations while Redis fails. Set by
/// `redis.on_error`.
#[cfg(feature = "redis")]
pub enum Fallback {
    /// Reject them with HTTP 503.
    Deny,
    /// Admit them without a charge.
    Allow,
    /// Charge them in this process's memory.
    Local(Memory),
}

impl Store {
    /// Charges an operation if every bucket has room, or charges nothing.
    /// `charges` must not be empty, and must have one entry per bucket.
    pub async fn check(&self, caller: Key, charges: &[Charge<'_>]) -> Result<Receipt, Denial> {
        match self {
            Self::Memory(memory) => memory.check(caller, charges).map(Receipt::Memory),
            #[cfg(feature = "redis")]
            Self::Redis {
                redis,
                fallback,
                breaker,
            } => {
                if !breaker.is_open() {
                    let result = redis.check(caller, charges).await;
                    if !matches!(result, Err(Denial::Unavailable)) {
                        if breaker.reset() {
                            hive_router::tracing::info!("Redis rate limiting recovered");
                        }
                        return result.map(Receipt::Redis);
                    }
                    if breaker.trip() {
                        let action = match fallback {
                            Fallback::Deny => "rejecting protected operations",
                            Fallback::Allow => "admitting protected operations without limits",
                            Fallback::Local(_) => "limiting each Router separately in memory",
                        };
                        hive_router::tracing::warn!(action, "Redis rate limiting unavailable");
                    }
                }
                let (on_error, result) = match fallback {
                    Fallback::Deny => ("deny", Err(Denial::Unavailable)),
                    Fallback::Allow => ("allow", Ok(Receipt::Uncharged)),
                    Fallback::Local(memory) => {
                        ("local", memory.check(caller, charges).map(Receipt::Memory))
                    }
                };
                let on_error = hive_router::opentelemetry::KeyValue::new("on_error", on_error);
                redis.metrics.fallbacks.add(1, &[on_error]);
                result
            }
        }
    }

    /// The memory store in this process, if any, and its name for metrics.
    /// The name is `memory`, or `local_fallback` for `redis.on_error: local`.
    pub fn local_memory(&self) -> Option<(&'static str, &Memory)> {
        match self {
            Self::Memory(memory) => Some(("memory", memory)),
            #[cfg(feature = "redis")]
            Self::Redis {
                fallback: Fallback::Local(memory),
                ..
            } => Some(("local_fallback", memory)),
            #[cfg(feature = "redis")]
            Self::Redis { .. } => None,
        }
    }

    /// Whether Redis is answering. `None` if the store doesn't use Redis.
    #[cfg(feature = "redis")]
    pub fn redis_up(&self) -> Option<bool> {
        match self {
            Self::Memory(_) => None,
            Self::Redis { breaker, .. } => Some(breaker.pause.load(Ordering::Relaxed) == 0),
        }
    }

    /// Gives back units after execution. Memory refunds apply at once. Redis
    /// refunds run in the background, so they don't delay the response.
    pub fn refund(
        self: &std::sync::Arc<Self>,
        caller: Key,
        refunds: Vec<Refund>,
        receipt: Receipt,
    ) {
        if refunds.is_empty() {
            return;
        }
        match receipt {
            Receipt::Uncharged => {}
            Receipt::Memory(at) => {
                if let Some((_, memory)) = self.local_memory() {
                    memory.refund(caller, &refunds, at);
                }
            }
            #[cfg(feature = "redis")]
            Receipt::Redis(at) => {
                let Ok(runtime) = tokio::runtime::Handle::try_current() else {
                    hive_router::tracing::debug!("No async runtime for a rate limit refund");
                    return;
                };
                let store = self.clone();
                runtime.spawn(async move {
                    if let Self::Redis { redis, .. } = &*store {
                        redis.refund(caller, &refunds, at).await;
                    }
                });
            }
        }
    }
}

/// Buckets in this process, split into shards by caller.
///
/// All buckets of an operation belong to the same caller, so they live in
/// the same shard. Locking that one shard makes a check atomic and keeps the
/// per-caller count exact, without a global lock.
pub struct Memory {
    shards: Box<[Mutex<Shard>]>,
    /// Buckets that can still be created, out of `capacity`.
    free: AtomicUsize,
    capacity: usize,
    max_caller_buckets: usize,
    epoch: Instant,
    /// When memory was last reported full, in ms after `epoch` plus one.
    /// Zero means never.
    last_full_warning: AtomicU64,
}

#[derive(Default)]
struct Shard {
    buckets: HashMap<Key, Bucket>,
    /// The number of live buckets each caller holds.
    callers: HashMap<Key, usize>,
    /// Every bucket, ordered by when its newest slot expires and the bucket
    /// becomes empty.
    expiries: BTreeSet<(u64, Key)>,
}

struct Bucket {
    caller: Key,
    /// The sum of `cost` over all slots.
    total: u64,
    /// Oldest first.
    slots: VecDeque<Slot>,
}

struct Slot {
    start: u64,
    expiry: u64,
    cost: u64,
}

impl Bucket {
    /// When the newest slot expires and the bucket becomes empty.
    fn expiry(&self) -> u64 {
        self.slots.back().map_or(0, |s| s.expiry)
    }

    /// Removes slots that have expired by `now`.
    fn drop_expired(&mut self, now: u64) {
        while let Some(slot) = self.slots.front()
            && slot.expiry <= now
        {
            self.total -= slot.cost;
            self.slots.pop_front();
        }
    }
}

impl Shard {
    /// Removes buckets that are empty by `now` and returns their capacity.
    fn reclaim(&mut self, now: u64, free: &AtomicUsize) {
        while let Some(&(expiry, key)) = self.expiries.first()
            && expiry <= now
        {
            self.expiries.pop_first();
            self.remove_bucket(&key, free);
        }
    }

    fn remove_bucket(&mut self, key: &Key, free: &AtomicUsize) {
        let Some(bucket) = self.buckets.remove(key) else {
            return;
        };
        self.expiries.remove(&(bucket.expiry(), *key));
        if let Some(count) = self.callers.get_mut(&bucket.caller) {
            *count -= 1;
            if *count == 0 {
                self.callers.remove(&bucket.caller);
            }
        }
        free.fetch_add(1, Ordering::Relaxed);
    }
}

impl Memory {
    /// Creates a store with about four shards per CPU core, up to 256.
    pub fn new(max_buckets: usize, max_caller_buckets: usize) -> Self {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        Self::with_shards(
            (cores * 4).next_power_of_two().min(256),
            max_buckets,
            max_caller_buckets,
        )
    }

    /// Creates a store with a set number of shards.
    ///
    /// # Panics
    ///
    /// Panics if `shards` is not a power of two.
    pub fn with_shards(shards: usize, max_buckets: usize, max_caller_buckets: usize) -> Self {
        assert!(shards.is_power_of_two());
        Self {
            shards: (0..shards).map(|_| Mutex::default()).collect(),
            free: AtomicUsize::new(max_buckets),
            capacity: max_buckets,
            max_caller_buckets,
            epoch: Instant::now(),
            last_full_warning: AtomicU64::new(0),
        }
    }

    fn now(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Locks the caller's shard.
    // No code panics while holding a shard lock, so a poisoned lock still
    // guards consistent state.
    fn lock(&self, caller: Key) -> MutexGuard<'_, Shard> {
        let hash = u64::from_le_bytes(caller[..8].try_into().unwrap()) as usize;
        self.shards[hash & (self.shards.len() - 1)]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Charges an operation if every bucket has room, or charges nothing.
    /// Returns the time of the charge, for refunds.
    pub fn check(&self, caller: Key, charges: &[Charge<'_>]) -> Result<u64, Denial> {
        self.check_at(caller, charges, self.now())
    }

    /// Like [`Memory::check`], at a given time in ms since the store started.
    /// `charges` must have one entry per bucket.
    pub fn check_at(&self, caller: Key, charges: &[Charge<'_>], now: u64) -> Result<u64, Denial> {
        let mut guard = self.lock(caller);
        let shard = &mut *guard;
        shard.reclaim(now, &self.free);
        let mut fresh = 0;
        for (i, c) in charges.iter().enumerate() {
            // A bucket that still exists has an unexpired, nonzero slot.
            let total = shard.buckets.get_mut(&c.key).map_or(0, |b| {
                b.drop_expired(now);
                b.total
            });
            fresh += usize::from(total == 0);
            if total.saturating_add(c.cost) > c.rule.max {
                return Err(Denial::Exceeded(i));
            }
        }
        let live = shard.callers.get(&caller).copied().unwrap_or_default();
        if live + fresh > self.max_caller_buckets {
            return Err(Denial::CallerBuckets);
        }
        if fresh > 0 && !self.reserve(fresh, now) {
            self.warn_full(now);
            return Err(Denial::Unavailable);
        }
        for c in charges {
            let (start, expiry) = slot(now, c.rule.window.as_millis() as u64);
            let bucket = shard.buckets.entry(c.key).or_insert_with(|| {
                *shard.callers.entry(caller).or_default() += 1;
                Bucket {
                    caller,
                    total: 0,
                    slots: VecDeque::new(),
                }
            });
            let last = bucket.expiry();
            match bucket.slots.back_mut() {
                Some(slot) if slot.start == start => slot.cost += c.cost,
                _ => bucket.slots.push_back(Slot {
                    start,
                    expiry,
                    cost: c.cost,
                }),
            }
            bucket.total += c.cost;
            if last != expiry {
                shard.expiries.remove(&(last, c.key));
                shard.expiries.insert((expiry, c.key));
            }
        }
        Ok(now)
    }

    /// Takes capacity for `buckets` new buckets. Returns `false` if there
    /// isn't enough, even after reclaiming expired buckets.
    fn reserve(&self, buckets: usize, now: u64) -> bool {
        let take = || {
            let mut free = self.free.load(Ordering::Acquire);
            while let Some(left) = free.checked_sub(buckets) {
                match self.free.compare_exchange_weak(
                    free,
                    left,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return true,
                    Err(actual) => free = actual,
                }
            }
            false
        };
        if take() {
            return true;
        }
        // Other shards only reclaim expired buckets when they are used. Before
        // failing, reclaim the shards that aren't busy. The caller's own shard
        // was reclaimed already.
        self.reclaim_idle(now);
        take()
    }

    /// Reclaims expired buckets in every shard that isn't locked.
    fn reclaim_idle(&self, now: u64) {
        for shard in &self.shards {
            let mut shard = match shard.try_lock() {
                Ok(shard) => shard,
                Err(TryLockError::Poisoned(shard)) => shard.into_inner(),
                Err(TryLockError::WouldBlock) => continue,
            };
            shard.reclaim(now, &self.free);
        }
    }

    /// Logs that memory is full, at most every 10 seconds so that a full
    /// store doesn't flood the log.
    fn warn_full(&self, now: u64) {
        let last = self.last_full_warning.load(Ordering::Relaxed);
        if (last == 0 || now + 1 >= last + 10_000)
            && self
                .last_full_warning
                .compare_exchange(last, now + 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            hive_router::tracing::warn!(
                max_buckets = self.capacity,
                "Rate limit memory is full: operations that need a new bucket get 503 until buckets expire"
            );
        }
    }

    /// The number of live buckets, after reclaiming expired ones in shards
    /// that aren't locked.
    pub fn usage(&self) -> usize {
        self.usage_at(self.now())
    }

    fn usage_at(&self, now: u64) -> usize {
        self.reclaim_idle(now);
        self.capacity
            .saturating_sub(self.free.load(Ordering::Relaxed))
    }

    /// The most buckets the store can hold, from `max_buckets`.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Gives back units charged at `at`. A refund never takes more than its
    /// slot holds, and does nothing once the slot has expired.
    pub fn refund(&self, caller: Key, refunds: &[Refund], at: u64) {
        let mut guard = self.lock(caller);
        let shard = &mut *guard;
        for refund in refunds {
            let (start, _) = slot(at, refund.window.as_millis() as u64);
            let Some(bucket) = shard.buckets.get_mut(&refund.key) else {
                continue;
            };
            let Some(pos) = bucket.slots.iter().rposition(|s| s.start == start) else {
                continue;
            };
            let take = refund.cost.min(bucket.slots[pos].cost);
            bucket.slots[pos].cost -= take;
            bucket.total -= take;
            if bucket.total == 0 {
                shard.remove_bucket(&refund.key, &self.free);
            } else if bucket.slots[pos].cost == 0 {
                let last = bucket.expiry();
                bucket.slots.remove(pos);
                if bucket.expiry() != last {
                    shard.expiries.remove(&(last, refund.key));
                    shard.expiries.insert((bucket.expiry(), refund.key));
                }
            }
        }
    }

    #[cfg(test)]
    fn buckets(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap().buckets.len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::ChargeMode;
    use std::sync::Arc;

    const CALLER: Key = [0; 32];
    const OTHER: Key = [1; 32];

    // A 6.4s window has 100ms slots.
    pub fn rule(max: u64) -> Rule {
        Rule {
            coordinate: "Query.test".into(),
            max,
            window: Duration::from_millis(6400),
            message: String::new(),
            identities: vec![],
            weight: None,
            charge: ChargeMode::Always,
        }
    }

    fn charge(rule: &Rule, id: u8, cost: u64) -> Charge<'_> {
        Charge {
            key: [id; 32],
            rule,
            cost,
        }
    }

    fn refund(id: u8, cost: u64) -> Refund {
        Refund {
            key: [id; 32],
            cost,
            window: Duration::from_millis(6400),
        }
    }

    #[test]
    fn slots_expire_one_window_after_they_end() {
        let store = Memory::with_shards(1, 10, 10);
        let rule = rule(3);
        store.check_at(CALLER, &[charge(&rule, 1, 2)], 0).unwrap();
        store
            .check_at(CALLER, &[charge(&rule, 1, 1)], 3050)
            .unwrap();
        let deny = |at| store.check_at(CALLER, &[charge(&rule, 1, 1)], at);
        assert_eq!(deny(6499), Err(Denial::Exceeded(0)));
        // Rejections spend nothing and don't extend the window.
        assert_eq!(
            store.check_at(CALLER, &[charge(&rule, 1, 3)], 6500),
            Err(Denial::Exceeded(0))
        );
        store
            .check_at(CALLER, &[charge(&rule, 1, 2)], 6500)
            .unwrap();
        assert_eq!(deny(9499), Err(Denial::Exceeded(0)));
        deny(9500).unwrap();
    }

    #[test]
    fn a_busy_bucket_keeps_a_bounded_number_of_slots() {
        let store = Memory::with_shards(1, 10, 10);
        let rule = rule(u64::MAX);
        for at in 0..20_000 {
            store.check_at(CALLER, &[charge(&rule, 1, 1)], at).unwrap();
        }
        let shard = store.shards[0].lock().unwrap();
        let bucket = &shard.buckets[&[1; 32]];
        assert!(
            bucket.slots.len() as u64 <= SLOTS_PER_WINDOW + 1,
            "{}",
            bucket.slots.len()
        );
        assert_eq!(
            bucket.total,
            bucket.slots.iter().map(|s| s.cost).sum::<u64>()
        );
    }

    #[test]
    fn usage_counts_live_buckets_and_reclaims_expired_ones() {
        let store = Memory::with_shards(4, 10, 10);
        let rule = rule(5);
        store
            .check_at(CALLER, &[charge(&rule, 1, 1), charge(&rule, 2, 1)], 0)
            .unwrap();
        store.check_at(OTHER, &[charge(&rule, 3, 1)], 0).unwrap();
        assert_eq!((store.usage_at(0), store.capacity()), (3, 10));
        assert_eq!(store.usage_at(1_000_000), 0);
        assert_eq!(store.buckets(), 0);
    }

    #[test]
    fn caller_bucket_cap_only_limits_that_caller_and_frees_on_expiry() {
        let store = Memory::with_shards(1, 100, 2);
        let rule = rule(1);
        store
            .check_at(CALLER, &[charge(&rule, 1, 1), charge(&rule, 2, 1)], 0)
            .unwrap();
        assert_eq!(
            store.check_at(CALLER, &[charge(&rule, 3, 1)], 0),
            Err(Denial::CallerBuckets)
        );
        assert_eq!(
            store.check_at(CALLER, &[charge(&rule, 1, 1)], 0),
            Err(Denial::Exceeded(0))
        );
        store.check_at(OTHER, &[charge(&rule, 4, 1)], 0).unwrap();
        store
            .check_at(CALLER, &[charge(&rule, 3, 1)], 6500)
            .unwrap();
        let shard = store.shards[0].lock().unwrap();
        assert_eq!(shard.callers[&CALLER], 1);
        assert_eq!(shard.callers.len(), 1);
    }

    #[test]
    fn refunds_free_quota_buckets_and_capacity() {
        let store = Memory::with_shards(1, 2, 2);
        let rule = rule(3);
        store.check_at(CALLER, &[charge(&rule, 1, 2)], 0).unwrap();
        let at = store.check_at(CALLER, &[charge(&rule, 1, 1)], 250).unwrap();
        // A partial refund of the later slot.
        store.refund(CALLER, &[refund(1, 1)], at);
        store.check_at(CALLER, &[charge(&rule, 1, 1)], 300).unwrap();
        // Refunding more than was charged takes only what is there.
        store.refund(CALLER, &[refund(1, 9)], 0);
        store.refund(CALLER, &[refund(1, 9)], 300);
        assert_eq!(store.buckets(), 0);
        assert_eq!(store.free.load(Ordering::Relaxed), 2);
        // A refund after expiry, or for an unknown bucket, changes nothing.
        let at = store
            .check_at(CALLER, &[charge(&rule, 1, 3)], 1000)
            .unwrap();
        store.refund(CALLER, &[refund(2, 1)], at);
        assert_eq!(
            store.check_at(CALLER, &[charge(&rule, 1, 1)], 1000),
            Err(Denial::Exceeded(0))
        );
        store
            .check_at(CALLER, &[charge(&rule, 1, 3)], 7500)
            .unwrap();
        store.refund(CALLER, &[refund(1, 3)], at);
        assert_eq!(
            store.check_at(CALLER, &[charge(&rule, 1, 1)], 7500),
            Err(Denial::Exceeded(0))
        );
    }

    #[cfg(feature = "redis")]
    #[test]
    fn breaker_pauses_redis_and_backs_off() {
        let breaker = Breaker::default();
        let pause = || breaker.pause.load(Ordering::Relaxed);
        assert!(!breaker.is_open());
        // Only the first failure in a run is reported.
        assert!(breaker.trip());
        assert!(breaker.is_open());
        assert_eq!(pause(), 250);
        assert!(!breaker.trip());
        assert_eq!(pause(), 500);
        for _ in 0..10 {
            breaker.trip();
        }
        assert_eq!(pause(), 10_000);
        breaker.retry_at.store(0, Ordering::Relaxed);
        assert!(!breaker.is_open());
        assert!(breaker.reset());
        assert!(!breaker.reset());
        assert!(breaker.trip());
        assert_eq!(pause(), 250);
    }

    #[test]
    fn concurrent_callers_never_exceed_a_shared_bucket() {
        let store = Arc::new(Memory::with_shards(8, 1000, 1000));
        let rule = Arc::new(rule(500));
        let admitted: usize = (0..8)
            .map(|_| {
                let (store, rule) = (store.clone(), rule.clone());
                std::thread::spawn(move || {
                    (0..1000)
                        .filter(|_| store.check_at(CALLER, &[charge(&rule, 1, 1)], 0).is_ok())
                        .count()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .sum();
        assert_eq!(admitted, 500);
    }
}

/// A deliberately simple reference model of the window rules. Property tests
/// run generated sequences of operations through both stores and the model,
/// and expect the same decisions.
#[cfg(test)]
pub(crate) mod model {
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashSet;

    struct Entry {
        caller: u8,
        id: u8,
        start: u64,
        expiry: u64,
        cost: u64,
    }

    pub struct Model {
        entries: Vec<Entry>,
        pub window: u64,
        max_buckets: usize,
        max_caller_buckets: usize,
    }

    /// Charges `(bucket id, cost)` pairs for a caller, then maybe refunds
    /// them.
    #[derive(Debug, Clone)]
    pub struct Op {
        pub caller: u8,
        pub charges: Vec<(u8, u64)>,
        pub advance: u64,
        pub refund: u8,
    }

    pub fn ops(window: u64) -> impl Strategy<Value = Vec<Op>> {
        let charges = prop::collection::btree_map(0u8..5, 1u64..4, 1..4)
            .prop_map(|m| m.into_iter().collect::<Vec<_>>());
        let op = (0u8..3, charges, 0..window / 3, 0u8..3).prop_map(
            |(caller, charges, advance, refund)| Op {
                caller,
                charges,
                advance,
                refund,
            },
        );
        prop::collection::vec(op, 1..60)
    }

    /// Two rules, by bucket id, so limits differ between buckets.
    pub fn rules(window: u64) -> [Rule; 2] {
        let rule = |max| Rule {
            coordinate: "Query.model".into(),
            max,
            window: Duration::from_millis(window),
            message: String::new(),
            identities: vec![],
            weight: None,
            charge: crate::schema::ChargeMode::Errors,
        };
        [rule(3), rule(5)]
    }

    pub fn caller(caller: u8) -> Key {
        let mut key = [0; 32];
        key[0] = caller;
        key
    }

    pub fn bucket(caller: u8, id: u8) -> Key {
        let mut key = self::caller(caller);
        key[1] = id;
        key[2] = 1;
        key
    }

    impl Model {
        pub fn new(window: u64, max_buckets: usize, max_caller_buckets: usize) -> Self {
            Self {
                entries: vec![],
                window,
                max_buckets,
                max_caller_buckets,
            }
        }

        fn total(&self, caller: u8, id: u8) -> u64 {
            self.entries
                .iter()
                .filter(|e| (e.caller, e.id) == (caller, id))
                .map(|e| e.cost)
                .sum()
        }

        pub fn check(&mut self, op: &Op, rules: &[Rule; 2], now: u64) -> Result<(), Denial> {
            self.entries.retain(|e| e.expiry > now && e.cost > 0);
            for (i, &(id, cost)) in op.charges.iter().enumerate() {
                if self.total(op.caller, id) + cost > rules[id as usize % 2].max {
                    return Err(Denial::Exceeded(i));
                }
            }
            let live: HashSet<_> = self.entries.iter().map(|e| (e.caller, e.id)).collect();
            let fresh = op
                .charges
                .iter()
                .filter(|(id, _)| !live.contains(&(op.caller, *id)))
                .count();
            let mine = live.iter().filter(|(c, _)| *c == op.caller).count();
            if mine + fresh > self.max_caller_buckets {
                return Err(Denial::CallerBuckets);
            }
            if live.len() + fresh > self.max_buckets {
                return Err(Denial::Unavailable);
            }
            for &(id, cost) in &op.charges {
                let (start, expiry) = slot(now, self.window);
                self.entries.push(Entry {
                    caller: op.caller,
                    id,
                    start,
                    expiry,
                    cost,
                });
            }
            Ok(())
        }

        /// Refunds up to `cost` per bucket from the slot of `at`.
        pub fn refund(&mut self, op: &Op, at: u64, costs: &[u64]) {
            let (start, _) = slot(at, self.window);
            for (&(id, _), &cost) in op.charges.iter().zip(costs) {
                let mut left = cost;
                for e in self.entries.iter_mut() {
                    if (e.caller, e.id, e.start) == (op.caller, id, start) && left > 0 {
                        let take = left.min(e.cost);
                        e.cost -= take;
                        left -= take;
                    }
                }
            }
        }
    }

    /// The cost each charge refunds: none, half (rounded up) or all.
    pub fn refund_costs(op: &Op) -> Vec<u64> {
        op.charges
            .iter()
            .map(|&(_, cost)| match op.refund {
                0 => 0,
                1 => cost.div_ceil(2),
                _ => cost,
            })
            .collect()
    }

    pub fn charges<'r>(op: &Op, rules: &'r [Rule; 2]) -> Vec<Charge<'r>> {
        op.charges
            .iter()
            .map(|&(id, cost)| Charge {
                key: bucket(op.caller, id),
                rule: &rules[id as usize % 2],
                cost,
            })
            .collect()
    }

    pub fn refunds(op: &Op, window: u64) -> Vec<Refund> {
        op.charges
            .iter()
            .zip(refund_costs(op))
            .filter(|(_, cost)| *cost > 0)
            .map(|(&(id, _), cost)| Refund {
                key: bucket(op.caller, id),
                cost,
                window: Duration::from_millis(window),
            })
            .collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(300))]
        #[test]
        fn memory_matches_the_model(
            window in prop::sample::select(vec![64u64, 640, 6400]),
            shards in prop::sample::select(vec![1usize, 4]),
            ops in ops(6400),
        ) {
            let rules = rules(window);
            let memory = Memory::with_shards(shards, 6, 4);
            let mut model = Model::new(window, 6, 4);
            let mut now = 0;
            for op in &ops {
                now += op.advance % window.max(2);
                let got = memory.check_at(caller(op.caller), &charges(op, &rules), now);
                let expected = model.check(op, &rules, now);
                prop_assert_eq!(got.as_ref().err(), expected.as_ref().err(), "{:?} at {}", op, now);
                if let Ok(at) = got {
                    memory.refund(caller(op.caller), &refunds(op, window), at);
                    model.refund(op, at, &refund_costs(op));
                }
            }
        }
    }
}
