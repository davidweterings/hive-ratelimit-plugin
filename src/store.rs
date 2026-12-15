use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    sync::{
        Mutex, MutexGuard, PoisonError, TryLockError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use crate::schema::Rule;

pub type Key = [u8; 32];

/// Charges are grouped into slots of 1/64 of their window, which bounds the
/// state per bucket however busy it is. A charge stays counted until the end
/// of its slot plus the window: expiry can be up to one slot late, never early.
pub const SLOTS: u64 = 64;

/// The start and expiry of the slot holding a charge made at `at` ms.
pub fn slot(at: u64, window: u64) -> (u64, u64) {
    let size = (window / SLOTS).max(1);
    let start = at / size * size;
    (start, start + size + window)
}

pub struct Charge<'a> {
    pub key: Key,
    pub rule: &'a Rule,
    pub cost: u64,
}

/// A charge to give back, owned so it can outlive the request.
#[derive(Clone, Debug)]
pub struct Refund {
    pub key: Key,
    pub cost: u64,
    pub window: Duration,
}

#[derive(Debug, PartialEq)]
pub enum Denial {
    Exceeded(usize),
    /// The caller already holds the maximum number of live buckets.
    CallerBuckets,
    Unavailable,
}

/// Where and when an operation was charged, so a refund finds its slots.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Receipt {
    Memory(u64),
    #[cfg(feature = "redis")]
    Redis(u64),
    /// Admitted without charging, while storage was unavailable.
    Uncharged,
}

pub enum Store {
    Memory(Memory),
    #[cfg(feature = "redis")]
    Redis {
        redis: Box<crate::shared::Redis>,
        fallback: Fallback,
        breaker: Breaker,
    },
}

/// Skips Redis for a pause after it fails, so requests take the fallback at
/// once instead of each waiting for the timeout. The pause doubles from
/// 250ms while Redis keeps failing, up to 10s, and resets on success.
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

    fn open(&self) -> bool {
        self.now() < self.retry_at.load(Ordering::Relaxed)
    }

    /// Returns true when Redis was healthy until now.
    fn trip(&self) -> bool {
        let pause = (self.pause.load(Ordering::Relaxed) * 2).clamp(250, 10_000);
        self.retry_at.store(self.now() + pause, Ordering::Relaxed);
        self.pause.swap(pause, Ordering::Relaxed) == 0
    }

    /// Returns true when Redis was failing until now.
    fn reset(&self) -> bool {
        self.pause.load(Ordering::Relaxed) != 0 && self.pause.swap(0, Ordering::Relaxed) != 0
    }
}

/// What to do while Redis is unreachable or times out.
#[cfg(feature = "redis")]
pub enum Fallback {
    Deny,
    Allow,
    Local(Memory),
}

impl Store {
    pub async fn check(&self, caller: Key, charges: &[Charge<'_>]) -> Result<Receipt, Denial> {
        if charges.is_empty() {
            return Ok(Receipt::Uncharged);
        }
        match self {
            Self::Memory(memory) => memory.check(caller, charges).map(Receipt::Memory),
            #[cfg(feature = "redis")]
            Self::Redis {
                redis,
                fallback,
                breaker,
            } => {
                if !breaker.open() {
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
                let metrics = &redis.metrics.redis;
                match fallback {
                    Fallback::Deny => {
                        metrics.fallback("deny");
                        Err(Denial::Unavailable)
                    }
                    Fallback::Allow => {
                        metrics.fallback("allow");
                        Ok(Receipt::Uncharged)
                    }
                    Fallback::Local(memory) => {
                        metrics.fallback("local");
                        memory.check(caller, charges).map(Receipt::Memory)
                    }
                }
            }
        }
    }

    fn memory(&self) -> Option<&Memory> {
        self.memory_kind().map(|(_, memory)| memory)
    }

    /// The buckets held in this process, named for metrics: `memory`, or
    /// `local_fallback` for `redis.on_error: local`.
    pub fn memory_kind(&self) -> Option<(&'static str, &Memory)> {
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

    /// Whether Redis is answering, or `None` without Redis.
    #[cfg(feature = "redis")]
    pub fn redis_up(&self) -> Option<bool> {
        match self {
            Self::Memory(_) => None,
            Self::Redis { breaker, .. } => Some(breaker.pause.load(Ordering::Relaxed) == 0),
        }
    }

    /// Give back charges after execution. Memory refunds apply at once; Redis
    /// refunds run in the background so the response isn't delayed.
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
                if let Some(memory) = self.memory() {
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

/// In-process buckets, split into shards by caller. Every bucket of an
/// operation belongs to its caller, so one shard lock makes a check atomic
/// and keeps the per-caller bound exact without a global lock.
pub struct Memory {
    shards: Box<[Mutex<Shard>]>,
    free: AtomicUsize,
    limit: usize,
    max_caller_buckets: usize,
    epoch: Instant,
    // When memory was last reported full, in ms after `epoch` plus one.
    warned: AtomicU64,
}

#[derive(Default)]
struct Shard {
    buckets: HashMap<Key, Bucket>,
    callers: HashMap<Key, usize>,
    // Each bucket by the expiry of its newest slot, when it empties.
    expiry: BTreeSet<(u64, Key)>,
}

struct Bucket {
    caller: Key,
    total: u64,
    slots: VecDeque<Slot>,
}

struct Slot {
    start: u64,
    expiry: u64,
    cost: u64,
}

impl Bucket {
    fn last(&self) -> u64 {
        self.slots.back().map_or(0, |s| s.expiry)
    }

    fn expire(&mut self, now: u64) {
        while let Some(slot) = self.slots.front()
            && slot.expiry <= now
        {
            self.total -= slot.cost;
            self.slots.pop_front();
        }
    }
}

impl Shard {
    fn reclaim(&mut self, now: u64, free: &AtomicUsize) {
        while let Some(&(expiry, key)) = self.expiry.first()
            && expiry <= now
        {
            self.expiry.pop_first();
            self.forget(&key, free);
        }
    }

    fn forget(&mut self, key: &Key, free: &AtomicUsize) {
        let Some(bucket) = self.buckets.remove(key) else {
            return;
        };
        self.expiry.remove(&(bucket.last(), *key));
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
    pub fn new(max_buckets: usize, max_caller_buckets: usize) -> Self {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        Self::with_shards(
            (cores * 4).next_power_of_two().min(256),
            max_buckets,
            max_caller_buckets,
        )
    }

    pub fn with_shards(shards: usize, max_buckets: usize, max_caller_buckets: usize) -> Self {
        assert!(shards.is_power_of_two());
        Self {
            shards: (0..shards).map(|_| Mutex::default()).collect(),
            free: AtomicUsize::new(max_buckets),
            limit: max_buckets,
            max_caller_buckets,
            epoch: Instant::now(),
            warned: AtomicU64::new(0),
        }
    }

    fn now(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    // A shard never panics while locked, so a poisoned lock still guards
    // consistent state.
    fn lock(&self, caller: Key) -> MutexGuard<'_, Shard> {
        let hash = u64::from_le_bytes(caller[..8].try_into().unwrap()) as usize;
        self.shards[hash & (self.shards.len() - 1)]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub fn check(&self, caller: Key, charges: &[Charge<'_>]) -> Result<u64, Denial> {
        self.check_at(caller, charges, self.now())
    }

    // Charges must already be aggregated by key.
    pub fn check_at(&self, caller: Key, charges: &[Charge<'_>], now: u64) -> Result<u64, Denial> {
        let mut guard = self.lock(caller);
        let shard = &mut *guard;
        shard.reclaim(now, &self.free);
        let mut fresh = 0;
        for (i, c) in charges.iter().enumerate() {
            // A bucket that still exists has an unexpired, nonzero slot.
            let total = shard.buckets.get_mut(&c.key).map_or(0, |b| {
                b.expire(now);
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
            let last = bucket.last();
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
                shard.expiry.remove(&(last, c.key));
                shard.expiry.insert((expiry, c.key));
            }
        }
        Ok(now)
    }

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
        // Other shards reclaim expired buckets lazily. Before failing, reclaim
        // those not busy; the caller's own shard is already clean.
        self.reclaim_idle(now);
        take()
    }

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

    // Logged at most every 10 seconds, so a full store doesn't flood the log.
    fn warn_full(&self, now: u64) {
        let last = self.warned.load(Ordering::Relaxed);
        if (last == 0 || now + 1 >= last + 10_000)
            && self
                .warned
                .compare_exchange(last, now + 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            hive_router::tracing::warn!(
                max_buckets = self.limit,
                "Rate limit memory is full: operations that need a new bucket get 503 until buckets expire"
            );
        }
    }

    /// Live buckets, after reclaiming expired ones in shards not in use.
    pub fn usage(&self) -> usize {
        self.usage_at(self.now())
    }

    fn usage_at(&self, now: u64) -> usize {
        self.reclaim_idle(now);
        self.limit.saturating_sub(self.free.load(Ordering::Relaxed))
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Give back charges made at `at`, if their slots haven't expired.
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
                shard.forget(&refund.key, &self.free);
            } else if bucket.slots[pos].cost == 0 {
                let last = bucket.last();
                bucket.slots.remove(pos);
                if bucket.last() != last {
                    shard.expiry.remove(&(last, refund.key));
                    shard.expiry.insert((bucket.last(), refund.key));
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
            bucket.slots.len() as u64 <= SLOTS + 1,
            "{}",
            bucket.slots.len()
        );
        assert_eq!(
            bucket.total,
            bucket.slots.iter().map(|s| s.cost).sum::<u64>()
        );
    }

    #[test]
    fn failed_batch_never_commits_a_partial_charge() {
        let store = Memory::with_shards(1, 2, 10);
        let rule = rule(1);
        store.check_at(CALLER, &[charge(&rule, 1, 1)], 0).unwrap();
        assert_eq!(
            store.check_at(CALLER, &[charge(&rule, 2, 1), charge(&rule, 1, 1)], 0),
            Err(Denial::Exceeded(1))
        );
        store.check_at(CALLER, &[charge(&rule, 2, 1)], 0).unwrap();
    }

    #[test]
    fn capacity_fails_closed_and_reclaims_other_shards() {
        let store = Memory::with_shards(4, 1, 10);
        let rule = rule(1_000_000);
        store
            .check_at(CALLER, &[charge(&rule, 1, 1_000_000)], 0)
            .unwrap();
        assert_eq!(
            store.check_at(OTHER, &[charge(&rule, 2, 1)], 0),
            Err(Denial::Unavailable)
        );
        assert_eq!(
            store.check_at(CALLER, &[charge(&rule, 1, 1)], 0),
            Err(Denial::Exceeded(0))
        );
        // The first bucket expired in another shard and is reclaimed on demand.
        store.check_at(OTHER, &[charge(&rule, 2, 1)], 6500).unwrap();
        assert_eq!(store.buckets(), 1);
    }

    #[test]
    fn usage_counts_live_buckets_and_reclaims_expired_ones() {
        let store = Memory::with_shards(4, 10, 10);
        let rule = rule(5);
        store
            .check_at(CALLER, &[charge(&rule, 1, 1), charge(&rule, 2, 1)], 0)
            .unwrap();
        store.check_at(OTHER, &[charge(&rule, 3, 1)], 0).unwrap();
        assert_eq!((store.usage_at(0), store.limit()), (3, 10));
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
        assert!(!breaker.open());
        // Only the first failure in a run is reported.
        assert!(breaker.trip());
        assert!(breaker.open());
        assert_eq!(pause(), 250);
        assert!(!breaker.trip());
        assert_eq!(pause(), 500);
        for _ in 0..10 {
            breaker.trip();
        }
        assert_eq!(pause(), 10_000);
        breaker.retry_at.store(0, Ordering::Relaxed);
        assert!(!breaker.open());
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

/// A deliberately naive reference for the slot rules, checked against both
/// stores with generated operation sequences.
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

    /// Charge `(bucket id, cost)` pairs for a caller, then maybe refund them.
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

        /// Refund up to `cost` per bucket from the slot of `at`.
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
