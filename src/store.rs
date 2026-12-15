use std::{
    collections::{BTreeMap, HashMap},
    sync::Mutex,
    time::Instant,
};

use crate::schema::Rule;

pub type Key = [u8; 32];

pub struct Charge<'a> {
    pub key: Key,
    pub rule: &'a Rule,
    pub cost: u64,
}

#[derive(Debug, PartialEq)]
pub enum Denial {
    Exceeded(usize),
    Unavailable,
}

pub enum Store {
    Memory(Mutex<Memory>),
    #[cfg(feature = "redis")]
    Redis(Box<crate::shared::Redis>),
}

impl Store {
    pub async fn check(&self, _caller: Key, charges: &[Charge<'_>]) -> Result<(), Denial> {
        if charges.is_empty() {
            return Ok(());
        }
        match self {
            Self::Memory(state) => state
                .lock()
                .map_err(|_| Denial::Unavailable)?
                .check(charges, Instant::now()),
            #[cfg(feature = "redis")]
            Self::Redis(store) => store.check(_caller, charges).await,
        }
    }
}

// One expiry record per distinct bucket in an admitted operation, even for
// large arrays. A global expiry index also reclaims one-off identities.
pub struct Memory {
    totals: HashMap<Key, u64>,
    expiry: BTreeMap<Instant, Vec<(Key, u64)>>,
    remaining: usize,
}

impl Memory {
    pub fn new(max_events: usize) -> Self {
        Self {
            totals: HashMap::new(),
            expiry: BTreeMap::new(),
            remaining: max_events,
        }
    }

    // Charges must already be aggregated by key. Both passes run under one
    // lock so concurrent requests can't spend each other's remaining quota.
    fn check(&mut self, charges: &[Charge<'_>], now: Instant) -> Result<(), Denial> {
        while self
            .expiry
            .first_key_value()
            .is_some_and(|(expiry, _)| *expiry <= now)
        {
            for (key, cost) in self.expiry.pop_first().unwrap().1 {
                self.remaining += 1;
                let total = self.totals.get_mut(&key).unwrap();
                *total -= cost;
                if *total == 0 {
                    self.totals.remove(&key);
                }
            }
        }
        for (i, c) in charges.iter().enumerate() {
            let total = self.totals.get(&c.key).copied().unwrap_or_default();
            if total.saturating_add(c.cost) > c.rule.max {
                return Err(Denial::Exceeded(i));
            }
        }
        if charges.len() > self.remaining {
            return Err(Denial::Unavailable);
        }
        for c in charges {
            *self.totals.entry(c.key).or_default() += c.cost;
            self.expiry
                .entry(now + c.rule.window)
                .or_default()
                .push((c.key, c.cost));
            self.remaining -= 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn rule(max: u64) -> Rule {
        Rule {
            coordinate: "Query.test".into(),
            max,
            window: Duration::from_secs(10),
            message: String::new(),
            identities: vec![],
            weight: None,
        }
    }

    fn charge(rule: &Rule, id: u8, cost: u64) -> Charge<'_> {
        Charge {
            key: [id; 32],
            rule,
            cost,
        }
    }

    #[test]
    fn exact_sliding_boundary_and_rejections_do_not_extend_it() {
        let start = Instant::now();
        let mut store = Memory::new(4);
        let rule = rule(3);
        let at = |s| start + Duration::from_secs(s);
        store.check(&[charge(&rule, 1, 2)], at(0)).unwrap();
        store.check(&[charge(&rule, 1, 1)], at(5)).unwrap();
        assert_eq!(
            store.check(&[charge(&rule, 1, 1)], at(9)),
            Err(Denial::Exceeded(0))
        );
        assert_eq!(
            store.check(&[charge(&rule, 1, 3)], at(10)),
            Err(Denial::Exceeded(0))
        );
        store.check(&[charge(&rule, 1, 2)], at(10)).unwrap();
        store.check(&[charge(&rule, 1, 1)], at(15)).unwrap();
    }

    #[test]
    fn failed_batch_never_commits_a_partial_charge() {
        let mut store = Memory::new(2);
        let rule = rule(1);
        let now = Instant::now();
        store.check(&[charge(&rule, 1, 1)], now).unwrap();
        assert_eq!(
            store.check(&[charge(&rule, 2, 1), charge(&rule, 1, 1)], now),
            Err(Denial::Exceeded(1))
        );
        store.check(&[charge(&rule, 2, 1)], now).unwrap();
    }

    #[test]
    fn capacity_fails_closed_and_recovers_without_reusing_old_keys() {
        let mut store = Memory::new(1);
        let rule = rule(1_000_000);
        let start = Instant::now();
        store.check(&[charge(&rule, 1, 1_000_000)], start).unwrap();
        assert_eq!(
            store.check(&[charge(&rule, 2, 1)], start),
            Err(Denial::Unavailable)
        );
        assert_eq!(
            store.check(&[charge(&rule, 1, 1)], start),
            Err(Denial::Exceeded(0))
        );
        store
            .check(&[charge(&rule, 2, 1)], start + rule.window)
            .unwrap();
        assert_eq!(store.totals.len(), 1);
    }
}
