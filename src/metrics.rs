//! OpenTelemetry instruments. Hive Router installs its configured meter
//! provider globally before plugins start, so these export through the
//! Router's own `telemetry.metrics` exporters, OTLP or Prometheus.

use std::sync::Weak;

use hive_router::opentelemetry::{
    InstrumentationScope, KeyValue, global,
    metrics::{Counter, Meter, ObservableGauge},
};

use crate::store::Store;

/// What happened to a protected operation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Outcome {
    Admitted,
    Bypassed,
    /// HTTP 429: a bucket is full.
    Limited,
    /// HTTP 429: the caller holds too many live buckets.
    CallerBuckets,
    /// HTTP 400: the operation addresses too many distinct buckets.
    TooManyBuckets,
    /// HTTP 503: storage is unavailable or full.
    Unavailable,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Bypassed => "bypassed",
            Self::Limited => "limited",
            Self::CallerBuckets => "caller_buckets",
            Self::TooManyBuckets => "too_many_buckets",
            Self::Unavailable => "unavailable",
        }
    }
}

pub struct Metrics {
    decisions: Counter<u64>,
    refunds: Counter<u64>,
    #[cfg(feature = "redis")]
    pub redis: RedisMetrics,
}

#[cfg(feature = "redis")]
pub struct RedisMetrics {
    duration: hive_router::opentelemetry::metrics::Histogram<f64>,
    cached_denials: Counter<u64>,
    fallbacks: Counter<u64>,
}

impl Metrics {
    /// Instruments on the Router's global meter provider.
    pub fn global() -> Self {
        Self::new(&global::meter_with_scope(scope()))
    }

    /// Instruments that record nothing.
    #[cfg(feature = "redis")]
    pub fn disabled() -> Self {
        use hive_router::opentelemetry::metrics::{MeterProvider, noop::NoopMeterProvider};
        Self::new(&NoopMeterProvider::new().meter_with_scope(scope()))
    }

    pub fn new(meter: &Meter) -> Self {
        Self {
            decisions: meter
                .u64_counter("hive.rate_limit.decisions_total")
                .with_description("Protected operations by rate limit decision")
                .with_unit("{operation}")
                .build(),
            refunds: meter
                .u64_counter("hive.rate_limit.refunds_total")
                .with_description("Units given back after execution by charge: errors rules")
                .with_unit("{unit}")
                .build(),
            #[cfg(feature = "redis")]
            redis: RedisMetrics {
                // Hive Router only accepts histograms in s, By or {cost}.
                duration: meter
                    .f64_histogram("hive.rate_limit.redis.duration")
                    .with_description("Redis rate limit script calls")
                    .with_unit("s")
                    .build(),
                cached_denials: meter
                    .u64_counter("hive.rate_limit.redis.cached_denials_total")
                    .with_description("Operations rejected from the local cache of full buckets")
                    .with_unit("{operation}")
                    .build(),
                fallbacks: meter
                    .u64_counter("hive.rate_limit.redis.fallbacks_total")
                    .with_description("Operations decided by redis.on_error while Redis failed")
                    .with_unit("{operation}")
                    .build(),
            },
        }
    }

    /// Count a decision. `field` names the full rule's field, or `*` for the
    /// global rule, only for [`Outcome::Limited`]; fields come from the
    /// schema, which bounds the attribute's values.
    pub fn decision(&self, outcome: Outcome, field: Option<&str>) {
        let outcome = KeyValue::new("outcome", outcome.as_str());
        match field {
            Some(field) => self
                .decisions
                .add(1, &[outcome, KeyValue::new("field", field.to_string())]),
            None => self.decisions.add(1, &[outcome]),
        }
    }

    pub fn refunded(&self, units: u64) {
        if units > 0 {
            self.refunds.add(units, &[]);
        }
    }

    /// Gauges read from the store at each export. They hold the store weakly,
    /// so they report nothing once the plugin is gone.
    pub fn observe(meter: &Meter, store: Weak<Store>) -> Vec<ObservableGauge<u64>> {
        let usage = store.clone();
        let limit = store.clone();
        let gauges = vec![
            meter
                .u64_observable_gauge("hive.rate_limit.buckets.usage")
                .with_description(
                    "Live buckets held in memory, including expired ones not yet reclaimed",
                )
                .with_unit("{bucket}")
                .with_callback(move |gauge| {
                    if let Some((kind, memory)) =
                        usage.upgrade().as_deref().and_then(Store::memory_kind)
                    {
                        gauge.observe(memory.usage() as u64, &[KeyValue::new("store", kind)]);
                    }
                })
                .build(),
            meter
                .u64_observable_gauge("hive.rate_limit.buckets.limit")
                .with_description("Live buckets memory may hold, from max_buckets")
                .with_unit("{bucket}")
                .with_callback(move |gauge| {
                    if let Some((kind, memory)) =
                        limit.upgrade().as_deref().and_then(Store::memory_kind)
                    {
                        gauge.observe(memory.limit() as u64, &[KeyValue::new("store", kind)]);
                    }
                })
                .build(),
        ];
        #[cfg(feature = "redis")]
        let gauges = {
            let mut gauges = gauges;
            gauges.push(
                meter
                    .u64_observable_gauge("hive.rate_limit.redis.up")
                    .with_description("1 while Redis answers, 0 while redis.on_error decides")
                    .with_callback(move |gauge| {
                        if let Some(up) = store.upgrade().as_deref().and_then(Store::redis_up) {
                            gauge.observe(u64::from(up), &[]);
                        }
                    })
                    .build(),
            );
            gauges
        };
        #[cfg(not(feature = "redis"))]
        drop(store);
        gauges
    }
}

#[cfg(feature = "redis")]
impl RedisMetrics {
    /// `result` is `ok`, `error` or `timeout`; `script` is `check` or `refund`.
    pub fn call(&self, script: &'static str, result: &'static str, seconds: f64) {
        self.duration.record(
            seconds,
            &[
                KeyValue::new("script", script),
                KeyValue::new("result", result),
            ],
        );
    }

    pub fn cached_denial(&self) {
        self.cached_denials.add(1, &[]);
    }

    /// `on_error` is `deny`, `allow` or `local`.
    pub fn fallback(&self, on_error: &'static str) {
        self.fallbacks
            .add(1, &[KeyValue::new("on_error", on_error)]);
    }
}

pub fn scope() -> InstrumentationScope {
    InstrumentationScope::builder(env!("CARGO_PKG_NAME"))
        .with_version(env!("CARGO_PKG_VERSION"))
        .build()
}
