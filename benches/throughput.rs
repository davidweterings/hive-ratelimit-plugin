//! Run with `cargo bench`. Compares the in-memory store under contention and
//! times a whole Router request that the plugin rejects before planning.
use std::{
    hint::black_box,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use hive_ratelimit_plugin::{RateLimitPlugin, bench};
use hive_router::{
    ExecutionRequest, PluginRegistry, Router, config::HiveRouterConfig, init_rustls_crypto_provider,
};

fn memory(c: &mut Criterion) {
    let mut group = c.benchmark_group("memory store");
    group.throughput(Throughput::Elements(1));
    let store = bench::Memory::new(u64::MAX, 1 << 20);
    group.bench_function("one busy bucket", |b| b.iter(|| store.check(1, 1)));
    let next = AtomicU64::new(0);
    group.bench_function("rotating callers", |b| {
        b.iter(|| store.check(next.fetch_add(1, Ordering::Relaxed) % 100_000, 1))
    });
    // Every thread charges its own callers, which the store shards apart.
    for threads in [1, 4, 8] {
        let store = Arc::new(bench::Memory::new(u64::MAX, 1 << 20));
        group.bench_function(format!("{threads} threads"), |b| {
            b.iter_custom(|iters| {
                let start = Instant::now();
                let workers: Vec<_> = (0..threads)
                    .map(|t| {
                        let store = store.clone();
                        thread::spawn(move || {
                            for i in 0..iters / threads {
                                black_box(store.check(t * 1_000 + i % 1_000, i % 4));
                            }
                        })
                    })
                    .collect();
                workers.into_iter().for_each(|w| w.join().unwrap());
                start.elapsed()
            })
        });
    }
    group.finish();
}

fn router(c: &mut Criterion) {
    init_rustls_crypto_provider();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let router = runtime.block_on(async {
        let config = HiveRouterConfig::parse_yaml(
            r#"
supergraph:
  source: file
  path: ./examples/supergraph.graphql
plugins:
  rate_limit:
    enabled: true
"#,
            false,
            false,
        )
        .unwrap();
        let router = Router::builder(config)
            .plugins(PluginRegistry::new().register::<RateLimitPlugin>())
            .build()
            .await
            .unwrap();
        while !router.is_ready() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        router
    });
    let mut group = c.benchmark_group("router");
    group.throughput(Throughput::Elements(1));
    // Two aliases cost 2 against a limit of 1, so no subgraph is needed.
    group.bench_function("rejected operation", |b| {
        b.iter(|| {
            runtime
                .block_on(router.execute(ExecutionRequest::new("{viewer{a:email b:email}}")))
                .unwrap()
        })
    });
    group.finish();
    runtime.block_on(router.shutdown());
}

criterion_group!(benches, memory, router);
criterion_main!(benches);
