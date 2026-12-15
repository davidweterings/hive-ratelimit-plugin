//! Exercise Hive's real plugin registry, schema loading and analysis without
//! needing a subgraph. These operations exceed the quota on their own.
use hive_ratelimit_plugin::RateLimitPlugin;
use hive_router::{
    ExecutionRequest, PluginRegistry, Router, config::HiveRouterConfig, http::StatusCode,
    init_rustls_crypto_provider, sonic_rs::json,
};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_limit_operations_stop_before_execution() {
    init_rustls_crypto_provider();
    let config = HiveRouterConfig::parse_yaml(
        r#"
supergraph:
  source: file
  path: ./examples/supergraph.graphql
plugins:
  rate_limit:
    enabled: true
    config:
      require_rules: true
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

    tokio::time::timeout(Duration::from_secs(10), async {
        while !router.is_ready() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Router never loaded the composed supergraph");

    let requests = [
        (
            ExecutionRequest::new("{ a:search b:search c:search }"),
            "Query.search",
        ),
        (
            ExecutionRequest::new(r#"{ a:product(id:1){id} b:product(id:"1"){id} }"#),
            "Query.product",
        ),
        (
            ExecutionRequest::new("mutation($items:[String!]!) { submit(items:$items) }")
                .variable("items", json!(["a", "b", "c", "d"])),
            "Mutation.submit",
        ),
        (
            ExecutionRequest::new("{viewer{a:email b:email}}"),
            "Viewer.email",
        ),
    ];
    for (request, coordinate) in requests {
        let response = router.execute(request).await.unwrap();
        assert_eq!(
            response.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{:?}",
            response.body
        );
        let body: serde_json::Value = response.json().unwrap();
        assert_eq!(body["errors"][0]["extensions"]["code"], "RATE_LIMITED");
        assert_eq!(body["errors"][0]["extensions"]["field"], coordinate);
    }
    router.shutdown().await;
}
