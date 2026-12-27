//! What a change to the configuration files does to a network that exists.

mod common;

use sqlx::PgPool;
use wsl_control::services::gitops::GitOpsService;
use wsl_control::state::AppState;

type Row = (String, Vec<String>, Vec<String>);

/// Apply `network` as the only network file, and return what is then stored.
async fn apply(pool: &PgPool, network: &str) -> Row {
    let dir = std::env::temp_dir().join(format!("wsl-gitops-{}", uuid::Uuid::new_v4()));
    for sub in ["networks", "policies"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join("networks/office.yaml"), network).unwrap();
    let state = AppState::with_pool(common::test_config(), pool.clone());
    let applied = GitOpsService::new(state)
        .apply_directory(dir.to_str().unwrap(), None)
        .await;
    std::fs::remove_dir_all(&dir).unwrap();
    applied.unwrap();
    sqlx::query_as(
        "SELECT cidr::text, dns_servers, dns_domains FROM networks WHERE name = 'office'",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

fn row(cidr: &str, servers: &[&str], domains: &[&str]) -> Row {
    let own = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
    (cidr.into(), own(servers), own(domains))
}

#[sqlx::test(migrations = "../../migrations")]
async fn dns_follows_the_file(pool: PgPool) {
    let base = "name: office\ncidr: 10.90.0.0/24\n";
    let first = format!("{base}dns: {{servers: [10.90.0.53], domains: [old.example.com]}}\n");
    let old = row("10.90.0.0/24", &["10.90.0.53"], &["old.example.com"]);
    assert_eq!(apply(&pool, &first).await, old);

    let second =
        format!("{base}dns: {{servers: [10.91.0.10, 10.91.0.11], domains: [new.example.com]}}\n");
    let new = row(
        "10.90.0.0/24",
        &["10.91.0.10", "10.91.0.11"],
        &["new.example.com"],
    );
    assert_eq!(apply(&pool, &second).await, new);

    // Nothing said about DNS is not a request to remove it; an empty list is.
    assert_eq!(apply(&pool, base).await, new);
    let none = format!("{base}dns: {{servers: [], domains: []}}\n");
    assert_eq!(apply(&pool, &none).await, row("10.90.0.0/24", &[], &[]));
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_network_in_use_keeps_its_address_range(pool: PgPool) {
    apply(&pool, "name: office\ncidr: 10.90.0.0/24\n").await;
    let after = apply(
        &pool,
        "name: office\ncidr: 10.95.0.0/24\ndns: {servers: [10.90.0.53]}\n",
    )
    .await;
    assert_eq!(after, row("10.90.0.0/24", &["10.90.0.53"], &[]));
}
