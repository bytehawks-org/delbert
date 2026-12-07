//! Certificate inventory from `tls_watch` reports: renewals, expiry alerts, filters, forgetting.

mod common;

use axum::http::StatusCode;
use common::{admin_client, enroll_agent, state};
use delbert_core::{certinv, compile::Strategy};
use serde_json::{Value, json};
use sqlx::PgPool;

const DAY: i64 = 86_400;

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn cert(path: &str, sha: char, days_left: i64) -> Value {
    json!({ "resource": "watch", "path": path, "sha256": sha.to_string().repeat(64), "serial": "0a", "subject": "CN=www.example.com",
            "issuer": "CN=Example CA", "sans": ["www.example.com", "example.com"], "not_before": now() - 30 * DAY, "not_after": now() + days_left * DAY + 3600 })
}

async fn actions(pool: &PgPool, action: &str) -> Vec<(String, Value)> {
    sqlx::query_as("SELECT target, details FROM audit_events WHERE action = $1 ORDER BY seq").bind(action).fetch_all(pool).await.unwrap()
}

#[sqlx::test]
async fn the_inventory_follows_reports_and_raises_each_alert_once(pool: PgPool) {
    let admin = admin_client(state(pool.clone(), vec![Strategy::Error], None)).await;
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await;
    enroll_agent(&admin, "acme", "web-1").await;

    // Three certificates: fine, close to expiry, and a file that cannot be read.
    let list = json!([cert("/etc/ssl/a.pem", 'a', 200), cert("/etc/ssl/b.pem", 'b', 10), { "resource": "watch", "path": "/etc/ssl/c.pem", "error": "missing" }]);
    certinv::store(&pool, "acme", "web-1", &list).await.unwrap();
    let (_, all) = admin.call("GET", "/v1/tenants/acme/certificates", None).await;
    let status = |all: &Value, path: &str| all.as_array().unwrap().iter().find(|c| c["path"] == path).map(|c| c["status"].as_str().unwrap().to_string());
    assert_eq!(all.as_array().unwrap().len(), 3, "{all}");
    assert_eq!(status(&all, "/etc/ssl/a.pem").as_deref(), Some("ok"));
    assert_eq!(status(&all, "/etc/ssl/b.pem").as_deref(), Some("expiring"));
    assert_eq!(status(&all, "/etc/ssl/c.pem").as_deref(), Some("error"));
    let b = all.as_array().unwrap().iter().find(|c| c["path"] == "/etc/ssl/b.pem").unwrap();
    assert_eq!((b["agent"].as_str(), b["days_left"].as_i64()), (Some("web-1"), Some(10)));

    // Filters.
    let (_, soon) = admin.call("GET", "/v1/tenants/acme/certificates?expiring_within_days=30", None).await;
    assert_eq!(soon.as_array().unwrap().len(), 1);
    let (_, named) = admin.call("GET", "/v1/tenants/acme/certificates?name=EXAMPLE.com", None).await;
    assert_eq!(named.as_array().unwrap().len(), 2);
    let (_, errors) = admin.call("GET", "/v1/tenants/acme/certificates?status=error", None).await;
    assert_eq!(errors.as_array().unwrap().len(), 1);
    assert_eq!(admin.call("GET", "/v1/tenants/acme/certificates?status=bogus", None).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let (_, overview) = admin.call("GET", "/v1/overview", None).await;
    assert_eq!(overview["certificates"], json!({ "total": 3, "expiring": 1, "expired": 0, "error": 1 }), "{overview}");

    // Alerts: b is within 14 days (not 7): one event, not repeated on the next round.
    let thresholds = certinv::DEFAULT_ALERT_DAYS;
    assert_eq!(certinv::alert_once(&pool, &thresholds).await.unwrap(), 1);
    assert_eq!(certinv::alert_once(&pool, &thresholds).await.unwrap(), 0);
    let raised = actions(&pool, "certificate.expiring").await;
    assert_eq!(raised.len(), 1);
    assert_eq!((raised[0].0.as_str(), raised[0].1["threshold_days"].as_i64()), ("web-1:/etc/ssl/b.pem", Some(14)));

    // Renewed by certbot: new hash at the same path, audited; its alert level starts again.
    // The unreadable file comes back; a missing read keeps the last certificate seen.
    let list = json!([cert("/etc/ssl/a.pem", 'a', 200), cert("/etc/ssl/b.pem", 'd', 90), cert("/etc/ssl/c.pem", 'c', 5)]);
    certinv::store(&pool, "acme", "web-1", &list).await.unwrap();
    let renewed = actions(&pool, "certificate.renewed").await;
    assert_eq!(renewed.len(), 1, "c had no certificate before: not a renewal");
    assert_eq!(renewed[0].1["previous_sha256"], "b".repeat(64));
    assert_eq!(certinv::alert_once(&pool, &thresholds).await.unwrap(), 1, "c within 7 days");
    let list = json!([cert("/etc/ssl/a.pem", 'a', 200), { "resource": "watch", "path": "/etc/ssl/b.pem", "error": "unreadable: permission denied" }]);
    certinv::store(&pool, "acme", "web-1", &list).await.unwrap();
    let (_, all) = admin.call("GET", "/v1/tenants/acme/certificates", None).await;
    assert_eq!(all.as_array().unwrap().len(), 2, "c left the policy: {all}");
    let b = all.as_array().unwrap().iter().find(|c| c["path"] == "/etc/ssl/b.pem").unwrap();
    assert_eq!((b["status"].as_str(), b["sha256"].as_str()), (Some("error"), Some("d".repeat(64).as_str())));

    // Forgetting an entry is audited; another tenant cannot see or forget it.
    let id = b["id"].as_i64().unwrap();
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "other" }))).await;
    assert_eq!(admin.call("DELETE", &format!("/v1/tenants/other/certificates/{id}"), None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(admin.call("DELETE", &format!("/v1/tenants/acme/certificates/{id}"), None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(actions(&pool, "certificate.forget").await.len(), 1);

    // Paging, newest id first.
    let (status, page, next) = admin.get_with_header("/v1/tenants/acme/certificates?limit=1", "x-next-after").await;
    assert_eq!((status, page.as_array().unwrap().len(), next), (StatusCode::OK, 1, None));

    // Deleting the agent takes its inventory with it.
    admin.call("DELETE", "/v1/tenants/acme/agents/web-1", None).await;
    assert_eq!(admin.call("GET", "/v1/tenants/acme/certificates", None).await.1, json!([]));
    let (_, verified) = admin.call("GET", "/v1/audit/verify", None).await;
    assert_eq!(verified["first_bad"], Value::Null, "{verified}");
}
