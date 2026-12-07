//! Secrets v2: versions and rollback, kinds (`tls` checked at upload), generated values,
//! `content_secret`, delivery records and usage, expiry and rotation reminders.

mod common;

use axum::http::StatusCode;
use base64::{Engine, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use common::{admin_client, enroll_agent, signing_key, state};
use delbert_core::compile::Strategy;
use delbert_wire::{EffectivePolicy, Expect, Verifier};
use serde_json::{Value, json};
use sqlx::PgPool;

fn verify(token: &str) -> EffectivePolicy {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let mut v = Verifier::default();
    v.add_key("k1", &URL_SAFE_NO_PAD.encode(signing_key().verifying_key().to_bytes())).unwrap();
    v.verify(token, &Expect { tenant: "acme", agent: "web-1", now }, |_| None).unwrap()
}

/// A key, a leaf for www.example.com valid `days` and its CA, as one PEM bundle (and the CA alone).
fn tls_bundle(days: i64) -> (String, String) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(rcgen::DnType::CommonName, "Example CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["www.example.com".into()]).unwrap();
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(days);
    let leaf = params.signed_by(&key, &issuer).unwrap();
    (format!("{}{}{}", key.serialize_pem(), leaf.pem(), ca.pem()), ca.pem())
}

fn policy(name: &str, spec: &str, resources: &str) -> Value {
    json!({ "yaml": format!("apiVersion: delbert/v1\nkind: Policy\nmetadata: {{ name: {name}, tenant: acme }}\nspec:\n{spec}  resources:\n{resources}") })
}

async fn actions(pool: &PgPool, action: &str) -> Vec<(String, Value)> {
    sqlx::query_as("SELECT target, details FROM audit_events WHERE action = $1 ORDER BY seq").bind(action).fetch_all(pool).await.unwrap()
}

#[sqlx::test]
async fn versions_roll_back_and_only_the_newest_are_kept(pool: PgPool) {
    let admin = admin_client(state(pool.clone(), vec![Strategy::Error], None)).await;
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await;
    let agent = enroll_agent(&admin, "acme", "web-1").await;
    let base = "/v1/tenants/acme/secrets/db";

    // A new secret needs a value; metadata comes with it or later.
    assert_eq!(admin.call("PUT", base, Some(json!({ "description": "no value" }))).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let first = json!({ "value": "v1", "description": "database password", "labels": { "team": "db" }, "rotate_every_days": 90 });
    assert_eq!(admin.call("PUT", base, Some(first)).await.0, StatusCode::NO_CONTENT);
    for i in 2..=7 {
        assert_eq!(admin.call("PUT", base, Some(json!({ "value": format!("v{i}") }))).await.0, StatusCode::NO_CONTENT);
    }
    assert_eq!(admin.call("PUT", base, Some(json!({ "description": "the main database" }))).await.0, StatusCode::NO_CONTENT);
    let (_, detail) = admin.call("GET", base, None).await;
    assert_eq!((detail["current_version"].as_i64(), detail["versions"].as_i64(), detail["kind"].as_str()), (Some(7), Some(5), Some("opaque")), "{detail}");
    assert_eq!((detail["description"].as_str(), detail["labels"]["team"].as_str(), detail["rotate_every_days"].as_i64()), (Some("the main database"), Some("db"), Some(90)));
    let kept: Vec<i64> = detail["history"].as_array().unwrap().iter().map(|v| v["version"].as_i64().unwrap()).collect();
    assert_eq!(kept, [7, 6, 5, 4, 3]);
    assert!(!detail.to_string().contains("\"v7\""), "values are never returned");
    let pruned: Vec<Value> = actions(&pool, "secret.set").await.into_iter().map(|(_, d)| d["pruned"].clone()).collect();
    assert_eq!(pruned[5], json!([1]), "{pruned:?}");

    // Delivered: the current version; recorded once per version, not per issue.
    admin.call("POST", "/v1/tenants/acme/policies", Some(policy("app", "  secrets: [db]\n", "    - id: f\n      file: { path: /etc/f }\n"))).await;
    let open = |eff: &EffectivePolicy| String::from_utf8(age::decrypt(&agent.age, &STANDARD.decode(&eff.secrets["db"]).unwrap()).unwrap()).unwrap();
    let (_, issued) = admin.call("GET", "/v1/tenants/acme/agents/web-1/effective", None).await;
    assert_eq!(open(&verify(issued["token"].as_str().unwrap())), "v7");
    admin.call("GET", "/v1/tenants/acme/agents/web-1/effective", None).await;
    assert_eq!(actions(&pool, "secret.issued").await.len(), 1);

    // Rollback: secrets:rollback only; the old value goes out as a new policy version.
    admin.call("POST", "/v1/users", Some(json!({ "username": "olivia", "password": "a-long-enough-password", "assignments": [{ "role": "operator", "tenant": "acme" }] }))).await;
    let operator = admin.as_user("olivia", "a-long-enough-password").await;
    assert_eq!(operator.call("POST", &format!("{base}/rollback"), Some(json!({ "version": 4 }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(admin.call("POST", &format!("{base}/rollback"), Some(json!({ "version": 1 }))).await.0, StatusCode::NOT_FOUND, "pruned");
    assert_eq!(admin.call("POST", &format!("{base}/rollback"), Some(json!({ "version": 7 }))).await.0, StatusCode::CONFLICT);
    assert_eq!(admin.call("POST", &format!("{base}/rollback"), Some(json!({ "version": 4 }))).await.0, StatusCode::NO_CONTENT);
    let (_, again) = admin.call("GET", "/v1/tenants/acme/agents/web-1/effective", None).await;
    assert_eq!(again["version"].as_i64().unwrap(), issued["version"].as_i64().unwrap() + 1);
    assert_eq!(open(&verify(again["token"].as_str().unwrap())), "v4");
    // A new value after a rollback keeps the current one (4) among the kept versions.
    admin.call("PUT", base, Some(json!({ "value": "v8" }))).await;
    let (_, detail) = admin.call("GET", base, None).await;
    let kept: Vec<i64> = detail["history"].as_array().unwrap().iter().map(|v| v["version"].as_i64().unwrap()).collect();
    assert_eq!(kept, [8, 7, 6, 5, 4]);

    // Usage: the policy and the agent with the newest version it got.
    let (_, usage) = admin.call("GET", &format!("{base}/usage"), None).await;
    assert_eq!(usage["policies"], json!(["app"]));
    assert_eq!((usage["agents"][0]["agent"].as_str(), usage["agents"][0]["version"].as_i64()), (Some("web-1"), Some(4)), "{usage}");
    let (_, v) = admin.call("GET", "/v1/audit/verify", None).await;
    assert_eq!(v["first_bad"], Value::Null);
}

#[sqlx::test]
async fn tls_bundles_generated_passwords_and_secret_files(pool: PgPool) {
    let admin = admin_client(state(pool.clone(), vec![Strategy::Error], None)).await;
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await;
    let agent = enroll_agent(&admin, "acme", "web-1").await;

    // tls: checked at upload, the expiry and the leaf's facts derived.
    let (bundle, ca) = tls_bundle(10);
    let (s, body) = admin.call("PUT", "/v1/tenants/acme/secrets/web-tls", Some(json!({ "kind": "tls", "value": ca }))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/secrets/web-tls", Some(json!({ "kind": "tls", "value": bundle }))).await.0, StatusCode::NO_CONTENT);
    let (_, detail) = admin.call("GET", "/v1/tenants/acme/secrets/web-tls", None).await;
    assert_eq!(detail["history"][0]["meta"]["sans"], json!(["www.example.com"]));
    let days = (detail["expires_at"].as_i64().unwrap() - std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64) / 86_400;
    assert!((9..=10).contains(&days), "{detail}");
    // Another kind without a value is refused.
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/secrets/web-tls", Some(json!({ "kind": "opaque" }))).await.0, StatusCode::UNPROCESSABLE_ENTITY);

    // Generated: nobody sees it; it has the asked length.
    assert_eq!(admin.call("POST", "/v1/tenants/acme/secrets/api/generate", Some(json!({ "length": 40, "alphabet": "hex" }))).await.0, StatusCode::NO_CONTENT);
    assert_eq!(admin.call("POST", "/v1/tenants/acme/secrets/api/generate", Some(json!({ "length": 4 }))).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let (_, list) = admin.call("GET", "/v1/tenants/acme/secrets", None).await;
    let api = list.as_array().unwrap().iter().find(|s| s["name"] == "api").unwrap();
    assert_eq!(api["kind"], "password");

    // content_secret: the policy need not list the secret; the agent gets it.
    let files = "    - id: key\n      copy: { content_secret: web-tls, content_secret_field: key, dest: /etc/ssl/web.key, mode: \"0600\" }\n    - id: token\n      copy: { content_secret: api, dest: /etc/api.token }\n";
    assert_eq!(admin.call("POST", "/v1/tenants/acme/policies", Some(policy("files", "", files))).await.0, StatusCode::CREATED);
    let (_, issued) = admin.call("GET", "/v1/tenants/acme/agents/web-1/effective", None).await;
    let eff = verify(issued["token"].as_str().unwrap());
    let open = |n: &str| String::from_utf8(age::decrypt(&agent.age, &STANDARD.decode(&eff.secrets[n]).unwrap()).unwrap()).unwrap();
    assert!(open("web-tls").contains("PRIVATE KEY"));
    let token = open("api");
    assert!(token.len() == 40 && token.bytes().all(|b| b.is_ascii_hexdigit()), "{token}");
    assert!(!actions(&pool, "secret.set").await.iter().any(|(_, d)| d.to_string().contains(&token)), "never audited");

    // Reminders: expiry once per threshold (10 days: the 14-day one), rotation once per version.
    let thresholds = delbert_core::certinv::DEFAULT_ALERT_DAYS;
    admin.call("PUT", "/v1/tenants/acme/secrets/api", Some(json!({ "rotate_every_days": 30 }))).await;
    sqlx::query("UPDATE secret_versions SET created_at = now() - interval '31 days' WHERE name = 'api'").execute(&pool).await.unwrap();
    assert_eq!(delbert_core::secrets::alert_once(&pool, &thresholds).await.unwrap(), 2);
    assert_eq!(delbert_core::secrets::alert_once(&pool, &thresholds).await.unwrap(), 0);
    assert_eq!(actions(&pool, "secret.expiring").await[0].1["threshold_days"], 14);
    assert_eq!(actions(&pool, "secret.rotation_due").await[0].0, "api");
    let (_, list) = admin.call("GET", "/v1/tenants/acme/secrets", None).await;
    assert_eq!(list.as_array().unwrap().iter().find(|s| s["name"] == "api").unwrap()["rotation_due"], true);
    admin.call("POST", "/v1/tenants/acme/secrets/api/generate", Some(json!({}))).await;
    assert_eq!(delbert_core::secrets::alert_once(&pool, &thresholds).await.unwrap(), 0, "a new version is not due");
}
