//! Conflict resolution end to end (docs/POLICY.md "Conflicts"): the tenant's chain, `specificity`,
//! policy and resource settings, resolution records with approval, and the impact preview.

mod common;

use axum::http::StatusCode as S;
use common::{Client, admin_client, state};
use delbert_core::compile::Strategy;
use serde_json::{Value, json};
use sqlx::PgPool;

const PASSWORD: &str = "a-long-enough-password";

/// A policy that writes /etc/motd with `body`, with extra spec lines (target, priority, conflict).
fn motd(name: &str, spec: &str, body: &str) -> Value {
    json!({ "yaml": format!("apiVersion: delbert/v1\nkind: Policy\nmetadata: {{ name: {name}, tenant: acme }}\nspec:\n{spec}  resources:\n    - id: motd\n      copy: {{ content: \"{body}\\n\", dest: /etc/motd }}\n") })
}

/// The motd content and the conflicts of agent-1's effective policy.
async fn effective(c: &Client) -> (Option<String>, Value) {
    let (s, b) = c.call("GET", "/v1/tenants/acme/agents/agent-1/effective", None).await;
    assert_eq!(s, S::OK, "{b}");
    let payload = b["token"].as_str().unwrap().split('.').nth(1).unwrap().to_owned();
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    let v: Value = serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap();
    let content = v["resources"].as_array().and_then(|r| r.first()).and_then(|r| r["copy"]["content"].as_str().map(str::to_owned));
    assert!(v["resources"].as_array().unwrap().iter().all(|r| r.get("conflict").is_none()), "conflict settings never reach the agent");
    (content, b["conflicts"].clone())
}

#[sqlx::test]
async fn chains_specificity_overrides_records_and_impact(pool: PgPool) {
    let admin = admin_client(state(pool, vec![Strategy::Error], None)).await;
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await;
    admin.call("POST", "/v1/tenants/acme/agents", Some(json!({ "name": "agent-1", "groups": ["web"] }))).await;
    admin.call("POST", "/v1/tenants/acme/agents", Some(json!({ "name": "agent-2", "groups": ["web"] }))).await;

    // Default `error`: two policies on one file, neither applied.
    assert_eq!(admin.call("POST", "/v1/tenants/acme/policies", Some(motd("base", "", "base"))).await.0, S::CREATED);
    // The preview shows what a second policy would break, on which agents, before it is saved.
    let (s, check) = admin.call("POST", "/v1/tenants/acme/policies/validate", Some(motd("web", "  target: { groups: [web] }\n", "web"))).await;
    assert_eq!(s, S::OK, "{check}");
    let impacted: Vec<&str> = check["impact"].as_array().unwrap().iter().map(|i| i["agent"].as_str().unwrap()).collect();
    assert_eq!(impacted, ["agent-1", "agent-2"]);
    assert_eq!(check["impact"][0]["added"][0]["resolution"], "error: neither applied");
    assert_eq!(check["impact_truncated"], false);
    admin.call("POST", "/v1/tenants/acme/policies", Some(motd("web", "  target: { groups: [web] }\n", "web"))).await;
    let (content, conflicts) = effective(&admin).await;
    assert_eq!((content, conflicts[0]["resolution"].clone()), (None, json!("error: neither applied")));

    // The tenant's chain: the group policy is more specific than the tenant-wide one.
    let (s, cfg) = admin.call("PUT", "/v1/tenants/acme/settings", Some(json!({ "approval_required": false, "conflict_strategy": ["merge"] }))).await;
    assert_eq!(s, S::UNPROCESSABLE_ENTITY, "{cfg}");
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/settings", Some(json!({ "approval_required": false, "conflict_strategy": ["specificity", "error"] }))).await.0, S::NO_CONTENT);
    let (_, cfg) = admin.call("GET", "/v1/tenants/acme/settings", None).await;
    assert_eq!((cfg["conflict_strategy"].clone(), cfg["default_conflict_strategy"].clone()), (json!(["specificity", "error"]), json!(["error"])));
    // A PUT without the field leaves the chain alone.
    admin.call("PUT", "/v1/tenants/acme/settings", Some(json!({ "approval_required": false }))).await;
    let (content, conflicts) = effective(&admin).await;
    assert_eq!((content.as_deref(), conflicts[0]["resolution"].clone()), (Some("web\n"), json!("specificity: kept web/motd")));

    // A policy for the host itself is more specific still.
    admin.call("POST", "/v1/tenants/acme/policies", Some(motd("host", "  target: { agents: [agent-1] }\n", "host"))).await;
    assert_eq!(effective(&admin).await.0.as_deref(), Some("host\n"));

    // A resource setting outranks the tenant's chain: `base` asks for priority and is higher.
    let yaml = "apiVersion: delbert/v1\nkind: Policy\nmetadata: { name: base, tenant: acme }\nspec:\n  priority: 10\n  resources:\n    - id: motd\n      conflict: { strategy: [priority] }\n      copy: { content: \"base\\n\", dest: /etc/motd }\n";
    admin.call("POST", "/v1/tenants/acme/policies", Some(json!({ "yaml": yaml }))).await;
    let (content, conflicts) = effective(&admin).await;
    assert_eq!(content.as_deref(), Some("base\n"), "{conflicts}");

    // A resolution record decides first; with approval required it waits for a second person.
    admin.call("PUT", "/v1/tenants/acme/settings", Some(json!({ "approval_required": true }))).await;
    admin.call("POST", "/v1/users", Some(json!({ "username": "ann", "password": PASSWORD, "assignments": [{ "role": "approver", "tenant": "acme" }] }))).await;
    let ann = admin.as_user("ann", PASSWORD).await;
    let record = json!({ "what": "path '/etc/motd'", "scope": "group", "target": "web", "winner": "web", "reason": "web owns the banner (CHG-42)" });
    assert_eq!(admin.call("POST", "/v1/tenants/acme/resolutions", Some(with(&record, "winner", json!("nope")))).await.0, S::UNPROCESSABLE_ENTITY);
    assert_eq!(admin.call("POST", "/v1/tenants/acme/resolutions", Some(with(&record, "expires_at", json!(1)))).await.0, S::UNPROCESSABLE_ENTITY);
    let (s, rec) = admin.call("POST", "/v1/tenants/acme/resolutions", Some(record.clone())).await;
    assert_eq!((s, rec["state"].clone()), (S::CREATED, json!("pending")), "{rec}");
    let id = rec["id"].as_i64().unwrap();
    assert_eq!(effective(&admin).await.0.as_deref(), Some("base\n"), "not in force while pending");
    // Approval cannot be switched off while the record waits.
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/settings", Some(json!({ "approval_required": false }))).await.0, S::CONFLICT);
    assert_eq!(admin.call("POST", &format!("/v1/tenants/acme/resolutions/{id}/approve"), None).await.0, S::FORBIDDEN);
    let (s, rec) = ann.call("POST", &format!("/v1/tenants/acme/resolutions/{id}/approve"), None).await;
    assert_eq!((s, rec["state"].clone(), rec["approved_by"].clone()), (S::OK, json!("active"), json!("ann")));
    let (content, conflicts) = effective(&admin).await;
    assert_eq!(content.as_deref(), Some("web\n"));
    assert!(conflicts.as_array().unwrap().iter().any(|c| c["resolution"] == format!("record #{id}: kept web/motd")), "{conflicts}");

    // A change goes back to pending; deleting takes it away. Every step is audited.
    let (s, rec) = admin.call("PUT", &format!("/v1/tenants/acme/resolutions/{id}"), Some(with(&record, "winner", json!("host")))).await;
    assert_eq!((s, rec["state"].clone()), (S::OK, json!("pending")));
    assert_eq!(effective(&admin).await.0.as_deref(), Some("base\n"));
    assert_eq!(admin.call("DELETE", &format!("/v1/tenants/acme/resolutions/{id}"), None).await.0, S::NO_CONTENT);
    let (_, list) = admin.call("GET", "/v1/tenants/acme/resolutions", None).await;
    assert_eq!(list, json!([]));
    let (_, events) = admin.call("GET", "/v1/audit?limit=200", None).await;
    let actions: Vec<&str> = events["events"].as_array().unwrap().iter().filter_map(|e| e["action"].as_str()).filter(|a| a.starts_with("resolution.")).collect();
    assert_eq!(actions.len(), 4, "{actions:?}");
}

/// `v` with one field replaced.
fn with(v: &Value, key: &str, value: Value) -> Value {
    let mut v = v.clone();
    v[key] = value;
    v
}
