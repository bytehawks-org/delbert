//! Four-eyes approval for shared artifacts and variables (change requests) and service accounts
//! (docs/RBAC.md).

mod common;

use axum::http::StatusCode as S;
use common::{Client, admin_client, state};
use delbert_core::compile::Strategy;
use serde_json::{Value, json};
use sqlx::PgPool;

const PASSWORD: &str = "a-long-enough-password";

async fn user(admin: &Client, name: &str, assignments: Value) -> Client {
    assert_eq!(admin.call("POST", "/v1/users", Some(json!({ "username": name, "password": PASSWORD, "assignments": assignments }))).await.0, S::CREATED);
    admin.as_user(name, PASSWORD).await
}

async fn put_bytes(c: &Client, uri: &str, bytes: &[u8]) -> (S, Value) {
    let (s, body) = c.raw("PUT", uri, vec![("content-type", "application/octet-stream".into())], bytes.to_vec()).await;
    (s, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[sqlx::test]
async fn tenant_artifacts_and_variables_wait_for_a_second_person(pool: PgPool) {
    let db = pool.clone();
    let admin = admin_client(state(pool, vec![Strategy::Error], None)).await;
    assert_eq!(admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await.0, S::CREATED);
    let olivia = user(&admin, "olivia", json!([{ "role": "operator", "tenant": "acme" }])).await;
    let ann = user(&admin, "ann", json!([{ "role": "approver", "tenant": "acme" }])).await;

    // Without approval a write takes effect at once.
    assert_eq!(put_bytes(&olivia, "/v1/tenants/acme/artifacts/motd.txt", b"one").await.0, S::CREATED);
    assert_eq!(olivia.call("PUT", "/v1/tenants/acme/variables/port", Some(json!({ "value": 80 }))).await.0, S::CREATED);

    assert_eq!(admin.call("PUT", "/v1/tenants/acme/settings", Some(json!({ "approval_required": true }))).await.0, S::NO_CONTENT);

    // An upload becomes a request; the same content as the latest version is still a no-op.
    assert_eq!(put_bytes(&olivia, "/v1/tenants/acme/artifacts/motd.txt", b"one").await.0, S::OK);
    let (s, art) = put_bytes(&olivia, "/v1/tenants/acme/artifacts/motd.txt", b"two").await;
    assert_eq!(s, S::ACCEPTED, "{art}");
    assert_eq!(art["state"], "submitted");
    assert_eq!(art["kind"], "artifact");
    let art_id = art["id"].as_i64().unwrap();
    let (_, list) = olivia.call("GET", "/v1/tenants/acme/artifacts", None).await;
    assert_eq!(list[0]["version"], 1, "not live yet");
    // The reviewer sees exactly the proposed content.
    let (s, bytes) = ann.raw("GET", format!("/v1/tenants/acme/changes/{art_id}/content"), vec![], vec![]).await;
    assert_eq!((s, bytes.as_slice()), (S::OK, &b"two"[..]));

    // Variables: put and delete become requests too, checked at submission.
    let (s, var) = olivia.call("PUT", "/v1/tenants/acme/variables/port", Some(json!({ "value": 8080 }))).await;
    assert_eq!(s, S::ACCEPTED, "{var}");
    let var_id = var["id"].as_i64().unwrap();
    assert_eq!(olivia.call("PUT", "/v1/tenants/acme/variables/bad-name", Some(json!({ "value": 1 }))).await.0, S::UNPROCESSABLE_ENTITY);
    assert_eq!(olivia.call("DELETE", "/v1/tenants/acme/variables/missing", None).await.0, S::NOT_FOUND);
    let (s, del) = olivia.call("DELETE", "/v1/tenants/acme/variables/port", None).await;
    assert_eq!(s, S::ACCEPTED);
    let del_id = del["id"].as_i64().unwrap();
    let (_, vars) = olivia.call("GET", "/v1/tenants/acme/variables", None).await;
    assert_eq!(vars[0]["value"], 80, "unchanged");

    // Open requests block switching approval off.
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/settings", Some(json!({ "approval_required": false }))).await.0, S::CONFLICT);

    // Four eyes: the requester cannot review, and an operator is no reviewer.
    assert_eq!(olivia.call("POST", &format!("/v1/tenants/acme/changes/{art_id}/approve"), None).await.0, S::FORBIDDEN);
    let (_, open) = ann.call("GET", "/v1/tenants/acme/changes?state=submitted", None).await;
    assert_eq!(open.as_array().unwrap().len(), 3);

    // Approve applies the change, with the requester as author.
    assert_eq!(ann.call("POST", &format!("/v1/tenants/acme/changes/{art_id}/approve"), Some(json!({ "comment": "ok" }))).await.0, S::NO_CONTENT);
    let (_, list) = olivia.call("GET", "/v1/tenants/acme/artifacts", None).await;
    assert_eq!(list[0]["version"], 2);
    assert_eq!(ann.call("POST", &format!("/v1/tenants/acme/changes/{art_id}/approve"), None).await.0, S::CONFLICT, "decided once");
    assert_eq!(ann.call("POST", &format!("/v1/tenants/acme/changes/{var_id}/approve"), None).await.0, S::NO_CONTENT);
    let (_, vars) = olivia.call("GET", "/v1/tenants/acme/variables", None).await;
    assert_eq!((vars[0]["value"].clone(), vars[0]["updated_by"].clone()), (json!(8080), json!("olivia")));

    // Reject needs a comment; withdraw is for the requester only.
    assert_eq!(ann.call("POST", &format!("/v1/tenants/acme/changes/{del_id}/reject"), None).await.0, S::UNPROCESSABLE_ENTITY);
    assert_eq!(ann.call("POST", &format!("/v1/tenants/acme/changes/{del_id}/withdraw"), None).await.0, S::FORBIDDEN);
    assert_eq!(olivia.call("POST", &format!("/v1/tenants/acme/changes/{del_id}/withdraw"), None).await.0, S::NO_CONTENT);
    let (_, one) = ann.call("GET", &format!("/v1/tenants/acme/changes/{del_id}"), None).await;
    assert_eq!((one["state"].clone(), one["decided_by"].clone()), (json!("withdrawn"), json!("olivia")));
    let (_, vars) = olivia.call("GET", "/v1/tenants/acme/variables", None).await;
    assert_eq!(vars.as_array().unwrap().len(), 1, "the delete was withdrawn");

    // A rejected request changes nothing and stays on record.
    let (_, r) = put_bytes(&olivia, "/v1/tenants/acme/artifacts/motd.txt", b"three").await;
    let r_id = r["id"].as_i64().unwrap();
    assert_eq!(ann.call("POST", &format!("/v1/tenants/acme/changes/{r_id}/reject"), Some(json!({ "comment": "typo" }))).await.0, S::NO_CONTENT);
    let (_, list) = olivia.call("GET", "/v1/tenants/acme/artifacts", None).await;
    assert_eq!(list[0]["version"], 2);
    let (_, all) = olivia.call("GET", "/v1/tenants/acme/changes?limit=2", None).await;
    assert_eq!(all.as_array().unwrap().len(), 2);
    assert_eq!(all[0]["state"], "rejected");
    assert_eq!(all[0]["comment"], "typo");

    // The database refuses to rewrite history.
    assert!(sqlx::query("UPDATE change_requests SET state = 'submitted' WHERE id = $1").bind(r_id).execute(&db).await.is_err());
    assert!(sqlx::query("DELETE FROM change_requests WHERE id = $1").bind(r_id).execute(&db).await.is_err());

    // Nothing open: approval can be switched off again (by the platform).
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/settings", Some(json!({ "approval_required": false }))).await.0, S::NO_CONTENT);
    let (_, audit) = admin.call("GET", "/v1/audit?action=change.approve", None).await;
    assert!(audit.to_string().contains("change.approve"), "{audit}");
}

#[sqlx::test]
async fn global_changes_need_globals_approve_and_another_person(pool: PgPool) {
    let admin = admin_client(state(pool, vec![Strategy::Error], None)).await;
    let root2 = user(&admin, "root2", json!([{ "role": "platform-admin" }])).await;
    let viewer = user(&admin, "vic", json!([{ "role": "viewer" }])).await;

    // Switching on needs globals:write, switching off globals:approve.
    assert_eq!(viewer.call("PUT", "/v1/globals/settings", Some(json!({ "approval_required": true }))).await.0, S::FORBIDDEN);
    assert_eq!(admin.call("PUT", "/v1/globals/settings", Some(json!({ "approval_required": true }))).await.0, S::NO_CONTENT);
    assert_eq!(viewer.call("GET", "/v1/globals/settings", None).await.1["approval_required"], true);

    let (s, a) = put_bytes(&admin, "/v1/globals/artifacts/base.conf", b"x=1").await;
    assert_eq!(s, S::ACCEPTED, "{a}");
    let (s, v) = admin.call("PUT", "/v1/globals/variables/region", Some(json!({ "value": "eu", "locked": true }))).await;
    assert_eq!(s, S::ACCEPTED, "{v}");
    assert_eq!(admin.call("GET", "/v1/globals/artifacts", None).await.1, json!([]));
    assert_eq!(admin.call("PUT", "/v1/globals/settings", Some(json!({ "approval_required": false }))).await.0, S::CONFLICT);

    // Not even an administrator approves their own change.
    let a_id = a["id"].as_i64().unwrap();
    let v_id = v["id"].as_i64().unwrap();
    assert_eq!(admin.call("POST", &format!("/v1/globals/changes/{a_id}/approve"), None).await.0, S::FORBIDDEN);
    assert_eq!(viewer.call("POST", &format!("/v1/globals/changes/{a_id}/approve"), None).await.0, S::FORBIDDEN);
    let (s, bytes) = viewer.raw("GET", format!("/v1/globals/changes/{a_id}/content"), vec![], vec![]).await;
    assert_eq!((s, bytes.as_slice()), (S::OK, &b"x=1"[..]));
    assert_eq!(root2.call("POST", &format!("/v1/globals/changes/{a_id}/approve"), None).await.0, S::NO_CONTENT);
    assert_eq!(root2.call("POST", &format!("/v1/globals/changes/{v_id}/approve"), None).await.0, S::NO_CONTENT);
    let (_, arts) = admin.call("GET", "/v1/globals/artifacts", None).await;
    assert_eq!(arts[0]["name"], "base.conf");
    let (_, vars) = admin.call("GET", "/v1/globals/variables", None).await;
    assert_eq!((vars[0]["value"].clone(), vars[0]["locked"].clone()), (json!("eu"), json!(true)));
    let (_, list) = viewer.call("GET", "/v1/globals/changes", None).await;
    assert!(list.as_array().unwrap().iter().all(|c| c["state"] == "applied" && c["decided_by"] == "root2"));

    assert_eq!(admin.call("PUT", "/v1/globals/settings", Some(json!({ "approval_required": false }))).await.0, S::NO_CONTENT);
    assert_eq!(admin.call("PUT", "/v1/globals/variables/region", Some(json!({ "value": "us" }))).await.0, S::OK);
}

#[sqlx::test]
async fn service_accounts_act_only_through_tokens_an_administrator_issues(pool: PgPool) {
    let admin = admin_client(state(pool, vec![Strategy::Error], None)).await;
    assert_eq!(admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await.0, S::CREATED);

    // No password: given one, or later setting one, is refused.
    let ci = json!({ "username": "ci-bot", "service": true, "assignments": [{ "role": "operator", "tenant": "acme" }] });
    assert_eq!(admin.call("POST", "/v1/users", Some(json!({ "username": "x", "service": true, "password": PASSWORD }))).await.0, S::UNPROCESSABLE_ENTITY);
    let (s, u) = admin.call("POST", "/v1/users", Some(ci)).await;
    assert_eq!(s, S::CREATED, "{u}");
    assert_eq!(u["service"], true);
    assert_eq!(admin.call("PUT", "/v1/users/ci-bot", Some(json!({ "password": PASSWORD }))).await.0, S::UNPROCESSABLE_ENTITY);
    assert_eq!(admin.login("ci-bot", "").await.0, S::UNAUTHORIZED);
    assert_eq!(admin.login("ci-bot", "!service").await.0, S::UNAUTHORIZED);
    let (_, users) = admin.call("GET", "/v1/users", None).await;
    assert!(users.as_array().unwrap().iter().any(|u| u["username"] == "ci-bot" && u["service"] == true));

    // Tokens: only within what the service account holds, only for service accounts.
    let token = |perms: Value, tenant: Value| json!({ "name": "deploy", "permissions": perms, "tenant": tenant, "expires_in_days": 30 });
    assert_eq!(admin.call("POST", "/v1/users/ci-bot/tokens", Some(token(json!(["users:write"]), Value::Null))).await.0, S::FORBIDDEN);
    assert_eq!(admin.call("POST", "/v1/users/admin/tokens", Some(token(json!(["policies:read"]), Value::Null))).await.0, S::UNPROCESSABLE_ENTITY);
    let (s, t) = admin.call("POST", "/v1/users/ci-bot/tokens", Some(token(json!(["policies:read", "policies:write"]), json!("acme")))).await;
    assert_eq!(s, S::CREATED, "{t}");
    let bot = Client { token: Some(t["token"].as_str().unwrap().to_owned()), ..admin.clone() };
    assert_eq!(bot.call("GET", "/v1/tenants/acme/variables", None).await.0, S::OK);
    assert_eq!(bot.call("PUT", "/v1/tenants/acme/variables/port", Some(json!({ "value": 1 }))).await.0, S::CREATED);
    assert_eq!(bot.call("GET", "/v1/users", None).await.0, S::FORBIDDEN);
    assert_eq!(bot.call("POST", "/v1/me/tokens", Some(token(json!(["policies:read"]), Value::Null))).await.0, S::FORBIDDEN);

    // A service account never counts as the last administrator.
    let (_, root) = admin.call("POST", "/v1/users", Some(json!({ "username": "root-bot", "service": true, "assignments": [{ "role": "platform-admin" }] }))).await;
    assert_eq!(root["service"], true);
    assert_eq!(admin.call("PUT", "/v1/users/admin", Some(json!({ "active": false }))).await.0, S::CONFLICT);

    // Listing and revoking by an administrator.
    let (_, list) = admin.call("GET", "/v1/users/ci-bot/tokens", None).await;
    assert_eq!(list[0]["name"], "deploy");
    let id = list[0]["id"].as_str().unwrap();
    assert_eq!(admin.call("DELETE", &format!("/v1/users/ci-bot/tokens/{id}"), None).await.0, S::NO_CONTENT);
    assert_eq!(bot.call("GET", "/v1/tenants/acme/variables", None).await.0, S::UNAUTHORIZED);
}
