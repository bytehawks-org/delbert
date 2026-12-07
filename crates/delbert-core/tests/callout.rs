//! Authorization callout decisions: who may connect to NATS, and with which subjects.

mod common;

use common::{admin_client, enroll_agent, state};
use delbert_core::{bus_auth::{self, agent_permissions, core_permissions}, compile::Strategy};
use serde_json::json;
use sqlx::PgPool;

#[sqlx::test]
async fn certificates_map_to_confined_permissions_and_revocation_works(pool: PgPool) {
    let st = state(pool.clone(), vec![Strategy::Error], None);
    let ca = st.pki.clone().unwrap();
    let admin = admin_client(st).await;
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await;
    let a1 = enroll_agent(&admin, "acme", "agent-1").await;

    // An enrolled agent gets exactly its own subjects.
    let (name, perms) = bus_auth::decide(&pool, &a1.cert_pem).await.unwrap();
    assert_eq!(name, "agent:acme/agent-1");
    assert_eq!(perms, agent_permissions("acme", "agent-1"));

    // The Core's component certificate gets the Core permissions; other components get nothing.
    let core = ca.issue_client("core-nats", "urn:delbert:component:core-nats", 1).unwrap();
    assert_eq!(bus_auth::decide(&pool, &core.cert_pem).await.unwrap().1, core_permissions());
    let other = ca.issue_client("intruder", "urn:delbert:component:intruder", 1).unwrap();
    assert!(bus_auth::decide(&pool, &other.cert_pem).await.is_err());
    // Server certificates and garbage carry no identity.
    assert!(bus_auth::decide(&pool, ca.issue_server("nats", &["nats".into()], 1).unwrap().cert_pem.as_str()).await.is_err());
    assert!(bus_auth::decide(&pool, "garbage").await.is_err());

    // A valid certificate for an agent that is not on record is refused (e.g. a forged name).
    let (_, csr) = delbert_pki::new_identity("ghost").unwrap();
    let ghost = ca.sign_csr(&csr, "ghost", &delbert_pki::agent_uri("acme", "ghost"), 1).unwrap();
    assert!(bus_auth::decide(&pool, &ghost.cert_pem).await.is_err());

    // Same name, different key (a certificate issued before the agent was re-created): refused.
    let (_, csr) = delbert_pki::new_identity("agent-1").unwrap();
    let stale = ca.sign_csr(&csr, "agent-1", &delbert_pki::agent_uri("acme", "agent-1"), 1).unwrap();
    assert!(bus_auth::decide(&pool, &stale.cert_pem).await.is_err());

    // While a renewal is unconfirmed the previous key still works; once retired it does not.
    sqlx::query("UPDATE agents SET previous_public_key = public_key, public_key = $1").bind(&stale.public_key).execute(&pool).await.unwrap();
    assert!(bus_auth::decide(&pool, &a1.cert_pem).await.is_ok(), "previous key accepted");
    assert!(bus_auth::decide(&pool, &stale.cert_pem).await.is_ok(), "new key accepted");
    sqlx::query("UPDATE agents SET previous_public_key = NULL").execute(&pool).await.unwrap();
    assert!(bus_auth::decide(&pool, &a1.cert_pem).await.is_err(), "retired key refused");

    // Deleting the agent revokes it.
    assert!(bus_auth::decide(&pool, &stale.cert_pem).await.is_ok());
    admin.call("DELETE", "/v1/tenants/acme/agents/agent-1", None).await;
    assert!(bus_auth::decide(&pool, &stale.cert_pem).await.is_err());
}

/// Serials listed by `GET /v1/pki/crl`, after checking that the current CA signed it.
async fn crl_serials(c: &common::Client, ca_pem: &str) -> Vec<Vec<u8>> {
    use x509_parser::prelude::*;
    let anon = common::Client { token: None, ..c.clone() };
    let (status, der) = anon.raw("GET", "/v1/pki/crl", vec![], vec![]).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let (_, crl) = x509_parser::revocation_list::CertificateRevocationList::from_der(&der).expect("DER CRL");
    let ca_der = x509_parser::pem::parse_x509_pem(ca_pem.as_bytes()).unwrap().1.contents;
    let (_, ca) = X509Certificate::from_der(&ca_der).unwrap();
    crl.verify_signature(ca.public_key()).expect("signed by the CA");
    crl.iter_revoked_certificates().map(|r| r.raw_serial().to_vec()).collect()
}

#[sqlx::test]
async fn the_crl_lists_deleted_and_superseded_certificates(pool: PgPool) {
    let st = state(pool.clone(), vec![Strategy::Error], None);
    let ca_pem = st.pki.as_ref().unwrap().cert_pem().to_owned();
    let admin = admin_client(st).await;
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await;
    let a1 = enroll_agent(&admin, "acme", "agent-1").await;
    let a2 = enroll_agent(&admin, "acme", "agent-2").await;
    let serial = |pem: &str| delbert_pki::cert_serial(pem).unwrap();
    assert!(crl_serials(&admin, &ca_pem).await.is_empty(), "nothing revoked yet");

    // Deleting an agent revokes its certificate, recorded in the audit event too.
    assert_eq!(admin.call("DELETE", "/v1/tenants/acme/agents/agent-1", None).await.0, axum::http::StatusCode::NO_CONTENT);
    assert_eq!(crl_serials(&admin, &ca_pem).await, vec![serial(&a1.cert_pem)]);
    let (_, audit) = admin.call("GET", "/v1/audit?action=agent.delete", None).await;
    assert_eq!(audit["events"][0]["details"]["certificates_revoked"], 1);

    // A confirmed renewal supersedes the old certificate and keeps the new one.
    let current: Vec<u8> = sqlx::query_scalar("SELECT public_key FROM agents WHERE name = 'agent-2'").fetch_one(&pool).await.unwrap();
    sqlx::query("UPDATE issued_certificates SET public_key = 'old' WHERE subject = 'agent:acme/agent-2'").execute(&pool).await.unwrap();
    assert_eq!(delbert_core::crl::revoke(&pool, "agent:acme/agent-2", Some(&current)).await.unwrap(), 1);
    let listed = crl_serials(&admin, &ca_pem).await;
    assert!(listed.contains(&serial(&a2.cert_pem)) && listed.len() == 2, "superseded certificate listed");
    let reasons: Vec<String> = sqlx::query_scalar("SELECT reason FROM issued_certificates ORDER BY reason").fetch_all(&pool).await.unwrap();
    assert_eq!(reasons, vec!["deleted".to_string(), "superseded".into()]);

    // Expired certificates leave the list.
    sqlx::query("UPDATE issued_certificates SET not_after = now() - interval '1 day' WHERE subject = 'agent:acme/agent-1'").execute(&pool).await.unwrap();
    assert_eq!(crl_serials(&admin, &ca_pem).await, vec![serial(&a2.cert_pem)]);
}
