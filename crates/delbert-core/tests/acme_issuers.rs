//! ACME issuers: CRUD, the delegation boundary (`allowed_domains`) and what reaches the agent.

mod common;

use axum::http::StatusCode;
use base64::{Engine, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use common::{admin_client, enroll_agent, signing_key, state};
use delbert_core::{certinv, compile::Strategy};
use delbert_wire::{EffectivePolicy, Expect, Verifier};
use serde_json::{Value, json};
use sqlx::PgPool;

fn verify(token: &str) -> EffectivePolicy {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let mut v = Verifier::default();
    v.add_key("k1", &URL_SAFE_NO_PAD.encode(signing_key().verifying_key().to_bytes())).unwrap();
    v.verify(token, &Expect { tenant: "acme", agent: "web-1", now }, |_| None).unwrap()
}

fn policy(domains: &str) -> Value {
    json!({ "yaml": format!("apiVersion: delbert/v1\nkind: Policy\nmetadata: {{ name: tls, tenant: acme }}\nspec:\n  resources:\n    - id: web\n      certificate: {{ issuer: le, domains: [{domains}], http01: {{ webroot: /var/www/acme }}, cert_path: /etc/ssl/web.crt, key_path: /etc/ssl/web.key }}\n    - id: reload\n      file: {{ path: /etc/web.ready }}\n      depends_on: [web]\n") })
}

fn issuer() -> Value {
    json!({ "directory": "https://acme-staging-v02.api.letsencrypt.org/directory", "contact": ["mailto:pki@example.com"], "allowed_domains": ["*.example.com"],
            "eab_kid": "kid-1", "eab_secret": "acme-eab" })
}

#[sqlx::test]
async fn issuers_bound_the_names_and_reach_only_the_agents_that_use_them(pool: PgPool) {
    let admin = admin_client(state(pool.clone(), vec![Strategy::Error], None)).await;
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await;
    let agent = enroll_agent(&admin, "acme", "web-1").await;

    // The policy comes first: saved, with a warning; the certificate (and what depends on it) is held back.
    let (s, saved) = admin.call("POST", "/v1/tenants/acme/policies", Some(policy("www.example.com"))).await;
    assert_eq!(s, StatusCode::CREATED, "{saved}");
    assert!(saved["warnings"].to_string().contains("ACME issuer 'le': missing"), "{saved}");
    let (_, issued) = admin.call("GET", "/v1/tenants/acme/agents/web-1/effective", None).await;
    let eff = verify(issued["token"].as_str().unwrap());
    assert!(eff.resources.is_empty() && eff.acme.is_empty(), "{:?}", eff.resources);
    assert_eq!(issued["conflicts"][0]["what"], "ACME issuer 'le'");

    // CRUD, with the checks of a write; only secrets:write writes.
    let mut bad = issuer();
    bad["directory"] = json!("http://acme.example.com/directory");
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/acme-issuers/le", Some(bad)).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let mut bad = issuer();
    bad["eab_secret"] = Value::Null;
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/acme-issuers/le", Some(bad)).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    admin.call("POST", "/v1/users", Some(json!({ "username": "olivia", "password": "a-long-enough-password", "assignments": [{ "role": "operator", "tenant": "acme" }] }))).await;
    let operator = admin.as_user("olivia", "a-long-enough-password").await;
    assert_eq!(operator.call("PUT", "/v1/tenants/acme/acme-issuers/le", Some(issuer())).await.0, StatusCode::FORBIDDEN);
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/acme-issuers/le", Some(issuer())).await.0, StatusCode::CREATED);
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/acme-issuers/le", Some(issuer())).await.0, StatusCode::OK);
    let (_, list) = admin.call("GET", "/v1/tenants/acme/acme-issuers", None).await;
    assert_eq!((list[0]["name"].as_str(), list[0]["eab_kid"].as_str(), list[0]["updated_by"].as_str()), (Some("le"), Some("kid-1"), Some("admin")), "{list}");
    assert_eq!(admin.call("GET", "/v1/tenants/acme/acme-issuers/le", None).await.1["allowed_domains"], json!(["*.example.com"]));

    // Now the certificate is delivered with its issuer and the EAB key, sealed to the agent.
    admin.call("PUT", "/v1/tenants/acme/secrets/acme-eab", Some(json!({ "value": "c2VjcmV0" }))).await;
    let (_, issued) = admin.call("GET", "/v1/tenants/acme/agents/web-1/effective", None).await;
    assert_eq!(issued["conflicts"], json!([]), "{issued}");
    let eff = verify(issued["token"].as_str().unwrap());
    assert_eq!(eff.resources.len(), 2);
    assert_eq!(eff.acme["le"].allowed_domains, vec!["*.example.com".to_string()]);
    assert_eq!(age::decrypt(&agent.age, &STANDARD.decode(&eff.secrets["acme-eab"]).unwrap()).unwrap(), b"c2VjcmV0");

    // A change of the issuer is a new version for the agents that use it.
    let mut wider = issuer();
    wider["allowed_domains"] = json!(["*.example.com", "example.org"]);
    admin.call("PUT", "/v1/tenants/acme/acme-issuers/le", Some(wider)).await;
    let (_, again) = admin.call("GET", "/v1/tenants/acme/agents/web-1/effective", None).await;
    assert_eq!(again["version"].as_i64().unwrap(), issued["version"].as_i64().unwrap() + 1);

    // A name outside the delegation: warned at save, held back at delivery.
    let (_, saved) = admin.call("POST", "/v1/tenants/acme/policies", Some(policy("www.example.net"))).await;
    assert!(saved["warnings"].to_string().contains("outside its allowed_domains (www.example.net)"), "{saved}");
    let (_, issued) = admin.call("GET", "/v1/tenants/acme/agents/web-1/effective", None).await;
    let eff = verify(issued["token"].as_str().unwrap());
    assert!(eff.resources.is_empty() && eff.acme.is_empty() && eff.secrets.is_empty());

    // What the certificate verb reports lands in the inventory next to tls_watch, by source.
    let cert = |source: &str| json!({ "source": source, "resource": "tls/web", "path": "/etc/ssl/web.crt", "sha256": "a".repeat(64), "serial": "01",
        "sans": ["www.example.com"], "not_before": 1, "not_after": 4_000_000_000i64 });
    certinv::store(&pool, "acme", "web-1", &json!([cert("certificate"), cert("tls_watch")])).await.unwrap();
    let (_, all) = admin.call("GET", "/v1/tenants/acme/certificates", None).await;
    let mut sources: Vec<&str> = all.as_array().unwrap().iter().map(|c| c["source"].as_str().unwrap()).collect();
    sources.sort_unstable();
    assert_eq!(sources, ["certificate", "tls_watch"]);

    // Delete, audited; another tenant does not see it.
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "other" }))).await;
    assert_eq!(admin.call("GET", "/v1/tenants/other/acme-issuers/le", None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(admin.call("DELETE", "/v1/tenants/acme/acme-issuers/le", None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(admin.call("DELETE", "/v1/tenants/acme/acme-issuers/le", None).await.0, StatusCode::NOT_FOUND);
    let actions: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_events WHERE action LIKE 'acme_issuer.%' ORDER BY seq").fetch_all(&pool).await.unwrap();
    assert_eq!(actions, ["acme_issuer.create", "acme_issuer.update", "acme_issuer.update", "acme_issuer.delete"]);
}

#[sqlx::test]
async fn dns_credentials_reach_only_dns01_certificates_inside_the_zone(pool: PgPool) {
    let admin = admin_client(state(pool.clone(), vec![Strategy::Error], None)).await;
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await;
    let agent = enroll_agent(&admin, "acme", "web-1").await;
    admin.call("PUT", "/v1/tenants/acme/secrets/dns-tsig", Some(json!({ "value": "c2VjcmV0" }))).await;
    let mut body = issuer();
    body["eab_kid"] = Value::Null;
    body["eab_secret"] = Value::Null;
    body["allowed_domains"] = json!(["example.com", "*.example.com", "*.example.org"]);
    body["dns"] = json!({ "provider": "rfc2136", "server": "192.168.10.53:53", "zone": "example.com", "tsig_name": "delbert", "tsig_secret": "dns-tsig" });
    let mut bad = body.clone();
    bad["dns"]["provider"] = json!("route53");
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/acme-issuers/le", Some(bad)).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/acme-issuers/le", Some(body)).await.0, StatusCode::CREATED);
    assert_eq!(admin.call("GET", "/v1/tenants/acme/acme-issuers/le", None).await.1["dns"]["zone"], "example.com");

    let cert = |challenge: &str, domains: &str| {
        json!({ "yaml": format!("apiVersion: delbert/v1\nkind: Policy\nmetadata: {{ name: tls, tenant: acme }}\nspec:\n  resources:\n    - id: web\n      certificate: {{ issuer: le, domains: [{domains}], {challenge}, cert_path: /etc/ssl/web.crt, key_path: /etc/ssl/web.key }}\n") })
    };
    let effective = || async {
        let (_, issued) = admin.call("GET", "/v1/tenants/acme/agents/web-1/effective", None).await;
        (verify(issued["token"].as_str().unwrap()), issued)
    };

    // HTTP-01: the issuer goes without its DNS settings, and the TSIG key stays in the Core.
    admin.call("POST", "/v1/tenants/acme/policies", Some(cert("http01: { port: 80 }", "www.example.com"))).await;
    let (eff, _) = effective().await;
    assert_eq!(eff.resources.len(), 1);
    assert!(eff.acme["le"].dns.is_none() && eff.secrets.is_empty());

    // DNS-01 with a wildcard: settings and key, sealed to the agent.
    admin.call("POST", "/v1/tenants/acme/policies", Some(cert("dns01: {}", "\"*.example.com\", example.com"))).await;
    let (eff, _) = effective().await;
    assert!(eff.acme["le"].dns.is_some());
    assert_eq!(age::decrypt(&agent.age, &STANDARD.decode(&eff.secrets["dns-tsig"]).unwrap()).unwrap(), b"c2VjcmV0");

    // Allowed by the issuer but outside the DNS zone it can update: held back.
    let (_, saved) = admin.call("POST", "/v1/tenants/acme/policies", Some(cert("dns01: {}", "\"*.example.org\""))).await;
    assert!(saved["warnings"].to_string().contains("outside its DNS zone example.com"), "{saved}");
    let (eff, issued) = effective().await;
    assert!(eff.resources.is_empty() && eff.secrets.is_empty(), "{issued}");
}
