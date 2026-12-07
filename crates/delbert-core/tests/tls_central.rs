//! `tls` secrets from outside an agent (docs/CERTIFICATES.md part 4): import (PEM with a PKCS#1
//! key, PKCS#12) and central issuance by the Core through DNS-01, against Pebble when
//! `PEBBLE_BIN`, `PEBBLE_CHALLTESTSRV_BIN` and `PEBBLE_DIR` are set (see the agent's
//! `tests/acme_pebble.rs` for how to build them).

mod common;

use std::{
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use axum::http::StatusCode;
use base64::{Engine, engine::general_purpose::STANDARD};
use common::{admin_client, state};
use delbert_core::compile::Strategy;
use serde_json::{Value, json};
use sqlx::PgPool;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

#[sqlx::test]
async fn certificates_from_elsewhere_are_imported_in_order(pool: PgPool) {
    let admin = admin_client(state(pool.clone(), vec![Strategy::Error], None)).await;
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await;

    // PEM, CA first and an RSA key in PKCS#1, as many vendors hand them out.
    let pem = std::fs::read_to_string(format!("{FIXTURES}/import-rsa.pem")).unwrap();
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/secrets/shop", Some(json!({ "kind": "tls", "value": pem }))).await.0, StatusCode::UNPROCESSABLE_ENTITY, "PUT wants it normalized");
    let (s, body) = admin.call("POST", "/v1/tenants/acme/secrets/shop/import", Some(json!({ "pem": pem, "description": "bought" }))).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{body}");
    let (_, secret) = admin.call("GET", "/v1/tenants/acme/secrets/shop", None).await;
    assert_eq!((secret["kind"].as_str(), secret["description"].as_str()), (Some("tls"), Some("bought")));
    assert_eq!(secret["history"][0]["meta"]["sans"], json!(["shop.example.com"]));
    assert_eq!(secret["history"][0]["meta"]["chain"], 2);
    assert!(secret["expires_at"].as_i64().unwrap() > 4_000_000_000, "derived from the leaf");

    // PKCS#12, current (AES) and legacy (3DES/RC2) encryption; a wrong password is refused.
    for file in ["import.p12", "import-legacy.p12"] {
        let p12 = STANDARD.encode(std::fs::read(format!("{FIXTURES}/{file}")).unwrap());
        let (s, body) = admin.call("POST", "/v1/tenants/acme/secrets/shop/import", Some(json!({ "pkcs12": p12, "password": "test-password" }))).await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{file}: {body}");
        let (s, body) = admin.call("POST", "/v1/tenants/acme/secrets/shop/import", Some(json!({ "pkcs12": p12, "password": "wrong" }))).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
    assert_eq!(admin.call("GET", "/v1/tenants/acme/secrets/shop", None).await.1["current_version"], 3);
    assert_eq!(admin.call("POST", "/v1/tenants/acme/secrets/shop/import", Some(json!({}))).await.0, StatusCode::UNPROCESSABLE_ENTITY);
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_port(port: u16) {
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `pebble-challtestsrv` (every name is 127.0.0.1) and Pebble resolving through it: the
/// directory URL, Pebble's CA, the management port of the DNS server, the processes.
fn start_pebble(work: &Path) -> Option<(String, String, u16, Vec<Kill>)> {
    let (pebble, challtestsrv, dir): (String, String, PathBuf) = (std::env::var("PEBBLE_BIN").ok()?, std::env::var("PEBBLE_CHALLTESTSRV_BIN").ok()?, std::env::var("PEBBLE_DIR").ok()?.into());
    let (dns, mgmt) = (free_port(), free_port());
    let dns_srv = Command::new(challtestsrv)
        .args(["-dnsserver", &format!("127.0.0.1:{dns}"), "-management", &format!("127.0.0.1:{mgmt}"), "-defaultIPv6", ""])
        .args(["-doh", "", "-http01", "", "-https01", "", "-tlsalpn01", ""])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_port(mgmt);
    let api = free_port();
    let config = json!({ "pebble": {
        "listenAddress": format!("127.0.0.1:{api}"), "managementListenAddress": format!("127.0.0.1:{}", free_port()),
        "certificate": dir.join("test/certs/localhost/cert.pem"), "privateKey": dir.join("test/certs/localhost/key.pem"),
        "httpPort": free_port(), "tlsPort": free_port(), "ocspResponderURL": "", "externalAccountBindingRequired": false,
    }});
    let config_file = work.join("pebble.json");
    std::fs::write(&config_file, config.to_string()).unwrap();
    let ca = Command::new(pebble)
        .args(["-config", config_file.to_str().unwrap(), "-dnsserver", &format!("127.0.0.1:{dns}")])
        .env("PEBBLE_VA_NOSLEEP", "1")
        .env("PEBBLE_WFE_NONCEREJECT", "0")
        .env("PEBBLE_AUTHZREUSE", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_port(api);
    let ca_pem = std::fs::read_to_string(dir.join("test/certs/pebble.minica.pem")).unwrap();
    Some((format!("https://localhost:{api}/dir"), ca_pem, mgmt, vec![Kill(ca), Kill(dns_srv)]))
}

fn post(port: u16, path: &str, body: &Value) -> String {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let body = body.to_string();
    write!(s, "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    reply.lines().next().unwrap_or_default().to_string()
}

/// A minimal acme-dns: `POST /update` with the right credentials sets the TXT of
/// `abc.auth.example.com` in the challenge test server.
fn fake_acme_dns(mgmt: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            let (head, body) = loop {
                let n = s.read(&mut buf).unwrap_or(0);
                data.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&data).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").map(|v| v.trim().parse::<usize>().unwrap())).unwrap_or(0);
                    if body.len() >= len || n == 0 {
                        break (head.to_ascii_lowercase(), body.to_string());
                    }
                }
                if n == 0 {
                    break (String::new(), String::new());
                }
            };
            let allowed = head.starts_with("post /update ") && head.contains("x-api-user: user-1") && head.contains("x-api-key: pass-1");
            let status = match serde_json::from_str::<Value>(&body) {
                Ok(v) if allowed && v["subdomain"] == "abc" => {
                    post(mgmt, "/set-txt", &json!({ "host": "abc.auth.example.com.", "value": v["txt"] }));
                    "200 OK"
                }
                _ => "401 Unauthorized",
            };
            let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    port
}

#[sqlx::test]
async fn the_core_issues_and_renews_tls_secrets_through_dns01(pool: PgPool) {
    let work = tempfile::tempdir().unwrap();
    let Some((directory, ca_pem, mgmt, _processes)) = start_pebble(work.path()) else {
        eprintln!("PEBBLE_BIN, PEBBLE_CHALLTESTSRV_BIN and PEBBLE_DIR are not set: skipped");
        return;
    };
    assert!(post(mgmt, "/set-cname", &json!({ "host": "_acme-challenge.api.example.com.", "target": "abc.auth.example.com." })).contains("200"));
    let api = fake_acme_dns(mgmt);

    let st = state(pool.clone(), vec![Strategy::Error], None);
    let admin = admin_client(st.clone()).await;
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await;
    let registration = |user: &str| json!({ "api.example.com": { "username": user, "password": "pass-1", "subdomain": "abc" } }).to_string();
    admin.call("PUT", "/v1/tenants/acme/secrets/acme-dns", Some(json!({ "value": registration("user-1") }))).await;
    // The API checks want an https acme-dns; the stand-in speaks plain HTTP, so the issuer is
    // written directly.
    sqlx::query(
        "INSERT INTO acme_issuers (tenant_id, name, directory, contact, allowed_domains, ca_pem, dns, updated_by) \
         SELECT id, 'pebble', $1, '{}', '{api.example.com}', $2, $3, 'test' FROM tenants WHERE name = 'acme'",
    )
    .bind(&directory)
    .bind(&ca_pem)
    .bind(json!({ "provider": "acme_dns", "api": format!("http://127.0.0.1:{api}"), "credentials_secret": "acme-dns" }))
    .execute(&pool)
    .await
    .unwrap();

    // Checked at once: names outside the issuer, a secret of another kind.
    let settings = |domains: Value| json!({ "issuer": "pebble", "domains": domains, "renew_before_days": 10 });
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/secrets/api-tls/acme", Some(settings(json!(["www.example.com"])))).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/secrets/acme-dns/acme", Some(settings(json!(["api.example.com"])))).await.0, StatusCode::CONFLICT);

    // The order runs in the background; the job (here: `run_due`) leaves nothing more to do.
    assert_eq!(admin.call("PUT", "/v1/tenants/acme/secrets/api-tls/acme", Some(settings(json!(["api.example.com"])))).await.0, StatusCode::CREATED);
    let mut acme = Value::Null;
    for _ in 0..100 {
        acme = admin.call("GET", "/v1/tenants/acme/secrets/api-tls/acme", None).await.1;
        if !acme["last_issued_at"].is_null() || !acme["last_error"].is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(acme["last_error"].is_null() && acme["pending"] == false, "{acme}");
    let (_, secret) = admin.call("GET", "/v1/tenants/acme/secrets/api-tls", None).await;
    assert_eq!((secret["kind"].as_str(), secret["acme_issuer"].as_str(), secret["current_version"].as_i64()), (Some("tls"), Some("pebble"), Some(1)), "{secret}");
    assert_eq!(secret["history"][0]["meta"]["sans"], json!(["api.example.com"]));
    assert_eq!(secret["history"][0]["created_by"], "acme:pebble");
    assert_eq!(delbert_core::tls_central::run_due(st.clone()).await, 0, "not due: Pebble certificates last longer than 10 days");

    // Renewal on demand: a new version, with the same account.
    assert_eq!(admin.call("POST", "/v1/tenants/acme/secrets/api-tls/acme/renew", None).await.0, StatusCode::ACCEPTED);
    for _ in 0..100 {
        if admin.call("GET", "/v1/tenants/acme/secrets/api-tls", None).await.1["current_version"] == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(admin.call("GET", "/v1/tenants/acme/secrets/api-tls", None).await.1["current_version"], 2);
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM acme_accounts").fetch_one(&pool).await.unwrap(), 1);

    // A failure backs off and is audited; import is refused while the Core renews the secret.
    admin.call("PUT", "/v1/tenants/acme/secrets/acme-dns", Some(json!({ "value": registration("someone-else") }))).await;
    admin.call("POST", "/v1/tenants/acme/secrets/api-tls/acme/renew", None).await;
    for _ in 0..100 {
        acme = admin.call("GET", "/v1/tenants/acme/secrets/api-tls/acme", None).await.1;
        if acme["failures"] == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(acme["last_error"].as_str().unwrap_or_default().contains("acme-dns refused"), "{acme}");
    assert!(acme["next_attempt"].as_i64().unwrap() > chrono_now() + 200, "backs off: {acme}");
    let failed: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = 'secret.acme_failed'").fetch_one(&pool).await.unwrap();
    assert_eq!(failed, 1);
    let pem = std::fs::read_to_string(format!("{FIXTURES}/import-rsa.pem")).unwrap();
    assert_eq!(admin.call("POST", "/v1/tenants/acme/secrets/api-tls/import", Some(json!({ "pem": pem }))).await.0, StatusCode::CONFLICT);

    // The issuer cannot go while it renews; removing the settings keeps the secret.
    assert_eq!(admin.call("DELETE", "/v1/tenants/acme/acme-issuers/pebble", None).await.0, StatusCode::CONFLICT);
    assert_eq!(admin.call("DELETE", "/v1/tenants/acme/secrets/api-tls/acme", None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(admin.call("GET", "/v1/tenants/acme/secrets/api-tls", None).await.1["acme_issuer"], Value::Null);
    assert_eq!(admin.call("DELETE", "/v1/tenants/acme/acme-issuers/pebble", None).await.0, StatusCode::NO_CONTENT);
}

fn chrono_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}
