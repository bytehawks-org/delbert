//! Audit export to a SIEM: an HTTP collector and a syslog-over-TLS collector, both local.

use std::sync::{Arc, Mutex};

use axum::{Router, body::Bytes, http::HeaderMap, http::StatusCode, routing::post};
use delbert_core::{
    audit::{self, NewEvent},
    siem::{self, Siem},
};
use delbert_pki::CertificateAuthority;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::AsyncReadExt;

async fn add(pool: &PgPool, n: usize) {
    for i in 0..n {
        let mut tx = pool.begin().await.unwrap();
        let outcome = if i % 2 == 0 { "ok" } else { "denied" };
        audit::append(&mut tx, &NewEvent { tenant_id: None, actor: "tester", action: "auth.login", target: None, outcome, details: json!({ "i": i }) }).await.unwrap();
        tx.commit().await.unwrap();
    }
}

async fn cursor(pool: &PgPool) -> (i64, Option<String>) {
    sqlx::query_as("SELECT seq, last_error FROM audit_export_cursor WHERE sink = 'siem'").fetch_one(pool).await.unwrap()
}

type Received = Arc<Mutex<Vec<(HeaderMap, String)>>>;

/// An HTTP collector that fails while `fail` is set.
async fn http_collector(fail: Arc<Mutex<bool>>) -> (String, Received) {
    let got: Received = Arc::default();
    let g = got.clone();
    let app = Router::new().route(
        "/ingest",
        post(move |headers: HeaderMap, body: Bytes| {
            let (g, fail) = (g.clone(), fail.clone());
            async move {
                if *fail.lock().unwrap() {
                    return StatusCode::SERVICE_UNAVAILABLE;
                }
                g.lock().unwrap().push((headers, String::from_utf8(body.to_vec()).unwrap()));
                StatusCode::ACCEPTED
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/ingest"), got)
}

#[sqlx::test]
async fn http_export_is_in_order_resumes_from_the_cursor_and_retries_failures(pool: PgPool) {
    rustls::crypto::ring::default_provider().install_default().ok();
    let fail = Arc::new(Mutex::new(false));
    let (url, got) = http_collector(fail.clone()).await;
    let sink = Siem::new(&url, Some("s3cret".into()), None, 3, std::time::Duration::from_secs(1)).unwrap();
    add(&pool, 5).await;

    // Batches of 3: two rounds send everything, a third sends nothing.
    assert_eq!(siem::export_once(&pool, &sink).await.unwrap(), 3);
    assert_eq!(siem::export_once(&pool, &sink).await.unwrap(), 2);
    assert_eq!(siem::export_once(&pool, &sink).await.unwrap(), 0);
    let batches = got.lock().unwrap().clone();
    assert_eq!(batches.len(), 2);
    assert_eq!(batches[0].0["authorization"], "Bearer s3cret");
    assert_eq!(batches[0].0["content-type"], "application/x-ndjson");
    assert_eq!(batches[0].0["idempotency-key"], "delbert-audit-1-3");
    let seqs: Vec<i64> = batches.iter().flat_map(|(_, b)| b.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()["seq"].as_i64().unwrap())).collect();
    assert_eq!(seqs, vec![1, 2, 3, 4, 5], "every event once, in order");
    let first: Value = serde_json::from_str(batches[0].1.lines().next().unwrap()).unwrap();
    assert_eq!((first["action"].as_str(), first["hash"].as_str().map(str::len)), (Some("auth.login"), Some(64)));
    assert_eq!(cursor(&pool).await, (5, None));

    // A refusal leaves the cursor where it was and records why; the next round sends the same events.
    add(&pool, 2).await;
    *fail.lock().unwrap() = true;
    assert!(siem::export_once(&pool, &sink).await.is_err());
    let (seq, err) = cursor(&pool).await;
    assert_eq!(seq, 5);
    assert!(err.unwrap().contains("503"));
    let st = siem::status(&pool, Some("http"), None).await.unwrap();
    assert_eq!((st.head, st.lag), (7, 2));
    *fail.lock().unwrap() = false;
    assert_eq!(siem::export_once(&pool, &sink).await.unwrap(), 2);
    assert_eq!(got.lock().unwrap()[2].0["idempotency-key"], "delbert-audit-6-7");
    assert_eq!(cursor(&pool).await, (7, None));
}

#[sqlx::test]
async fn syslog_export_sends_rfc5424_over_tls_with_octet_counting(pool: PgPool) {
    rustls::crypto::ring::default_provider().install_default().ok();
    let ca = delbert_pki::RcgenCa::create("SIEM test CA", 1).unwrap();
    let server = ca.issue_server("localhost", &["localhost".into()], 1).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, ca.cert_pem()).unwrap();

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(server.cert_pem.as_bytes()).collect::<Result<_, _>>().unwrap();
    let key = PrivateKeyDer::from_pem_slice(server.key_pem.as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(certs, key).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut all = Vec::new();
        tls.read_to_end(&mut all).await.unwrap();
        tx.send(all).unwrap();
    });

    add(&pool, 2).await;
    let sink = Siem::new(&format!("syslog+tls://localhost:{port}"), None, Some(ca_file.to_str().unwrap()), 100, std::time::Duration::from_secs(1)).unwrap();
    assert_eq!(siem::export_once(&pool, &sink).await.unwrap(), 2);
    let bytes = rx.await.unwrap();

    // RFC 5425 framing: "<length> <message>" back to back.
    let mut rest = std::str::from_utf8(&bytes).unwrap();
    let mut messages = Vec::new();
    while !rest.is_empty() {
        let (len, tail) = rest.split_once(' ').unwrap();
        let len: usize = len.parse().unwrap();
        messages.push(&tail[..len]);
        rest = &tail[len..];
    }
    assert_eq!(messages.len(), 2);
    // log audit (13) * 8 + notice (5) for ok, + warning (4) otherwise.
    assert!(messages[0].starts_with("<109>1 "), "{}", messages[0]);
    assert!(messages[1].starts_with("<108>1 "), "{}", messages[1]);
    let fields: Vec<&str> = messages[0].splitn(8, ' ').collect();
    assert_eq!((fields[3], fields[4], fields[5], fields[6]), ("delbert", "-", "auth.login", "-"));
    let event: Value = serde_json::from_str(fields[7]).unwrap();
    assert_eq!(event["seq"], 1);
    assert_eq!(cursor(&pool).await, (2, None));

    // Only syslog+tls, https and http sinks exist.
    assert!(Siem::new("ftp://example.com", None, None, 10, std::time::Duration::from_secs(1)).is_err());
}
