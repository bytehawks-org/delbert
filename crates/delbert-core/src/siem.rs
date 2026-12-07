//! Export of the audit trail to a SIEM, and retention (docs/install.md "Audit export and
//! retention", docs/ABSTRACT.md §6).
//!
//! **Export.** A background loop sends the events after the stored cursor, in order and in
//! batches, to one sink:
//!
//! * `syslog`: RFC 5424 messages over TLS with octet-counting framing (RFC 5425), facility
//!   `log audit` (13), severity `notice` (`warning` when the outcome is not `ok`); the message is
//!   the event as one JSON object (the same fields as the NDJSON export).
//! * `http`: `POST` of the batch as NDJSON (`application/x-ndjson`), optional bearer token, and
//!   an `Idempotency-Key` naming the batch's first and last sequence numbers.
//!
//! The cursor (`audit_export_cursor`) advances only after the sink accepted the whole batch, so
//! nothing is skipped. Delivery is at least once: if the Core stops between the sink's answer
//! and the cursor update, the batch is sent again; every event carries its `seq` and `hash`, which
//! a SIEM can use to drop duplicates.
//!
//! **Retention.** With `DELBERT_AUDIT_RETENTION_DAYS` (30 at least), events older than that are
//! removed up to the newest signed anchor that covers only such events and, with a sink, that was
//! exported. The database function `audit_prune` re-checks those rules as the schema owner and
//! records a checkpoint, so the remaining chain and every anchor still verify.

use std::{sync::Arc, time::Duration};

use sqlx::PgPool;
use tokio::io::AsyncWriteExt;

/// The cursor row of the (only) sink.
pub const SINK: &str = "siem";

#[derive(Clone)]
pub enum Sink {
    Syslog { host: String, port: u16, tls: Arc<rustls::ClientConfig>, hostname: String },
    Http { client: reqwest::Client, url: String, token: Option<String> },
}

#[derive(Clone)]
pub struct Siem {
    pub sink: Sink,
    /// Events per batch.
    pub batch: i64,
    /// Pause between rounds when there is nothing (more) to send.
    pub every: Duration,
}

impl Siem {
    /// From the settings: `url` is `syslog+tls://host:port` (default port 6514) or an
    /// `https://` (or, for tests and local collectors, `http://`) URL; `ca_file` adds a trusted
    /// CA (PEM) to the system ones.
    pub fn new(url: &str, token: Option<String>, ca_file: Option<&str>, batch: i64, every: Duration) -> anyhow::Result<Siem> {
        anyhow::ensure!((1..=10_000).contains(&batch), "the SIEM batch must be 1-10000 events");
        let extra: Vec<rustls::pki_types::CertificateDer<'static>> = match ca_file {
            Some(path) => {
                use rustls::pki_types::pem::PemObject;
                rustls::pki_types::CertificateDer::pem_file_iter(path)
                    .map_err(|e| anyhow::anyhow!("reading the SIEM CA file {path}: {e}"))?
                    .collect::<Result<_, _>>()
                    .map_err(|e| anyhow::anyhow!("reading the SIEM CA file {path}: {e}"))?
            }
            None => Vec::new(),
        };
        let sink = if let Some(rest) = url.strip_prefix("syslog+tls://") {
            let (host, port) = match rest.trim_end_matches('/').rsplit_once(':') {
                Some((h, p)) => (h.to_owned(), p.parse().map_err(|_| anyhow::anyhow!("invalid port in the SIEM URL"))?),
                None => (rest.trim_end_matches('/').to_owned(), 6514),
            };
            anyhow::ensure!(!host.is_empty(), "the SIEM URL has no host");
            let mut roots = rustls::RootCertStore::empty();
            if extra.is_empty() {
                roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            }
            for c in &extra {
                roots.add(c.clone())?;
            }
            anyhow::ensure!(!roots.is_empty(), "no trusted CA for the SIEM: set DELBERT_SIEM_CA_FILE");
            let tls = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
            let hostname = std::env::var("HOSTNAME").ok().filter(|h| !h.is_empty() && h.is_ascii()).unwrap_or_else(|| "-".into());
            Sink::Syslog { host, port, tls: Arc::new(tls), hostname }
        } else if url.starts_with("https://") || url.starts_with("http://") {
            if url.starts_with("http://") {
                tracing::warn!("the SIEM URL is plain http: audit events travel unencrypted");
            }
            let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(30));
            for c in &extra {
                builder = builder.add_root_certificate(reqwest::Certificate::from_der(c)?);
            }
            Sink::Http { client: builder.build()?, url: url.to_owned(), token }
        } else {
            anyhow::bail!("the SIEM URL must start with syslog+tls://, https:// or http://");
        };
        Ok(Siem { sink, batch, every })
    }

    fn kind(&self) -> &'static str {
        match self.sink {
            Sink::Syslog { .. } => "syslog",
            Sink::Http { .. } => "http",
        }
    }
}

/// The next events after `after`, oldest first, as the NDJSON export writes them.
async fn next_events(pool: &PgPool, after: i64, limit: i64) -> Result<Vec<crate::audit_api::AuditEvent>, sqlx::Error> {
    let rows: Vec<crate::audit_api::Row> = sqlx::query_as(
        "SELECT e.seq, (EXTRACT(EPOCH FROM e.occurred_at) * 1000000)::bigint, e.tenant_id, t.name, e.actor, e.action, e.target, e.outcome, e.details, e.prev_hash, e.hash \
         FROM audit_events e LEFT JOIN tenants t ON t.id = e.tenant_id WHERE e.seq > $1 ORDER BY e.seq LIMIT $2",
    )
    .bind(after)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(crate::audit_api::event).collect())
}

/// One RFC 5424 message for an event (without framing).
pub fn syslog_message(e: &crate::audit_api::AuditEvent, hostname: &str) -> String {
    // log audit (13); notice (5) for ok, warning (4) otherwise.
    let pri = 13 * 8 + if e.outcome == "ok" { 5 } else { 4 };
    let ts = sqlx::types::chrono::DateTime::from_timestamp_micros(e.occurred_at_micros)
        .map(|t| t.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string())
        .unwrap_or_else(|| "-".into());
    // MSGID: printable ASCII without spaces, 32 at most.
    let msgid: String = e.action.chars().filter(|c| c.is_ascii_graphic()).take(32).collect();
    let msgid = if msgid.is_empty() { "-".into() } else { msgid };
    let json = serde_json::to_string(e).unwrap_or_else(|_| "{}".into());
    format!("<{pri}>1 {ts} {hostname} delbert - {msgid} - {json}")
}

async fn send(siem: &Siem, events: &[crate::audit_api::AuditEvent]) -> anyhow::Result<()> {
    match &siem.sink {
        Sink::Syslog { host, port, tls, hostname } => {
            let tcp = tokio::time::timeout(Duration::from_secs(15), tokio::net::TcpStream::connect((host.as_str(), *port))).await??;
            let name = rustls::pki_types::ServerName::try_from(host.clone())?;
            let mut stream = tokio_rustls::TlsConnector::from(tls.clone()).connect(name, tcp).await?;
            let mut buf = Vec::new();
            for e in events {
                let msg = syslog_message(e, hostname);
                buf.extend_from_slice(format!("{} {msg}", msg.len()).as_bytes());
            }
            tokio::time::timeout(Duration::from_secs(30), async {
                stream.write_all(&buf).await?;
                stream.flush().await?;
                // close_notify: the collector has read everything before the connection ends.
                stream.shutdown().await
            })
            .await??;
        }
        Sink::Http { client, url, token } => {
            let mut body = String::new();
            for e in events {
                body.push_str(&serde_json::to_string(e)?);
                body.push('\n');
            }
            let first = events.first().map_or(0, |e| e.seq);
            let last = events.last().map_or(0, |e| e.seq);
            let mut req = client.post(url).header("content-type", "application/x-ndjson").header("idempotency-key", format!("delbert-audit-{first}-{last}")).body(body);
            if let Some(t) = token {
                req = req.bearer_auth(t);
            }
            let res = req.send().await?;
            anyhow::ensure!(res.status().is_success(), "the SIEM answered {}", res.status());
        }
    }
    Ok(())
}

/// Send one batch after the cursor and advance it. Returns how many events went out.
pub async fn export_once(pool: &PgPool, siem: &Siem) -> anyhow::Result<usize> {
    sqlx::query("INSERT INTO audit_export_cursor (sink) VALUES ($1) ON CONFLICT DO NOTHING").bind(SINK).execute(pool).await?;
    let cursor: i64 = sqlx::query_scalar("SELECT seq FROM audit_export_cursor WHERE sink = $1").bind(SINK).fetch_one(pool).await?;
    let events = next_events(pool, cursor, siem.batch).await?;
    let Some(last) = events.last().map(|e| e.seq) else {
        return Ok(0);
    };
    match send(siem, &events).await {
        Ok(()) => {
            sqlx::query("UPDATE audit_export_cursor SET seq = $2, exported_at = now(), last_attempt = now(), last_error = NULL WHERE sink = $1 AND seq = $3")
                .bind(SINK)
                .bind(last)
                .bind(cursor)
                .execute(pool)
                .await?;
            Ok(events.len())
        }
        Err(e) => {
            sqlx::query("UPDATE audit_export_cursor SET last_attempt = now(), last_error = $2 WHERE sink = $1").bind(SINK).bind(e.to_string()).execute(pool).await?;
            Err(e)
        }
    }
}

/// Export forever: full batches back to back, then a pause; on errors, back off up to 5 minutes.
pub async fn export_loop(pool: PgPool, siem: Siem) {
    tracing::info!("audit export to the SIEM ({}) started", siem.kind());
    let mut backoff = siem.every;
    loop {
        match export_once(&pool, &siem).await {
            Ok(n) if n as i64 == siem.batch => {
                backoff = siem.every;
                continue;
            }
            Ok(_) => {
                backoff = siem.every;
                tokio::time::sleep(siem.every).await;
            }
            Err(e) => {
                tracing::error!("audit export to the SIEM failed: {e}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(300));
            }
        }
    }
}

// --- retention ---------------------------------------------------------------------------

/// Remove what retention allows: up to the newest anchor whose event is older than `keep_days`
/// and, when `exported_only`, no later than the export cursor. Returns how many events went.
pub async fn prune(pool: &PgPool, keep_days: i32, exported_only: bool) -> anyhow::Result<i64> {
    let target: Option<i64> = sqlx::query_scalar(
        "SELECT a.seq FROM audit_anchors a JOIN audit_events e ON e.seq = a.seq AND e.hash = a.hash \
         WHERE e.occurred_at < now() - make_interval(days => $1) \
           AND ($2 = false OR a.seq <= COALESCE((SELECT seq FROM audit_export_cursor WHERE sink = $3), 0)) \
         ORDER BY a.seq DESC LIMIT 1",
    )
    .bind(keep_days)
    .bind(exported_only)
    .bind(SINK)
    .fetch_optional(pool)
    .await?;
    let Some(upto) = target else { return Ok(0) };
    let mut tx = pool.begin().await?;
    let removed: i64 = sqlx::query_scalar("SELECT audit_prune($1, $2)").bind(upto).bind(keep_days).fetch_one(&mut *tx).await?;
    if removed > 0 {
        crate::audit::append(&mut tx, &crate::audit::NewEvent {
            tenant_id: None, actor: "system", action: "audit.retention", target: None, outcome: "ok",
            details: serde_json::json!({ "removed": removed, "through_seq": upto, "keep_days": keep_days }),
        })
        .await?;
    }
    tx.commit().await?;
    Ok(removed)
}

/// Apply retention every hour.
pub async fn retention_loop(pool: PgPool, keep_days: i32, exported_only: bool) {
    loop {
        match prune(&pool, keep_days, exported_only).await {
            Ok(0) => {}
            Ok(n) => tracing::info!("audit retention removed {n} events older than {keep_days} days"),
            Err(e) => tracing::error!("audit retention failed: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

// --- status ------------------------------------------------------------------------------

/// State of export and retention, for administrators.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct ExportStatus {
    /// `syslog`, `http`, or absent when no sink is configured.
    pub sink: Option<String>,
    /// Sequence number of the last event the sink accepted.
    pub exported_through: i64,
    /// Unix seconds.
    pub exported_at: Option<i64>,
    pub last_attempt: Option<i64>,
    pub last_error: Option<String>,
    /// Newest event of the trail.
    pub head: i64,
    /// Events not yet exported.
    pub lag: i64,
    /// Retention in days; absent: events are kept forever.
    pub retention_days: Option<i32>,
    /// Events removed by retention, and the sequence number they ended at.
    pub pruned: i64,
    pub pruned_through: i64,
}

pub async fn status(pool: &PgPool, sink: Option<&str>, retention_days: Option<i32>) -> Result<ExportStatus, sqlx::Error> {
    type Cursor = (i64, Option<i64>, Option<i64>, Option<String>);
    let cursor: Option<Cursor> = sqlx::query_as(
        "SELECT seq, (EXTRACT(EPOCH FROM exported_at))::bigint, (EXTRACT(EPOCH FROM last_attempt))::bigint, last_error FROM audit_export_cursor WHERE sink = $1",
    )
    .bind(SINK)
    .fetch_optional(pool)
    .await?;
    let (exported_through, exported_at, last_attempt, last_error) = cursor.unwrap_or((0, None, None, None));
    let head: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(seq), 0) FROM audit_events").fetch_one(pool).await?;
    let (pruned_through, pruned): (i64, i64) = sqlx::query_as("SELECT seq, events FROM audit_checkpoint").fetch_one(pool).await?;
    let head = head.max(pruned_through);
    Ok(ExportStatus {
        sink: sink.map(str::to_owned),
        exported_through,
        exported_at,
        last_attempt,
        last_error,
        head,
        lag: if sink.is_some() { (head - exported_through).max(0) } else { 0 },
        retention_days,
        pruned,
        pruned_through,
    })
}

#[utoipa::path(get, path = "/v1/audit/siem", tag = "audit", security(("bearer" = [])),
    description = "Requires global `audit:verify`.", responses((status = 200, body = ExportStatus), (status = 403)))]
pub async fn export_status(
    axum::extract::State(st): axum::extract::State<crate::api::AppState>,
    crate::auth::Authn(user): crate::auth::Authn,
) -> crate::api::ApiResult<axum::Json<ExportStatus>> {
    user.require_global("audit:verify")?;
    Ok(axum::Json(status(&st.pool, st.audit_export.sink.as_deref(), st.audit_export.retention_days).await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{self, NewEvent};
    use sqlx::types::chrono::{DateTime, Utc};

    async fn add(pool: &PgPool, days_ago: i64) {
        let mut tx = pool.begin().await.unwrap();
        let ev = NewEvent { tenant_id: None, actor: "test", action: "x.y", target: None, outcome: "ok", details: serde_json::json!({ "days_ago": days_ago }) };
        let at = DateTime::from_timestamp_micros(Utc::now().timestamp_micros() - days_ago * 86_400_000_000).unwrap();
        audit::append_at(&mut tx, &ev, at).await.unwrap();
        tx.commit().await.unwrap();
    }

    #[sqlx::test]
    async fn retention_stops_at_an_old_exported_anchor_and_the_rest_still_verifies(pool: PgPool) {
        let signer = delbert_wire::Signer::new(ed25519_dalek::SigningKey::from_bytes(&[7; 32]), "k1");
        let keys = audit::anchor_keys(Some(&signer), &[]);
        for _ in 0..3 {
            add(&pool, 90).await;
        }
        let old_anchor = audit::create_anchor(&pool, &signer).await.unwrap().unwrap();
        add(&pool, 60).await;
        let second = audit::create_anchor(&pool, &signer).await.unwrap().unwrap();
        add(&pool, 10).await; // too recent: never removed
        let recent = audit::create_anchor(&pool, &signer).await.unwrap().unwrap();
        add(&pool, 1).await;

        // The database refuses anything but the rules, whoever calls.
        assert!(sqlx::query("DELETE FROM audit_events WHERE seq = 1").execute(&pool).await.is_err());
        assert!(sqlx::query("SELECT audit_prune($1, 10)").bind(old_anchor.seq).execute(&pool).await.is_err(), "less than 30 days");
        assert!(sqlx::query("SELECT audit_prune(2, 30)").execute(&pool).await.is_err(), "not an anchored position");
        assert!(sqlx::query("SELECT audit_prune($1, 30)").bind(recent.seq).execute(&pool).await.is_err(), "too recent");

        // With a sink, only what was exported goes.
        assert_eq!(prune(&pool, 30, true).await.unwrap(), 0);
        sqlx::query("INSERT INTO audit_export_cursor (sink, seq) VALUES ($1, $2)").bind(SINK).bind(old_anchor.seq).execute(&pool).await.unwrap();
        assert_eq!(prune(&pool, 30, true).await.unwrap(), 3);
        // Without a sink: up to the newest old anchor.
        assert_eq!(prune(&pool, 30, false).await.unwrap(), 1);
        assert_eq!(prune(&pool, 30, false).await.unwrap(), 0, "nothing more is old enough");
        let (seq, hash, events) = audit::checkpoint(&pool).await.unwrap();
        assert_eq!((seq, events), (second.seq, 4));
        assert_eq!(hash.map(|h| h.iter().map(|b| format!("{b:02x}")).collect::<String>()), Some(second.hash.clone()));

        // Every anchor still verifies, and so does the chain that remains (2 retention events added).
        let v = audit::verify(&pool, &keys).await.unwrap();
        assert_eq!((v.first_bad, v.first_bad_anchor, v.anchors, v.pruned), (None, None, 3, 4), "{v:?}");
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events").fetch_one(&pool).await.unwrap();
        assert_eq!(v.events, left as u64);
        let st = status(&pool, Some("http"), Some(30)).await.unwrap();
        assert_eq!((st.pruned, st.pruned_through, st.exported_through), (4, second.seq, old_anchor.seq));
    }
}
