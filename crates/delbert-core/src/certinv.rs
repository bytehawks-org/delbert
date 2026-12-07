//! Certificate inventory (docs/CERTIFICATES.md "Inventory and alerts").
//!
//! Agents report what their `tls_watch` resources read and the certificates their `certificate`
//! resources keep (field `source`); every report that carries the inventory
//! replaces that agent's rows. The Core keeps the public fields only (a certificate is public),
//! records renewals in the audit trail and raises `certificate.expiring` / `certificate.expired`
//! once per threshold (`DELBERT_CERT_ALERT_DAYS`, default 30,14,7), so the SIEM sink sees them.
//! Like facts, it is what an agent says about itself: shown, never used for a decision.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, types::Uuid};
use utoipa::{IntoParams, ToSchema};

use crate::{
    api::{ApiError, ApiResult, AppState, SeqPage},
    audit::{self, NewEvent},
    auth::Authn,
};

/// Most certificates kept from one report.
const MAX_PER_AGENT: usize = 500;
/// A row whose agent has not reported it for this long is `stale`.
const STALE_HOURS: i64 = 24;
/// Default alert thresholds, in days before expiry.
pub const DEFAULT_ALERT_DAYS: [i32; 3] = [30, 14, 7];

/// Parse `DELBERT_CERT_ALERT_DAYS` (`30,14,7`): 1 to 10 distinct values, 1 to 365, sorted down.
pub fn parse_alert_days(s: &str) -> Result<Vec<i32>, String> {
    let mut days: Vec<i32> = s.split(',').map(|d| d.trim().parse::<i32>().map_err(|_| format!("'{d}' is not a number of days"))).collect::<Result<_, _>>()?;
    days.sort_unstable_by(|a, b| b.cmp(a));
    days.dedup();
    if days.is_empty() || days.len() > 10 || days.iter().any(|d| !(1..=365).contains(d)) {
        return Err("1 to 10 thresholds, each 1 to 365 days".into());
    }
    Ok(days)
}

/// One certificate as reported, bounded and cleaned. `None` when the entry has no usable path.
#[derive(Debug, PartialEq)]
struct Entry {
    /// `tls_watch` (default) or `certificate`.
    source: &'static str,
    resource: String,
    path: String,
    sha256: Option<String>,
    serial: Option<String>,
    subject: Option<String>,
    issuer: Option<String>,
    sans: Vec<String>,
    not_before: Option<i64>,
    not_after: Option<i64>,
    error: Option<String>,
}

fn text(v: &Value, max: usize) -> Option<String> {
    v.as_str().map(|s| s.chars().filter(|c| !c.is_control()).take(max).collect())
}

fn entry(v: &Value) -> Option<Entry> {
    let path = text(&v["path"], 512).filter(|p| !p.is_empty())?;
    let resource = text(&v["resource"], 128).unwrap_or_default();
    let error = text(&v["error"], 256);
    let sha256 = v["sha256"].as_str().filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).map(str::to_ascii_lowercase);
    let source = if v["source"] == "certificate" { "certificate" } else { "tls_watch" };
    let mut e = Entry { source, resource, path, sha256: None, serial: None, subject: None, issuer: None, sans: vec![], not_before: None, not_after: None, error };
    // The certificate's fields count only together, with a hash and a validity.
    if let (Some(sha), Some(nb), Some(na)) = (sha256, v["not_before"].as_i64(), v["not_after"].as_i64()) {
        e.sha256 = Some(sha);
        e.not_before = Some(nb);
        e.not_after = Some(na);
        e.serial = v["serial"].as_str().filter(|s| s.len() <= 128 && s.bytes().all(|b| b.is_ascii_hexdigit())).map(str::to_ascii_lowercase);
        e.subject = text(&v["subject"], 512);
        e.issuer = text(&v["issuer"], 512);
        e.sans = v["sans"].as_array().into_iter().flatten().filter_map(|s| text(s, 255)).filter(|s| !s.is_empty()).take(100).collect();
    } else if e.error.is_none() {
        e.error = Some("malformed entry".into());
    }
    Some(e)
}

/// Replace the inventory of `agent` with what its report says. Called only for a report that was
/// stored (newer than the previous one). A renewal (another certificate at the same path) is audited.
pub async fn store(pool: &PgPool, tenant: &str, agent: &str, list: &Value) -> Result<(), audit::AuditError> {
    let Some(items) = list.as_array() else { return Ok(()) };
    let mut entries: Vec<Entry> = items.iter().filter_map(entry).take(MAX_PER_AGENT).collect();
    entries.dedup_by(|a, b| a.source == b.source && a.path == b.path);
    let mut tx = pool.begin().await?;
    let Some((tid, aid)): Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT t.id, a.id FROM agents a JOIN tenants t ON t.id = a.tenant_id WHERE t.name = $1 AND a.name = $2").bind(tenant).bind(agent).fetch_optional(&mut *tx).await?
    else {
        return Ok(());
    };
    let before: Vec<(String, String, Option<String>)> = sqlx::query_as("SELECT source, path, sha256 FROM certificates WHERE agent_id = $1 FOR UPDATE").bind(aid).fetch_all(&mut *tx).await?;
    let actor = format!("agent:{tenant}/{agent}");
    for e in &entries {
        let previous = before.iter().find(|(s, p, _)| s == e.source && *p == e.path).and_then(|(_, _, h)| h.clone());
        // A missing or unreadable file keeps the last certificate seen there, with the error.
        sqlx::query(
            "INSERT INTO certificates (tenant_id, agent_id, source, resource, path, sha256, serial, subject, issuer, sans, not_before, not_after, error) \
             VALUES ($1, $2, $13, $3, $4, $5, $6, $7, $8, $9, to_timestamp($10), to_timestamp($11), $12) \
             ON CONFLICT (agent_id, source, path) DO UPDATE SET resource = EXCLUDED.resource, error = EXCLUDED.error, last_seen = now(), \
                 renewed_at = CASE WHEN EXCLUDED.sha256 IS NOT NULL AND certificates.sha256 IS NOT NULL AND EXCLUDED.sha256 <> certificates.sha256 THEN now() ELSE certificates.renewed_at END, \
                 alerted_days = CASE WHEN EXCLUDED.sha256 IS NOT NULL AND EXCLUDED.sha256 IS DISTINCT FROM certificates.sha256 THEN NULL ELSE certificates.alerted_days END, \
                 sha256 = COALESCE(EXCLUDED.sha256, certificates.sha256), serial = CASE WHEN EXCLUDED.sha256 IS NULL THEN certificates.serial ELSE EXCLUDED.serial END, \
                 subject = CASE WHEN EXCLUDED.sha256 IS NULL THEN certificates.subject ELSE EXCLUDED.subject END, \
                 issuer = CASE WHEN EXCLUDED.sha256 IS NULL THEN certificates.issuer ELSE EXCLUDED.issuer END, \
                 sans = CASE WHEN EXCLUDED.sha256 IS NULL THEN certificates.sans ELSE EXCLUDED.sans END, \
                 not_before = COALESCE(EXCLUDED.not_before, certificates.not_before), not_after = COALESCE(EXCLUDED.not_after, certificates.not_after)",
        )
        .bind(tid)
        .bind(aid)
        .bind(&e.resource)
        .bind(&e.path)
        .bind(&e.sha256)
        .bind(&e.serial)
        .bind(&e.subject)
        .bind(&e.issuer)
        .bind(&e.sans)
        .bind(e.not_before.map(|t| t as f64))
        .bind(e.not_after.map(|t| t as f64))
        .bind(&e.error)
        .bind(e.source)
        .execute(&mut *tx)
        .await?;
        if let (Some(old), Some(new)) = (&previous, &e.sha256)
            && old != new
        {
            let details = json!({ "source": e.source, "resource": e.resource, "previous_sha256": old, "sha256": new, "serial": e.serial, "not_after": e.not_after, "sans": e.sans });
            audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &actor, action: "certificate.renewed", target: Some(&format!("{agent}:{}", e.path)), outcome: "ok", details }).await?;
        }
    }
    // What the agent no longer watches (the resource left its policy) leaves the inventory.
    let keys: Vec<String> = entries.iter().map(|e| format!("{}:{}", e.source, e.path)).collect();
    sqlx::query("DELETE FROM certificates WHERE agent_id = $1 AND NOT (source || ':' || path = ANY($2))").bind(aid).bind(&keys).execute(&mut *tx).await?;
    Ok(tx.commit().await?)
}

/// The level an expiry has reached: 0 when expired, else the smallest threshold it is within.
pub(crate) fn level(not_after: i64, now: i64, thresholds: &[i32]) -> Option<i32> {
    if not_after <= now {
        return Some(0);
    }
    thresholds.iter().copied().filter(|d| not_after - now <= i64::from(*d) * 86_400).min()
}

/// Raise the expiry alerts due now: one audit event per certificate and threshold crossed.
/// Returns how many were raised.
pub async fn alert_once(pool: &PgPool, thresholds: &[i32]) -> Result<usize, audit::AuditError> {
    let widest = thresholds.iter().copied().max().unwrap_or(30);
    let mut tx = pool.begin().await?;
    let now: i64 = sqlx::query_scalar("SELECT EXTRACT(EPOCH FROM now())::bigint").fetch_one(&mut *tx).await?;
    type Due = (i64, Uuid, String, String, String, Option<String>, Vec<String>, i64, Option<i32>);
    let rows: Vec<Due> = sqlx::query_as(
        "SELECT c.id, c.tenant_id, a.name, c.resource, c.path, c.subject, c.sans, EXTRACT(EPOCH FROM c.not_after)::bigint, c.alerted_days \
         FROM certificates c JOIN agents a ON a.id = c.agent_id \
         WHERE c.sha256 IS NOT NULL AND c.not_after < now() + make_interval(days => $1) \
         ORDER BY c.id FOR UPDATE OF c SKIP LOCKED",
    )
    .bind(widest)
    .fetch_all(&mut *tx)
    .await?;
    let mut raised = 0;
    for (id, tid, agent, resource, path, subject, sans, not_after, alerted) in rows {
        let Some(l) = level(not_after, now, thresholds) else { continue };
        if alerted.is_some_and(|a| a <= l) {
            continue;
        }
        let action = if l == 0 { "certificate.expired" } else { "certificate.expiring" };
        let details = json!({ "resource": resource, "subject": subject, "sans": sans, "not_after": not_after, "days_left": (not_after - now).div_euclid(86_400), "threshold_days": l });
        audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: "system", action, target: Some(&format!("{agent}:{path}")), outcome: "warning", details }).await?;
        sqlx::query("UPDATE certificates SET alerted_days = $2 WHERE id = $1").bind(id).bind(l).execute(&mut *tx).await?;
        raised += 1;
    }
    tx.commit().await?;
    Ok(raised)
}

/// Hourly alerts.
pub async fn alert_loop(pool: PgPool, thresholds: Vec<i32>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
    loop {
        tick.tick().await;
        match alert_once(&pool, &thresholds).await {
            Ok(0) => {}
            Ok(n) => tracing::info!("certificates: {n} expiry alert(s) raised"),
            Err(e) => tracing::warn!("certificate alerts: {e}"),
        }
        // Secrets share the thresholds (docs/CERTIFICATES.md part 1).
        match crate::secrets::alert_once(&pool, &thresholds).await {
            Ok(0) => {}
            Ok(n) => tracing::info!("secrets: {n} expiry or rotation reminder(s) raised"),
            Err(e) => tracing::warn!("secret alerts: {e}"),
        }
    }
}

// --- API --------------------------------------------------------------------------------

/// One certificate of the inventory.
#[derive(Serialize, ToSchema)]
pub struct CertificateOut {
    pub id: i64,
    pub agent: String,
    /// `tls_watch`.
    pub source: String,
    pub resource: String,
    pub path: String,
    /// `ok`, `expiring` (within the widest alert threshold), `expired`, `error` (the last read
    /// failed: the fields are those of the last certificate seen there) or `stale` (not reported
    /// for 24 hours).
    pub status: String,
    pub sha256: Option<String>,
    pub serial: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub sans: Vec<String>,
    /// Unix seconds.
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub days_left: Option<i64>,
    pub error: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub renewed_at: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    agent: String,
    source: String,
    resource: String,
    path: String,
    status: String,
    sha256: Option<String>,
    serial: Option<String>,
    subject: Option<String>,
    issuer: Option<String>,
    sans: Vec<String>,
    not_before: Option<i64>,
    not_after: Option<i64>,
    error: Option<String>,
    first_seen: i64,
    last_seen: i64,
    renewed_at: Option<i64>,
}

/// Filters of the inventory.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CertificateFilter {
    /// One status: `ok`, `expiring`, `expired`, `error`, `stale`.
    pub status: Option<String>,
    pub agent: Option<String>,
    /// Certificates that expire within this many days (expired ones included).
    pub expiring_within_days: Option<i32>,
    /// A name: one of the subject alternative names (exact, case ignored) or `CN=<name>` within the subject.
    pub name: Option<String>,
}

/// Status, as SQL, given the widest threshold in days (`$warn`).
const STATUS_SQL: &str = "CASE WHEN c.last_seen < now() - make_interval(hours => $8) THEN 'stale' \
     WHEN c.error IS NOT NULL THEN 'error' WHEN c.not_after <= now() THEN 'expired' \
     WHEN c.not_after <= now() + make_interval(days => $7) THEN 'expiring' ELSE 'ok' END";

#[utoipa::path(get, path = "/v1/tenants/{tenant}/certificates", tag = "certificates", security(("bearer" = [])),
    params(("tenant" = String, Path), SeqPage, CertificateFilter),
    responses((status = 200, body = Vec<CertificateOut>, headers(("x-next-after" = String, description = "Present when more exist: pass it as `after`"))), (status = 404), (status = 422)))]
pub async fn list_certificates(State(st): State<AppState>, Authn(user): Authn, Path(tenant): Path<String>, Query(page): Query<SeqPage>, Query(f): Query<CertificateFilter>) -> ApiResult<(HeaderMap, Json<Vec<CertificateOut>>)> {
    let tid = user.tenant(&st.pool, &tenant, "agents:read").await?;
    if f.status.as_deref().is_some_and(|s| !matches!(s, "ok" | "expiring" | "expired" | "error" | "stale")) {
        return Err(ApiError(StatusCode::UNPROCESSABLE_ENTITY, "status is one of ok, expiring, expired, error, stale".into()));
    }
    if f.expiring_within_days.is_some_and(|d| !(0..=3650).contains(&d)) {
        return Err(ApiError(StatusCode::UNPROCESSABLE_ENTITY, "expiring_within_days is 0 to 3650".into()));
    }
    let warn = st.cert_alert_days.iter().copied().max().unwrap_or(30);
    let sql = format!(
        "SELECT c.id, a.name AS agent, c.source, c.resource, c.path, {STATUS_SQL} AS status, c.sha256, c.serial, c.subject, c.issuer, c.sans, \
                EXTRACT(EPOCH FROM c.not_before)::bigint AS not_before, EXTRACT(EPOCH FROM c.not_after)::bigint AS not_after, c.error, \
                EXTRACT(EPOCH FROM c.first_seen)::bigint AS first_seen, EXTRACT(EPOCH FROM c.last_seen)::bigint AS last_seen, EXTRACT(EPOCH FROM c.renewed_at)::bigint AS renewed_at \
         FROM certificates c JOIN agents a ON a.id = c.agent_id \
         WHERE c.tenant_id = $1 AND c.id < $2 AND ($4::text IS NULL OR a.name = $4) \
           AND ($5::int IS NULL OR c.not_after <= now() + make_interval(days => $5)) \
           AND ($6::text IS NULL OR lower(c.subject) LIKE '%cn=' || lower($6) || '%' OR lower($6) = ANY(SELECT lower(s) FROM unnest(c.sans) s)) \
           AND ($9::text IS NULL OR {STATUS_SQL} = $9) \
         ORDER BY c.id DESC LIMIT $3"
    );
    let rows: Vec<Row> = sqlx::query_as(&sql)
        .bind(tid)
        .bind(page.below())
        .bind(page.limit() + 1)
        .bind(f.agent.as_deref())
        .bind(f.expiring_within_days)
        .bind(f.name.as_deref())
        .bind(warn)
        .bind(STALE_HOURS as i32)
        .bind(f.status.as_deref())
        .fetch_all(&st.pool)
        .await?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let mut out: Vec<CertificateOut> = rows
        .into_iter()
        .map(|r| CertificateOut {
            id: r.id, agent: r.agent, source: r.source, resource: r.resource, path: r.path, status: r.status, sha256: r.sha256, serial: r.serial, subject: r.subject,
            issuer: r.issuer, sans: r.sans, not_before: r.not_before, not_after: r.not_after, days_left: r.not_after.map(|t| (t - now).div_euclid(86_400)),
            error: r.error, first_seen: r.first_seen, last_seen: r.last_seen, renewed_at: r.renewed_at,
        })
        .collect();
    let headers = page.cut(&mut out, |c| c.id);
    Ok((headers, Json(out)))
}

#[utoipa::path(delete, path = "/v1/tenants/{tenant}/certificates/{id}", tag = "certificates", security(("bearer" = [])),
    params(("tenant" = String, Path), ("id" = i64, Path)), responses((status = 204), (status = 404)))]
/// Forget an entry (a host that is gone for good). It comes back if an agent still reports it.
pub async fn forget_certificate(State(st): State<AppState>, Authn(user): Authn, Path((tenant, id)): Path<(String, i64)>) -> ApiResult<StatusCode> {
    let tid = user.tenant(&st.pool, &tenant, "agents:write").await?;
    let mut tx = st.pool.begin().await?;
    let gone: Option<(String, String)> = sqlx::query_as("DELETE FROM certificates c USING agents a WHERE c.id = $2 AND c.tenant_id = $1 AND a.id = c.agent_id RETURNING a.name, c.path").bind(tid).bind(id).fetch_optional(&mut *tx).await?;
    let Some((agent, path)) = gone else { return Err(ApiError(StatusCode::NOT_FOUND, "certificate not found".into())) };
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action: "certificate.forget", target: Some(&format!("{agent}:{path}")), outcome: "ok", details: json!({ "id": id }) }).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Counts for the overview, over the tenants in `scope` (`None`: all).
pub(crate) async fn summary(pool: &PgPool, scope: &Option<Vec<Uuid>>, warn_days: i32) -> Result<CertificateSummary, sqlx::Error> {
    let (total, expiring, expired, error): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), \
                count(*) FILTER (WHERE c.error IS NULL AND c.not_after > now() AND c.not_after <= now() + make_interval(days => $2)), \
                count(*) FILTER (WHERE c.error IS NULL AND c.not_after <= now()), \
                count(*) FILTER (WHERE c.error IS NOT NULL) \
         FROM certificates c JOIN tenants t ON t.id = c.tenant_id WHERE t.archived_at IS NULL AND ($1::uuid[] IS NULL OR c.tenant_id = ANY($1))",
    )
    .bind(scope)
    .bind(warn_days)
    .fetch_one(pool)
    .await?;
    Ok(CertificateSummary { total, expiring, expired, error })
}

/// Certificates in the overview.
#[derive(Serialize, ToSchema, Default)]
pub struct CertificateSummary {
    pub total: i64,
    /// Expire within the widest alert threshold.
    pub expiring: i64,
    pub expired: i64,
    /// The last read failed (missing or unreadable file).
    pub error: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds_and_levels() {
        assert_eq!(parse_alert_days("7, 30,14,30"), Ok(vec![30, 14, 7]));
        for bad in ["", "0", "400", "x", "1,2,3,4,5,6,7,8,9,10,11"] {
            assert!(parse_alert_days(bad).is_err(), "{bad}");
        }
        let t = [30, 14, 7];
        let day = 86_400;
        assert_eq!(level(100 * day, 0, &t), None);
        assert_eq!(level(20 * day, 0, &t), Some(30));
        assert_eq!(level(14 * day, 0, &t), Some(14));
        assert_eq!(level(day, 0, &t), Some(7));
        assert_eq!(level(0, 0, &t), Some(0));
    }

    #[test]
    fn entries_are_bounded_and_need_the_certificate_fields() {
        let full = json!({ "resource": "w", "path": "/a.pem", "sha256": "A".repeat(64), "serial": "0F", "subject": "CN=x\n", "issuer": "CN=ca", "sans": ["x", ""], "not_before": 1, "not_after": 2 });
        let e = entry(&full).unwrap();
        assert_eq!((e.sha256.unwrap(), e.serial.as_deref(), e.subject.as_deref(), e.sans), ("a".repeat(64), Some("0f"), Some("CN=x"), vec!["x".to_string()]));
        let partial = entry(&json!({ "path": "/a.pem", "sha256": "a".repeat(64) })).unwrap();
        assert_eq!((partial.sha256, partial.error.as_deref()), (None, Some("malformed entry")));
        assert!(entry(&json!({ "path": "" })).is_none());
        assert_eq!(entry(&json!({ "path": "/b.pem", "error": "missing" })).unwrap().error.as_deref(), Some("missing"));
    }
}
