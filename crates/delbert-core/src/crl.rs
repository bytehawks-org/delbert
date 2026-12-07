//! Certificate revocation list (docs/ROTATION.md "Revocation").
//!
//! Revocation takes effect in Delbert itself through the key on record: the NATS callout and every
//! signed request compare the presented key with the agent's or proxy's current (or, during a
//! renewal, previous) key. The CRL publishes the same decisions for verifiers outside Delbert, such
//! as a reverse proxy that terminates mutual TLS (`ssl_crl` in nginx, `crl-file` in HAProxy).
//!
//! - Every certificate the Core issues to an agent or a proxy is recorded ([`record`]).
//! - Deleting the identity, or retiring its previous key after a confirmed renewal, marks the
//!   certificates revoked ([`revoke`]), in the same transaction.
//! - `GET /v1/pki/crl` (public, like `/v1/ca`) answers a DER CRL signed by the current CA, listing
//!   that CA's revoked certificates that have not expired yet. The CRL number is the issue time,
//!   so it only grows; `nextUpdate` is one hour later.

use axum::{
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use sqlx::{Postgres, Transaction};

use crate::api::AppState;

/// Validity of a CRL (`nextUpdate - thisUpdate`).
pub const CRL_SECS: i64 = 3600;

/// Fingerprint of the current CA, the `issuer` of what it signs.
fn issuer(st: &AppState) -> Option<String> {
    st.pki.as_ref().and_then(|ca| delbert_pki::bundle::fingerprints(ca.cert_pem()).into_iter().next())
}

/// Record a certificate just issued to `subject` (`agent:<t>/<a>` or `proxy:<s>`).
pub async fn record(tx: &mut Transaction<'_, Postgres>, st: &AppState, subject: &str, cert_pem: &str, public_key: &[u8]) -> Result<(), sqlx::Error> {
    let (Some(issuer), Ok(serial), Ok((_, not_after))) = (issuer(st), delbert_pki::cert_serial(cert_pem), delbert_pki::cert_validity(cert_pem)) else {
        tracing::error!("cannot record the certificate issued to {subject} for the CRL");
        return Ok(());
    };
    sqlx::query("INSERT INTO issued_certificates (serial, issuer, subject, public_key, not_after) VALUES ($1, $2, $3, $4, to_timestamp($5)) ON CONFLICT (serial) DO NOTHING")
        .bind(serial)
        .bind(issuer)
        .bind(subject)
        .bind(public_key)
        .bind(not_after as f64)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Mark the certificates of `subject` revoked, except those for the key `keep` (the current key
/// when only the previous one is retired). Returns how many were revoked.
pub async fn revoke<'c, E>(db: E, subject: &str, keep: Option<&[u8]>) -> Result<u64, sqlx::Error>
where
    E: sqlx::Executor<'c, Database = Postgres>,
{
    let reason = if keep.is_some() { "superseded" } else { "deleted" };
    Ok(sqlx::query(
        "UPDATE issued_certificates SET revoked_at = now(), reason = $3 \
         WHERE subject = $1 AND revoked_at IS NULL AND ($2::bytea IS NULL OR public_key <> $2)",
    )
    .bind(subject)
    .bind(keep)
    .bind(reason)
    .execute(db)
    .await?
    .rows_affected())
}

/// Subject name of an agent, as recorded.
pub fn agent_subject(tenant: &str, agent: &str) -> String {
    format!("agent:{tenant}/{agent}")
}

#[utoipa::path(get, path = "/v1/pki/crl", tag = "system",
    description = "Certificate revocation list of the current CA (DER, `application/pkix-crl`): agent and proxy certificates revoked by a deletion or superseded by a renewal, until they expire. Public, like `/v1/ca`.",
    responses((status = 200, description = "DER CRL", content_type = "application/pkix-crl", body = Vec<u8>), (status = 404, description = "No CA configured")))]
pub async fn crl(State(st): State<AppState>) -> Response {
    let (Some(ca), Some(issuer)) = (st.pki.as_ref(), issuer(&st)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let rows: Result<Vec<(Vec<u8>, i64)>, _> = sqlx::query_as(
        "SELECT serial, (EXTRACT(EPOCH FROM revoked_at))::bigint FROM issued_certificates \
         WHERE issuer = $1 AND revoked_at IS NOT NULL AND not_after > now() ORDER BY revoked_at, serial",
    )
    .bind(&issuer)
    .fetch_all(&st.pool)
    .await;
    let revoked: Vec<delbert_pki::Revoked> = match rows {
        Ok(rows) => rows.into_iter().map(|(serial, at)| delbert_pki::Revoked { serial, at }).collect(),
        Err(e) => {
            tracing::error!("CRL: {e}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let number = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    match ca.sign_crl(&revoked, number, CRL_SECS) {
        Ok(der) => ([(header::CONTENT_TYPE, "application/pkix-crl"), (header::CACHE_CONTROL, "public, max-age=300")], der).into_response(),
        Err(e) => {
            tracing::error!("CRL: cannot sign: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
