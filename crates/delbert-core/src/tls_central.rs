//! `tls` secrets that come from outside an agent (docs/CERTIFICATES.md part 4, mode B).
//!
//! * **Import** (`POST .../secrets/{name}/import`): a certificate bought elsewhere, as PEM (key
//!   in PKCS#8, PKCS#1 `RSA PRIVATE KEY` or SEC1 `EC PRIVATE KEY`, certificates in any order) or
//!   PKCS#12 with its password. It is stored normalized: leaf, chain in issuing order, PKCS#8 key.
//! * **Central issuance** (`PUT .../secrets/{name}/acme`): the Core orders the certificate from an
//!   ACME issuer of the tenant itself, **DNS-01 only** (it cannot answer HTTP-01 for a host), and
//!   keeps it as a new version of the secret. A job renews it inside the renewal window; agents
//!   get each version like any secret change (`copy.content_secret`). Failures back off from 5
//!   minutes to 24 hours and are audited (`secret.acme_failed`).
//!
//! The Core's ACME account per tenant and issuer is sealed in `acme_accounts`. Like the agents,
//! the Core never acts on a managed host: it only talks to the CA and to the DNS server the
//! issuer names.

use std::{collections::BTreeMap, time::Duration};

use anyhow::{Context, anyhow, bail};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use delbert_policy::KeyType;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::types::Uuid;
use utoipa::ToSchema;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{
    api::{ApiError, ApiResult, AppState, check_name},
    audit::{self, NewEvent},
    auth::Authn,
    secrets::{self, SecretBody, SecretKind},
};

/// First wait after a failed order; doubled per failure, at most [`BACKOFF_MAX`] (seconds).
const BACKOFF_MIN: i64 = 300;
const BACKOFF_MAX: i64 = 86_400;
/// How long one order may take, DNS propagation included.
const ORDER_TIMEOUT: Duration = Duration::from_secs(300);
/// How often the renewal job looks for due certificates.
const TICK: Duration = Duration::from_secs(300);

fn invalid(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::UNPROCESSABLE_ENTITY, msg.into())
}

// ---------------------------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------------------------

/// A certificate with its key, from elsewhere. Exactly one of `pem` and `pkcs12`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportBody {
    /// PEM: one private key (PKCS#8, PKCS#1 RSA or SEC1 EC, unencrypted) and the certificates.
    #[serde(default)]
    pub pem: Option<String>,
    /// PKCS#12 (`.p12`, `.pfx`), base64.
    #[serde(default)]
    pub pkcs12: Option<String>,
    /// Password of the PKCS#12 file (empty when none).
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// One DER element: `(tag, content, rest)`.
fn der_read(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        (rest[..n].iter().fold(0usize, |a, &b| (a << 8) | b as usize), &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// PKCS#8 `PrivateKeyInfo` around a key of another format (`algorithm`: the DER of its
/// AlgorithmIdentifier content).
fn pkcs8(algorithm: &[u8], key: &[u8]) -> Vec<u8> {
    der(0x30, &[der(0x02, &[0]), der(0x30, algorithm), der(0x04, key)].concat())
}

/// rsaEncryption with NULL parameters.
const RSA_ALGORITHM: [u8; 13] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
/// id-ecPublicKey (the curve follows).
const EC_PUBLIC_KEY: [u8; 9] = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// SEC1 `ECPrivateKey` to PKCS#8: the curve comes from its `[0]` parameters.
fn pkcs8_from_sec1(key: &[u8]) -> Result<Vec<u8>, String> {
    let (_, mut fields, _) = der_read(key).filter(|(t, ..)| *t == 0x30).ok_or("unreadable EC key")?;
    while let Some((tag, content, rest)) = der_read(fields) {
        if tag == 0xa0 {
            return Ok(pkcs8(&[&EC_PUBLIC_KEY[..], content].concat(), key));
        }
        fields = rest;
    }
    Err("the EC key does not name its curve".into())
}

fn pem(label: &str, der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// Certificates and the PKCS#8 key out of a PEM text.
fn from_pem(text: &str) -> Result<(Vec<Vec<u8>>, Vec<u8>), String> {
    let blocks: Vec<x509_parser::pem::Pem> = x509_parser::pem::Pem::iter_from_buffer(text.as_bytes()).collect::<Result<_, _>>().map_err(|e| format!("not PEM: {e}"))?;
    let certs = blocks.iter().filter(|b| b.label == "CERTIFICATE").map(|b| b.contents.clone()).collect();
    let keys: Vec<&x509_parser::pem::Pem> = blocks.iter().filter(|b| b.label.ends_with("PRIVATE KEY")).collect();
    let [key] = keys.as_slice() else { return Err("exactly one private key is needed".into()) };
    let key = match key.label.as_str() {
        "PRIVATE KEY" => key.contents.clone(),
        "RSA PRIVATE KEY" => pkcs8(&RSA_ALGORITHM, &key.contents),
        "EC PRIVATE KEY" => pkcs8_from_sec1(&key.contents)?,
        "ENCRYPTED PRIVATE KEY" => return Err("the key is encrypted: decrypt it first, or import the PKCS#12 file".into()),
        other => return Err(format!("unsupported key format '{other}'")),
    };
    Ok((certs, key))
}

/// Certificates and the PKCS#8 key out of a PKCS#12 file.
fn from_pkcs12(data: &[u8], password: &str) -> Result<(Vec<Vec<u8>>, Vec<u8>), String> {
    use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
    let store = KeyStore::from_pkcs12(data, password, Pkcs12ImportPolicy::Relaxed).map_err(|e| format!("unreadable PKCS#12 (wrong password?): {e}"))?;
    let mut keys = Vec::new();
    let mut certs = Vec::new();
    for (_, entry) in store.entries() {
        match entry {
            KeyStoreEntry::PrivateKeyChain(chain) => {
                keys.push(chain.key().as_der().to_vec());
                certs.extend(chain.certs().iter().map(|c| c.as_der().to_vec()));
            }
            KeyStoreEntry::Certificate(c) => certs.push(c.as_der().to_vec()),
            KeyStoreEntry::Secret(_) => {}
        }
    }
    let [key] = <[Vec<u8>; 1]>::try_from(keys).map_err(|_| "the PKCS#12 file must hold exactly one private key".to_string())?;
    Ok((certs, key))
}

/// The bundle as Delbert stores it: the leaf (the certificate of the key), then each issuer in
/// turn as far as the given certificates go, then the key in PKCS#8. Certificates outside the
/// chain are dropped.
pub(crate) fn normalize(certs: &[Vec<u8>], key: &[u8]) -> Result<String, String> {
    use rcgen::PublicKeyData as _;
    let pair = rcgen::KeyPair::try_from(key).map_err(|e| format!("unusable private key (ECDSA P-256/P-384, Ed25519 or RSA 2048+): {e}"))?;
    let parsed: Vec<X509Certificate> = certs.iter().map(|d| X509Certificate::from_der(d).map(|(_, c)| c)).collect::<Result<_, _>>().map_err(|e| format!("not a certificate: {e}"))?;
    let leaf = parsed.iter().position(|c| c.public_key().subject_public_key.data.as_ref() == pair.der_bytes()).ok_or("no certificate matches the private key")?;
    let mut order = vec![leaf];
    while order.len() < parsed.len() {
        let last = &parsed[*order.last().unwrap_or(&leaf)];
        if last.issuer().as_raw() == last.subject().as_raw() {
            break; // self-signed: the root
        }
        match (0..parsed.len()).find(|i| !order.contains(i) && parsed[*i].subject().as_raw() == last.issuer().as_raw()) {
            Some(i) => order.push(i),
            None => break,
        }
    }
    Ok(order.iter().map(|i| pem("CERTIFICATE", &certs[*i])).chain([pem("PRIVATE KEY", key)]).collect())
}

#[utoipa::path(post, path = "/v1/tenants/{tenant}/secrets/{name}/import", tag = "secrets", security(("bearer" = [])), request_body = ImportBody,
    description = "Requires `secrets:write`. Stores a certificate and its key as a new version of a `tls` secret, normalized (leaf, chain in order, PKCS#8 key). Refused (409) for a secret the Core renews through ACME.",
    params(("tenant" = String, Path), ("name" = String, Path)), responses((status = 204), (status = 404), (status = 409), (status = 422), (status = 503)))]
pub async fn import_secret(State(st): State<AppState>, Authn(user): Authn, Path((tenant, name)): Path<(String, String)>, Json(body): Json<ImportBody>) -> ApiResult<StatusCode> {
    check_name(&name, "secret")?;
    let keys = st.secrets_key.as_ref().ok_or_else(secrets::unavailable)?;
    let tid = user.tenant(&st.pool, &tenant, "secrets:write").await?;
    let (certs, key) = match (&body.pem, &body.pkcs12) {
        (Some(text), None) => from_pem(text),
        (None, Some(b64)) => {
            let data = B64.decode(b64.split_whitespace().collect::<String>()).map_err(|_| invalid("pkcs12: base64 expected"))?;
            from_pkcs12(&data, body.password.as_deref().unwrap_or(""))
        }
        _ => return Err(invalid("exactly one of pem and pkcs12")),
    }
    .map_err(invalid)?;
    let value = normalize(&certs, &key).map_err(invalid)?;
    let mut tx = st.pool.begin().await?;
    if sqlx::query_scalar::<_, String>("SELECT issuer FROM secret_acme WHERE tenant_id = $1 AND name = $2").bind(tid).bind(&name).fetch_optional(&mut *tx).await?.is_some() {
        return Err(ApiError(StatusCode::CONFLICT, "the Core renews this secret through ACME: remove its ACME settings first".into()));
    }
    let write = SecretBody { value: Some(value), kind: Some(SecretKind::Tls), description: body.description.clone(), ..SecretBody::default() };
    secrets::write(&mut tx, keys, tid, &user.username, &name, &write).await?;
    tx.commit().await?;
    crate::api::notify_tenant(&st, &tenant, tid).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Central issuance
// ---------------------------------------------------------------------------------------------

/// What the Core orders for the secret.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretAcmeBody {
    /// An ACME issuer of the tenant with DNS settings.
    pub issuer: String,
    /// 1-100 DNS names inside the issuer's `allowed_domains` (and its zone); the first is the subject.
    pub domains: Vec<String>,
    /// `ecdsa-p256` (default) or `ecdsa-p384`.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub key_type: Option<KeyType>,
    /// Renew when the certificate expires within this many days (1-180, default 30).
    #[serde(default)]
    pub renew_before_days: Option<i32>,
}

#[derive(Serialize, ToSchema)]
pub struct SecretAcmeOut {
    pub issuer: String,
    pub domains: Vec<String>,
    pub key_type: String,
    pub renew_before_days: i32,
    /// An order is wanted whatever the expiry (new settings, or asked for).
    pub pending: bool,
    /// Unix seconds: not before (backoff after a failure).
    pub next_attempt: i64,
    /// Failed orders in a row.
    pub failures: i32,
    pub last_error: Option<String>,
    /// Unix seconds.
    pub last_issued_at: Option<i64>,
    pub updated_by: String,
    /// Unix seconds.
    pub updated_at: i64,
}

type AcmeRow = (String, Vec<String>, String, i32, bool, i64, i32, Option<String>, Option<i64>, String, i64);

fn key_type_str(k: KeyType) -> &'static str {
    match k {
        KeyType::EcdsaP256 => "ecdsa-p256",
        KeyType::EcdsaP384 => "ecdsa-p384",
    }
}

fn algorithm(key_type: &str) -> &'static rcgen::SignatureAlgorithm {
    if key_type == "ecdsa-p384" { &rcgen::PKCS_ECDSA_P384_SHA384 } else { &rcgen::PKCS_ECDSA_P256_SHA256 }
}

#[utoipa::path(get, path = "/v1/tenants/{tenant}/secrets/{name}/acme", tag = "secrets", security(("bearer" = [])),
    description = "Requires `secrets:read`. The ACME settings of a centrally issued `tls` secret and the state of its renewal.",
    params(("tenant" = String, Path), ("name" = String, Path)), responses((status = 200, body = SecretAcmeOut), (status = 404)))]
pub async fn get_secret_acme(State(st): State<AppState>, Authn(user): Authn, Path((tenant, name)): Path<(String, String)>) -> ApiResult<Json<SecretAcmeOut>> {
    let tid = user.tenant(&st.pool, &tenant, "secrets:read").await?;
    let row: Option<AcmeRow> = sqlx::query_as(
        "SELECT issuer, domains, key_type, renew_before_days, pending, (EXTRACT(EPOCH FROM next_attempt))::bigint, failures, last_error, \
         (EXTRACT(EPOCH FROM last_issued_at))::bigint, updated_by, (EXTRACT(EPOCH FROM updated_at))::bigint FROM secret_acme WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tid)
    .bind(&name)
    .fetch_optional(&st.pool)
    .await?;
    let (issuer, domains, key_type, renew_before_days, pending, next_attempt, failures, last_error, last_issued_at, updated_by, updated_at) =
        row.ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no ACME settings for this secret".into()))?;
    Ok(Json(SecretAcmeOut { issuer, domains, key_type, renew_before_days, pending, next_attempt, failures, last_error, last_issued_at, updated_by, updated_at }))
}

#[utoipa::path(put, path = "/v1/tenants/{tenant}/secrets/{name}/acme", tag = "secrets", security(("bearer" = [])), request_body = SecretAcmeBody,
    description = "Requires `secrets:write`. The Core orders the certificate (DNS-01 through the issuer's DNS settings) at once and renews it inside the renewal window; each certificate is a new version of the `tls` secret. Audited `secret.acme_set`.",
    params(("tenant" = String, Path), ("name" = String, Path)),
    responses((status = 201, description = "Created"), (status = 200, description = "Updated"), (status = 404), (status = 409), (status = 422), (status = 503)))]
pub async fn put_secret_acme(State(st): State<AppState>, Authn(user): Authn, Path((tenant, name)): Path<(String, String)>, Json(body): Json<SecretAcmeBody>) -> ApiResult<StatusCode> {
    check_name(&name, "secret")?;
    st.secrets_key.as_ref().ok_or_else(secrets::unavailable)?;
    let tid = user.tenant(&st.pool, &tenant, "secrets:write").await?;
    if body.domains.is_empty() || body.domains.len() > 100 {
        return Err(invalid("domains: 1 to 100 names"));
    }
    if let Some(d) = body.domains.iter().find(|d| !delbert_policy::valid_dns_name(d, true) || d.to_ascii_lowercase() != **d) {
        return Err(invalid(format!("domains: '{d}' is not a lowercase DNS name")));
    }
    let renew = body.renew_before_days.unwrap_or(30);
    if !(1..=180).contains(&renew) {
        return Err(invalid("renew_before_days: 1 to 180"));
    }
    let issuers = crate::acme_issuers::load(&st.pool, tid).await?;
    let issuer = issuers.get(&body.issuer).ok_or_else(|| invalid(format!("ACME issuer '{}' not found", body.issuer)))?;
    if let Some(why) = crate::acme_issuers::domains_refusal(issuer, &body.domains, true) {
        return Err(invalid(format!("ACME issuer '{}': {why}", body.issuer)));
    }
    let mut tx = st.pool.begin().await?;
    let kind: Option<String> = sqlx::query_scalar("SELECT kind FROM secrets WHERE tenant_id = $1 AND name = $2").bind(tid).bind(&name).fetch_optional(&mut *tx).await?;
    if kind.as_deref().is_some_and(|k| k != "tls") {
        return Err(ApiError(StatusCode::CONFLICT, "the secret exists with another kind than tls".into()));
    }
    let key_type = key_type_str(body.key_type.unwrap_or_default());
    let created: bool = sqlx::query_scalar(
        "INSERT INTO secret_acme (tenant_id, name, issuer, domains, key_type, renew_before_days, updated_by) VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (tenant_id, name) DO UPDATE SET issuer = $3, domains = $4, key_type = $5, renew_before_days = $6, updated_by = $7, updated_at = now(), \
             pending = true, next_attempt = now(), failures = 0, last_error = NULL \
         RETURNING (xmax = 0)",
    )
    .bind(tid)
    .bind(&name)
    .bind(&body.issuer)
    .bind(&body.domains)
    .bind(key_type)
    .bind(renew)
    .bind(&user.username)
    .fetch_one(&mut *tx)
    .await?;
    let details = json!({ "issuer": body.issuer, "domains": body.domains, "key_type": key_type, "renew_before_days": renew });
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action: "secret.acme_set", target: Some(&name), outcome: "ok", details }).await?;
    tx.commit().await?;
    tokio::spawn(run_due(st.clone()));
    Ok(if created { StatusCode::CREATED } else { StatusCode::OK })
}

#[utoipa::path(post, path = "/v1/tenants/{tenant}/secrets/{name}/acme/renew", tag = "secrets", security(("bearer" = [])),
    description = "Requires `secrets:write`. Orders a new certificate now, whatever the expiry and the backoff (202: the order runs in the background; see `GET .../acme`).",
    params(("tenant" = String, Path), ("name" = String, Path)), responses((status = 202), (status = 404), (status = 503)))]
pub async fn renew_secret_acme(State(st): State<AppState>, Authn(user): Authn, Path((tenant, name)): Path<(String, String)>) -> ApiResult<StatusCode> {
    st.secrets_key.as_ref().ok_or_else(secrets::unavailable)?;
    let tid = user.tenant(&st.pool, &tenant, "secrets:write").await?;
    let mut tx = st.pool.begin().await?;
    let n = sqlx::query("UPDATE secret_acme SET pending = true, next_attempt = now(), failures = 0 WHERE tenant_id = $1 AND name = $2").bind(tid).bind(&name).execute(&mut *tx).await?.rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "no ACME settings for this secret".into()));
    }
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action: "secret.acme_renew", target: Some(&name), outcome: "ok", details: json!({}) }).await?;
    tx.commit().await?;
    tokio::spawn(run_due(st.clone()));
    Ok(StatusCode::ACCEPTED)
}

#[utoipa::path(delete, path = "/v1/tenants/{tenant}/secrets/{name}/acme", tag = "secrets", security(("bearer" = [])),
    description = "Requires `secrets:write`. Stops the central renewal; the secret and its versions stay.",
    params(("tenant" = String, Path), ("name" = String, Path)), responses((status = 204), (status = 404)))]
pub async fn delete_secret_acme(State(st): State<AppState>, Authn(user): Authn, Path((tenant, name)): Path<(String, String)>) -> ApiResult<StatusCode> {
    let tid = user.tenant(&st.pool, &tenant, "secrets:write").await?;
    let mut tx = st.pool.begin().await?;
    let n = sqlx::query("DELETE FROM secret_acme WHERE tenant_id = $1 AND name = $2").bind(tid).bind(&name).execute(&mut *tx).await?.rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "no ACME settings for this secret".into()));
    }
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action: "secret.acme_delete", target: Some(&name), outcome: "ok", details: json!({}) }).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The renewal job: every few minutes, the due certificates (started when a secrets key is set).
pub async fn renew_loop(st: AppState) {
    let mut tick = tokio::time::interval(TICK);
    loop {
        tick.tick().await;
        run_due(st.clone()).await;
    }
}

/// A leased row: tenant id and name, secret, issuer, domains, key type.
type Claimed = (Uuid, String, String, String, Vec<String>, String);

/// Order every due certificate: wanted (`pending`), missing, or expiring within its window, and
/// not backing off. A row is leased for 15 minutes first, so two Cores never order the same.
pub async fn run_due(st: AppState) -> usize {
    let claimed: Result<Vec<Claimed>, sqlx::Error> = sqlx::query_as(
        "WITH due AS ( \
            SELECT a.tenant_id, a.name FROM secret_acme a LEFT JOIN secrets s ON s.tenant_id = a.tenant_id AND s.name = a.name \
             WHERE a.next_attempt <= now() \
               AND (a.pending OR s.name IS NULL OR s.expires_at IS NULL OR s.expires_at <= now() + make_interval(days => a.renew_before_days)) \
             ORDER BY a.next_attempt LIMIT 20 FOR UPDATE OF a SKIP LOCKED) \
         UPDATE secret_acme a SET next_attempt = now() + interval '15 minutes' FROM due, tenants t \
          WHERE a.tenant_id = due.tenant_id AND a.name = due.name AND t.id = a.tenant_id \
         RETURNING a.tenant_id, t.name, a.name, a.issuer, a.domains, a.key_type",
    )
    .fetch_all(&st.pool)
    .await;
    let claimed = match claimed {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("central ACME renewal: {e}");
            return 0;
        }
    };
    let mut done = 0;
    for (tid, tenant, name, issuer, domains, key_type) in claimed {
        let result = match tokio::time::timeout(ORDER_TIMEOUT, issue(&st, tid, &name, &issuer, &domains, &key_type)).await {
            Ok(r) => r,
            Err(_) => Err(anyhow!("the order took longer than {} s", ORDER_TIMEOUT.as_secs())),
        };
        match result {
            Ok(()) => {
                done += 1;
                crate::api::notify_tenant(&st, &tenant, tid).await;
            }
            Err(e) => {
                if let Err(db) = failed(&st, tid, &name, &format!("{e:#}")).await {
                    tracing::warn!("central ACME renewal of {tenant}/{name}: {e:#}; recording it failed: {db}");
                }
            }
        }
    }
    done
}

/// One order; on success the new version is stored and the row reset.
async fn issue(st: &AppState, tid: Uuid, name: &str, issuer_name: &str, domains: &[String], key_type: &str) -> anyhow::Result<()> {
    let keys = st.secrets_key.as_ref().context("secret store not configured")?;
    let issuers = crate::acme_issuers::load(&st.pool, tid).await?;
    let issuer = issuers.get(issuer_name).ok_or_else(|| anyhow!("ACME issuer '{issuer_name}' not found"))?;
    if let Some(why) = crate::acme_issuers::domains_refusal(issuer, domains, true) {
        bail!("ACME issuer '{issuer_name}': {why}");
    }
    let dns = issuer.dns.as_ref().context("the issuer has no DNS settings")?;
    let needed: Vec<String> = issuer.eab_secret.iter().cloned().chain([dns.secret().to_string()]).collect();
    let loaded = secrets::load(st, tid, &needed).await.map_err(|e| anyhow!("{}", e.1))?;
    let tenant_secrets: BTreeMap<String, String> = loaded.into_iter().map(|(k, v)| (k, String::from_utf8_lossy(&v).into_owned())).collect();
    if let Some(missing) = needed.iter().find(|n| !tenant_secrets.contains_key(*n)) {
        bail!("the secret '{missing}' the issuer needs does not exist");
    }

    let sealed: Option<Vec<u8>> = sqlx::query_scalar("SELECT credentials FROM acme_accounts WHERE tenant_id = $1 AND issuer = $2 AND directory = $3")
        .bind(tid)
        .bind(issuer_name)
        .bind(&issuer.directory)
        .fetch_optional(&st.pool)
        .await?;
    let saved = sealed.and_then(|c| secrets::open(keys, &c).ok()).and_then(|plain| serde_json::from_slice(&plain).ok());
    let (account, created) = delbert_acme::account(issuer, &tenant_secrets, saved).await?;
    if let Some(credentials) = created {
        let sealed = secrets::seal(keys, &serde_json::to_vec(&credentials)?).map_err(|e| anyhow!("{}", e.1))?;
        sqlx::query("INSERT INTO acme_accounts (tenant_id, issuer, directory, credentials) VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, issuer, directory) DO UPDATE SET credentials = $4, created_at = now()")
            .bind(tid)
            .bind(issuer_name)
            .bind(&issuer.directory)
            .bind(sealed)
            .execute(&st.pool)
            .await?;
    }
    let issued = delbert_acme::order(&account, domains, algorithm(key_type), &mut delbert_acme::DnsSolver::new(dns, &tenant_secrets)).await?;
    for note in &issued.notes {
        tracing::warn!("central ACME order for {name}: {note}");
    }

    let mut tx = st.pool.begin().await?;
    let body = SecretBody { value: Some(format!("{}{}", issued.chain_pem, issued.key_pem)), kind: Some(SecretKind::Tls), ..SecretBody::default() };
    secrets::write(&mut tx, keys, tid, &format!("acme:{issuer_name}"), name, &body).await.map_err(|e| anyhow!("storing the certificate: {}", e.1))?;
    sqlx::query("UPDATE secret_acme SET pending = false, failures = 0, last_error = NULL, last_issued_at = now(), next_attempt = now() WHERE tenant_id = $1 AND name = $2")
        .bind(tid)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Record a failed order: back off and audit it.
async fn failed(st: &AppState, tid: Uuid, name: &str, error: &str) -> Result<(), sqlx::Error> {
    let error: String = error.chars().take(1000).collect();
    let mut tx = st.pool.begin().await?;
    let failures: Option<i32> = sqlx::query_scalar("SELECT failures + 1 FROM secret_acme WHERE tenant_id = $1 AND name = $2 FOR UPDATE").bind(tid).bind(name).fetch_optional(&mut *tx).await?;
    let Some(failures) = failures else { return Ok(()) }; // removed meanwhile
    let delay = (BACKOFF_MIN << (failures - 1).clamp(0, 16)).min(BACKOFF_MAX);
    sqlx::query("UPDATE secret_acme SET failures = $3, last_error = $4, next_attempt = now() + make_interval(secs => $5) WHERE tenant_id = $1 AND name = $2")
        .bind(tid)
        .bind(name)
        .bind(failures)
        .bind(&error)
        .bind(delay as f64)
        .execute(&mut *tx)
        .await?;
    let details = json!({ "error": error, "failures": failures, "retry_in_seconds": delay });
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: "system", action: "secret.acme_failed", target: Some(name), outcome: "failed", details }).await.map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_round_trip() {
        let long = vec![7u8; 300];
        let encoded = der(0x04, &long);
        assert_eq!(&encoded[..4], &[0x04, 0x82, 0x01, 0x2c]);
        let (tag, content, rest) = der_read(&encoded).unwrap();
        assert_eq!((tag, content.len(), rest.len()), (0x04, 300, 0));
        assert!(der_read(&[0x04, 0x05, 1]).is_none(), "short content");
    }

    #[test]
    fn a_bundle_is_put_in_order() {
        // A CA, an intermediate and a leaf, given shuffled with the key in SEC1.
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name.push(rcgen::DnType::CommonName, "Root");
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca, &ca_key);
        let mid_key = rcgen::KeyPair::generate().unwrap();
        let mut mid = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        mid.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        mid.distinguished_name.push(rcgen::DnType::CommonName, "Intermediate");
        let mid_cert = mid.signed_by(&mid_key, &ca_issuer).unwrap();
        let mid_issuer = rcgen::Issuer::new(mid, &mid_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["www.example.com".to_string()]).unwrap().signed_by(&leaf_key, &mid_issuer).unwrap();

        // SEC1 of the leaf key: the PKCS#8 octet string's content.
        let p8 = leaf_key.serialize_der();
        let (_, info, _) = der_read(&p8).unwrap();
        let (_, _, rest) = der_read(info).unwrap(); // version
        let (_, _, rest) = der_read(rest).unwrap(); // algorithm
        let (_, sec1, _) = der_read(rest).unwrap();
        // rcgen's SEC1 has no parameters: add them as OpenSSL writes them (after the key).
        let (_, fields, _) = der_read(sec1).unwrap();
        let (_, version, rest) = der_read(fields).unwrap();
        let (_, private, rest) = der_read(rest).unwrap();
        let with_curve = der(0x30, &[der(0x02, version), der(0x04, private), der(0xa0, &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]), rest.to_vec()].concat());
        let text = [pem("CERTIFICATE", ca_cert.der()), pem("EC PRIVATE KEY", &with_curve), pem("CERTIFICATE", leaf.der()), pem("CERTIFICATE", mid_cert.der())].concat();
        let (certs, key) = from_pem(&text).unwrap();
        let bundle = normalize(&certs, &key).unwrap();
        let order: Vec<String> = x509_parser::pem::Pem::iter_from_buffer(bundle.as_bytes()).map(|p| p.unwrap().label).collect();
        assert_eq!(order, ["CERTIFICATE", "CERTIFICATE", "CERTIFICATE", "PRIVATE KEY"]);
        assert!(bundle.starts_with(&pem("CERTIFICATE", leaf.der())), "leaf first");
        assert!(bundle.contains(&format!("{}{}", pem("CERTIFICATE", mid_cert.der()), pem("CERTIFICATE", ca_cert.der()))), "then its issuers");

        assert!(normalize(&[ca_cert.der().to_vec()], &key).unwrap_err().contains("no certificate matches"));
        assert!(from_pem("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n").unwrap_err().contains("encrypted"));
    }
}
