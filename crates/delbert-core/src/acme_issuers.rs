//! ACME issuers of a tenant (docs/CERTIFICATES.md part 2).
//!
//! * An issuer names an ACME CA (directory URL, contact, optional External Account Binding and
//!   private CA root) and the DNS names agents may request from it (`allowed_domains`): a
//!   **delegation boundary** set by a tenant administrator, not by policy authors.
//! * Delbert is not a CA: the agent that holds the `certificate` resource orders the certificate
//!   itself, on its own host. The Core only delivers the issuer, inside the signed effective
//!   policy, to the agents whose policy names it; the EAB key is a tenant secret (by name), sealed
//!   to that agent like any other secret.
//! * A `certificate` resource whose issuer is missing, or that asks for a name outside the
//!   issuer's `allowed_domains`, is left out of the effective policy with a conflict (fail
//!   closed); the agent checks the names again before ordering.
//! * Read with `secrets:read`, written with `secrets:write` (an issuer can hold credentials).

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use delbert_policy::{Resource, domain_allowed, valid_dns_name};
use delbert_wire::{AcmeDns, AcmeIssuer};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, types::Uuid};
use utoipa::ToSchema;

use crate::{
    api::{ApiError, ApiResult, AppState, check_name},
    audit::{self, NewEvent},
    auth::Authn,
};

const MAX_DOMAINS: usize = 100;
const MAX_CONTACTS: usize = 10;
const MAX_CA_PEM: usize = 64 * 1024;

/// An issuer as written: `PUT /v1/tenants/{tenant}/acme-issuers/{name}`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AcmeIssuerBody {
    /// ACME directory URL, `https://` only (e.g. `https://acme-staging-v02.api.letsencrypt.org/directory`).
    pub directory: String,
    /// Account contacts, `mailto:` URLs.
    #[serde(default)]
    pub contact: Vec<String>,
    /// Names agents may request: `www.example.com`, or `*.example.com` for any name below
    /// `example.com` (not `example.com` itself). 1 to 100 entries.
    pub allowed_domains: Vec<String>,
    /// External Account Binding key id, for CAs that require it; with `eab_secret`.
    #[serde(default)]
    pub eab_kid: Option<String>,
    /// Name of the tenant secret that holds the EAB HMAC key (base64url); with `eab_kid`.
    #[serde(default)]
    pub eab_secret: Option<String>,
    /// CA certificates (PEM) that alone are trusted for the directory's HTTPS: a private ACME CA.
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// DNS-01 settings, for `dns01` certificates:
    /// `{"provider": "rfc2136", "server": "192.168.10.53:53", "zone": "example.com", "tsig_name": "delbert", "tsig_algorithm": "hmac-sha256", "tsig_secret": "dns-tsig"}`
    /// or `{"provider": "acme_dns", "api": "https://auth.example.com", "credentials_secret": "acme-dns"}`.
    /// The credentials are tenant secrets, named here, delivered only to agents that use them.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub dns: Option<AcmeDns>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AcmeIssuerOut {
    pub name: String,
    #[serde(flatten)]
    pub issuer: AcmeIssuerBody,
    pub updated_by: String,
    /// Unix seconds.
    pub updated_at: i64,
}

fn invalid(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::UNPROCESSABLE_ENTITY, msg.into())
}

fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.chars().all(|c| c.is_ascii_graphic())
}

/// The checks of a write; pure, so it is unit-tested.
fn check(body: &AcmeIssuerBody) -> ApiResult<()> {
    let url = reqwest::Url::parse(&body.directory).map_err(|_| invalid("directory is not a URL"))?;
    if url.scheme() != "https" || url.host_str().is_none() || body.directory.len() > 2048 || !url.username().is_empty() {
        return Err(invalid("directory must be an https:// URL without credentials"));
    }
    if body.contact.len() > MAX_CONTACTS || !body.contact.iter().all(|c| c.starts_with("mailto:") && c.len() > 7 && printable(c, 256)) {
        return Err(invalid(format!("contact: at most {MAX_CONTACTS} mailto: URLs")));
    }
    if body.allowed_domains.is_empty() || body.allowed_domains.len() > MAX_DOMAINS {
        return Err(invalid(format!("allowed_domains: 1 to {MAX_DOMAINS} names")));
    }
    for (i, d) in body.allowed_domains.iter().enumerate() {
        if !valid_dns_name(d, true) || d.to_ascii_lowercase() != *d {
            return Err(invalid(format!("allowed_domains: '{d}' is not a lowercase DNS name (or *.zone)")));
        }
        if body.allowed_domains[..i].contains(d) {
            return Err(invalid(format!("allowed_domains: '{d}' is listed twice")));
        }
    }
    match (&body.eab_kid, &body.eab_secret) {
        (None, None) => {}
        (Some(kid), Some(secret)) => {
            if !printable(kid, 256) {
                return Err(invalid("eab_kid: 1-256 printable characters"));
            }
            check_name(secret, "eab_secret")?;
        }
        _ => return Err(invalid("eab_kid and eab_secret go together")),
    }
    if let Some(dns) = &body.dns {
        check_dns(dns)?;
    }
    if let Some(pem) = &body.ca_pem {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        if pem.len() > MAX_CA_PEM {
            return Err(invalid("ca_pem: 64 KiB at most"));
        }
        let certs: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect();
        if !certs.is_ok_and(|c| !c.is_empty()) {
            return Err(invalid("ca_pem: one or more PEM certificates"));
        }
    }
    Ok(())
}

fn check_dns(dns: &AcmeDns) -> ApiResult<()> {
    let zone_name = |n: &str| valid_dns_name(n, false) && n.to_ascii_lowercase() == n;
    match dns {
        AcmeDns::Rfc2136 { server, zone, tsig_name, tsig_algorithm, tsig_secret } => {
            let port_ok = server.rsplit_once(':').is_some_and(|(host, port)| !host.is_empty() && printable(host, 253) && port.parse::<u16>().is_ok_and(|p| p > 0));
            if !port_ok {
                return Err(invalid("dns.server: host:port of the zone's primary server"));
            }
            if !zone_name(zone) {
                return Err(invalid("dns.zone: a lowercase DNS name"));
            }
            if !tsig_name.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')) || tsig_name.len() > 253 {
                return Err(invalid("dns.tsig_name: a DNS name"));
            }
            if !matches!(tsig_algorithm.as_deref(), None | Some("hmac-sha256" | "hmac-sha384" | "hmac-sha512")) {
                return Err(invalid("dns.tsig_algorithm: hmac-sha256, hmac-sha384 or hmac-sha512"));
            }
            check_name(tsig_secret, "dns.tsig_secret")
        }
        AcmeDns::AcmeDns { api, credentials_secret } => {
            let url = reqwest::Url::parse(api).map_err(|_| invalid("dns.api is not a URL"))?;
            if url.scheme() != "https" || url.host_str().is_none() || !url.username().is_empty() || api.len() > 2048 {
                return Err(invalid("dns.api must be an https:// URL without credentials"));
            }
            check_name(credentials_secret, "dns.credentials_secret")
        }
    }
}

type Row = (String, String, Vec<String>, Vec<String>, Option<String>, Option<String>, Option<String>, Option<sqlx::types::Json<AcmeDns>>, String, i64);
const COLUMNS: &str = "name, directory, contact, allowed_domains, eab_kid, eab_secret, ca_pem, dns, updated_by, (EXTRACT(EPOCH FROM updated_at))::bigint";

fn out(r: Row) -> AcmeIssuerOut {
    let (name, directory, contact, allowed_domains, eab_kid, eab_secret, ca_pem, dns, updated_by, updated_at) = r;
    AcmeIssuerOut { name, issuer: AcmeIssuerBody { directory, contact, allowed_domains, eab_kid, eab_secret, ca_pem, dns: dns.map(|d| d.0) }, updated_by, updated_at }
}

#[utoipa::path(get, path = "/v1/tenants/{tenant}/acme-issuers", tag = "certificates", security(("bearer" = [])),
    description = "Requires `secrets:read`.", params(("tenant" = String, Path)), responses((status = 200, body = Vec<AcmeIssuerOut>), (status = 404)))]
pub async fn list_acme_issuers(State(st): State<AppState>, Authn(user): Authn, Path(tenant): Path<String>) -> ApiResult<Json<Vec<AcmeIssuerOut>>> {
    let tid = user.tenant(&st.pool, &tenant, "secrets:read").await?;
    let rows: Vec<Row> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM acme_issuers WHERE tenant_id = $1 ORDER BY name")).bind(tid).fetch_all(&st.pool).await?;
    Ok(Json(rows.into_iter().map(out).collect()))
}

#[utoipa::path(get, path = "/v1/tenants/{tenant}/acme-issuers/{name}", tag = "certificates", security(("bearer" = [])),
    description = "Requires `secrets:read`.", params(("tenant" = String, Path), ("name" = String, Path)), responses((status = 200, body = AcmeIssuerOut), (status = 404)))]
pub async fn get_acme_issuer(State(st): State<AppState>, Authn(user): Authn, Path((tenant, name)): Path<(String, String)>) -> ApiResult<Json<AcmeIssuerOut>> {
    let tid = user.tenant(&st.pool, &tenant, "secrets:read").await?;
    let row: Option<Row> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM acme_issuers WHERE tenant_id = $1 AND name = $2")).bind(tid).bind(&name).fetch_optional(&st.pool).await?;
    row.map(|r| Json(out(r))).ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "ACME issuer not found".into()))
}

#[utoipa::path(put, path = "/v1/tenants/{tenant}/acme-issuers/{name}", tag = "certificates", security(("bearer" = [])),
    description = "Create or replace an issuer. Requires `secrets:write`. Agents whose policy uses it get the change with their next effective policy.",
    params(("tenant" = String, Path), ("name" = String, Path)), request_body = AcmeIssuerBody,
    responses((status = 201, description = "Created"), (status = 200, description = "Updated"), (status = 404), (status = 422)))]
pub async fn put_acme_issuer(State(st): State<AppState>, Authn(user): Authn, Path((tenant, name)): Path<(String, String)>, Json(body): Json<AcmeIssuerBody>) -> ApiResult<StatusCode> {
    check_name(&name, "issuer")?;
    if name.len() > 64 {
        return Err(invalid("invalid issuer name (64 characters at most)"));
    }
    let tid = user.tenant(&st.pool, &tenant, "secrets:write").await?;
    check(&body)?;
    let mut tx = st.pool.begin().await?;
    let created: bool = sqlx::query_scalar(
        "INSERT INTO acme_issuers (tenant_id, name, directory, contact, allowed_domains, eab_kid, eab_secret, ca_pem, updated_by, dns) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         ON CONFLICT (tenant_id, name) DO UPDATE SET directory = $3, contact = $4, allowed_domains = $5, eab_kid = $6, eab_secret = $7, ca_pem = $8, \
             updated_by = $9, dns = $10, updated_at = now() \
         RETURNING (xmax = 0)",
    )
    .bind(tid)
    .bind(&name)
    .bind(&body.directory)
    .bind(&body.contact)
    .bind(&body.allowed_domains)
    .bind(&body.eab_kid)
    .bind(&body.eab_secret)
    .bind(&body.ca_pem)
    .bind(&user.username)
    .bind(body.dns.as_ref().map(sqlx::types::Json))
    .fetch_one(&mut *tx)
    .await?;
    let details = json!({ "directory": body.directory, "contact": body.contact, "allowed_domains": body.allowed_domains, "eab_kid": body.eab_kid,
        "eab_secret": body.eab_secret, "private_ca": body.ca_pem.is_some(), "dns": body.dns });
    let action = if created { "acme_issuer.create" } else { "acme_issuer.update" };
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action, target: Some(&name), outcome: "ok", details }).await?;
    tx.commit().await?;
    crate::api::notify_tenant(&st, &tenant, tid).await;
    Ok(if created { StatusCode::CREATED } else { StatusCode::OK })
}

#[utoipa::path(delete, path = "/v1/tenants/{tenant}/acme-issuers/{name}", tag = "certificates", security(("bearer" = [])),
    description = "Requires `secrets:write`. `certificate` resources that name it are left out of the effective policies (with a conflict); the files on the hosts stay.",
    params(("tenant" = String, Path), ("name" = String, Path)), responses((status = 204), (status = 404), (status = 409)))]
pub async fn delete_acme_issuer(State(st): State<AppState>, Authn(user): Authn, Path((tenant, name)): Path<(String, String)>) -> ApiResult<StatusCode> {
    let tid = user.tenant(&st.pool, &tenant, "secrets:write").await?;
    let central: Vec<String> = sqlx::query_scalar("SELECT name FROM secret_acme WHERE tenant_id = $1 AND issuer = $2 ORDER BY name").bind(tid).bind(&name).fetch_all(&st.pool).await?;
    if !central.is_empty() {
        return Err(ApiError(StatusCode::CONFLICT, format!("the issuer renews the secrets {}: remove their ACME settings first", central.join(", "))));
    }
    let mut tx = st.pool.begin().await?;
    let n = sqlx::query("DELETE FROM acme_issuers WHERE tenant_id = $1 AND name = $2").bind(tid).bind(&name).execute(&mut *tx).await?.rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "ACME issuer not found".into()));
    }
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action: "acme_issuer.delete", target: Some(&name), outcome: "ok", details: json!({}) }).await?;
    tx.commit().await?;
    crate::api::notify_tenant(&st, &tenant, tid).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Every issuer of a tenant, as the agent gets it.
pub(crate) async fn load(pool: &PgPool, tid: Uuid) -> Result<BTreeMap<String, AcmeIssuer>, sqlx::Error> {
    let rows: Vec<Row> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM acme_issuers WHERE tenant_id = $1")).bind(tid).fetch_all(pool).await?;
    Ok(rows
        .into_iter()
        .map(|(name, directory, contact, allowed_domains, eab_kid, eab_secret, ca_pem, dns, ..)| (name, AcmeIssuer { directory, contact, allowed_domains, eab_kid, eab_secret, ca_pem, dns: dns.map(|d| d.0) }))
        .collect())
}

/// Why a `certificate` resource cannot be delivered with these issuers: `(what, resolution)` of
/// the conflict, `None` when it can (or the resource is not a certificate).
pub(crate) fn refusal(issuers: &BTreeMap<String, AcmeIssuer>, r: &Resource) -> Option<(String, String)> {
    let c = r.certificate.as_ref()?;
    let what = format!("ACME issuer '{}'", c.issuer);
    let Some(issuer) = issuers.get(&c.issuer) else {
        return Some((what, "missing: not applied".into()));
    };
    domains_refusal(issuer, &c.domains, c.dns01.is_some()).map(|why| (what, format!("{why}: not applied")))
}

/// Why `issuer` may not certify `domains` (with DNS-01 when `dns01`), `None` when it may.
pub(crate) fn domains_refusal(issuer: &AcmeIssuer, domains: &[String], dns01: bool) -> Option<String> {
    let outside: Vec<&str> = domains.iter().filter(|d| !domain_allowed(d, &issuer.allowed_domains)).map(String::as_str).collect();
    if !outside.is_empty() {
        return Some(format!("outside its allowed_domains ({})", outside.join(", ")));
    }
    if dns01 {
        match &issuer.dns {
            None => return Some("no DNS settings for dns01".into()),
            Some(AcmeDns::Rfc2136 { zone, .. }) => {
                let base = |d: &'_ str| d.strip_prefix("*.").unwrap_or(d).to_string();
                let outside: Vec<String> = domains.iter().map(|d| base(d)).filter(|d| d != zone && !d.ends_with(&format!(".{zone}"))).collect();
                if !outside.is_empty() {
                    return Some(format!("outside its DNS zone {zone} ({})", outside.join(", ")));
                }
            }
            Some(AcmeDns::AcmeDns { .. }) => {}
        }
    }
    None
}

/// The issuers the delivered resources use (the others stay in the Core). The DNS settings go
/// only with a `dns01` certificate: they can certify any name of the zone.
pub(crate) fn used(issuers: &BTreeMap<String, AcmeIssuer>, resources: &[Resource]) -> BTreeMap<String, AcmeIssuer> {
    let mut out: BTreeMap<String, AcmeIssuer> = BTreeMap::new();
    for c in resources.iter().filter_map(|r| r.certificate.as_ref()) {
        let Some(issuer) = issuers.get(&c.issuer) else { continue };
        let entry = out.entry(c.issuer.clone()).or_insert_with(|| AcmeIssuer { dns: None, ..issuer.clone() });
        if c.dns01.is_some() {
            entry.dns.clone_from(&issuer.dns);
        }
    }
    out
}

/// The tenant secrets the delivered issuers need (EAB key, DNS credentials).
pub(crate) fn secrets(acme: &BTreeMap<String, AcmeIssuer>) -> impl Iterator<Item = String> + '_ {
    acme.values().flat_map(|i| i.eab_secret.iter().cloned().chain(i.dns.as_ref().map(|d| d.secret().to_string())))
}

/// Save-time warnings of a policy: certificates whose issuer is missing or that ask for names
/// outside it. Advisory (the issuer may come later); delivery refuses them.
pub(crate) async fn policy_warnings(pool: &PgPool, tid: Uuid, policy: &delbert_policy::Policy) -> Result<Vec<String>, sqlx::Error> {
    if !policy.spec.resources.iter().any(|r| r.certificate.is_some()) {
        return Ok(Vec::new());
    }
    let issuers = load(pool, tid).await?;
    Ok(policy.spec.resources.iter().filter_map(|r| refusal(&issuers, r).map(|(what, why)| format!("resource '{}': {what}: {why}", r.id))).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> AcmeIssuerBody {
        AcmeIssuerBody {
            directory: "https://acme.example.com/directory".into(),
            contact: vec!["mailto:pki@example.com".into()],
            allowed_domains: vec!["example.com".into(), "*.example.com".into()],
            eab_kid: None,
            eab_secret: None,
            ca_pem: None,
            dns: None,
        }
    }

    #[test]
    fn issuers_are_checked() {
        assert!(check(&body()).is_ok());
        let bad = |f: fn(&mut AcmeIssuerBody)| {
            let mut b = body();
            f(&mut b);
            check(&b).is_err()
        };
        assert!(bad(|b| b.directory = "http://acme.example.com/directory".into()));
        assert!(bad(|b| b.directory = "https://u:p@acme.example.com/".into()));
        assert!(bad(|b| b.contact = vec!["pki@example.com".into()]));
        assert!(bad(|b| b.allowed_domains = vec![]));
        assert!(bad(|b| b.allowed_domains = vec!["Example.com".into()]));
        assert!(bad(|b| b.allowed_domains = vec!["a.example.com".into(), "a.example.com".into()]));
        assert!(bad(|b| b.allowed_domains = vec!["*".into()]));
        assert!(bad(|b| b.eab_kid = Some("kid".into())));
        assert!(bad(|b| b.ca_pem = Some("not a certificate".into())));
        let mut b = body();
        (b.eab_kid, b.eab_secret) = (Some("kid-1".into()), Some("acme-eab".into()));
        assert!(check(&b).is_ok());
        let dns = |v: serde_json::Value| {
            let mut b = body();
            b.dns = Some(serde_json::from_value(v).unwrap());
            check(&b).is_ok()
        };
        let rfc = serde_json::json!({ "provider": "rfc2136", "server": "192.168.10.53:53", "zone": "example.com", "tsig_name": "delbert", "tsig_secret": "dns-tsig" });
        assert!(dns(rfc.clone()));
        let mut v = rfc.clone();
        v["server"] = "192.168.10.53".into();
        assert!(!dns(v));
        let mut v = rfc;
        v["tsig_algorithm"] = "hmac-md5".into();
        assert!(!dns(v));
        assert!(dns(serde_json::json!({ "provider": "acme_dns", "api": "https://auth.example.com", "credentials_secret": "acme-dns" })));
        assert!(!dns(serde_json::json!({ "provider": "acme_dns", "api": "http://auth.example.com", "credentials_secret": "acme-dns" })));
        assert!(serde_json::from_value::<AcmeDns>(serde_json::json!({ "provider": "route53" })).is_err());
    }

    #[test]
    fn certificates_stay_inside_their_issuer() {
        let yaml = "apiVersion: delbert/v1\nkind: Policy\nmetadata: { name: t, tenant: example }\nspec:\n  resources:\n    - id: web\n      certificate: { issuer: le, domains: [www.example.com, www.example.org], http01: { port: 80 }, cert_path: /etc/ssl/w.crt, key_path: /etc/ssl/w.key }\n    - id: f\n      file: { path: /etc/f }\n";
        let resources = delbert_policy::from_yaml(yaml).unwrap().spec.resources;
        let b = body();
        let issuer = AcmeIssuer { directory: b.directory, contact: b.contact, allowed_domains: b.allowed_domains, eab_kid: None, eab_secret: None, ca_pem: None, dns: None };
        let mut issuers = BTreeMap::new();
        assert_eq!(refusal(&issuers, &resources[0]).unwrap().1, "missing: not applied");
        issuers.insert("le".to_string(), issuer);
        assert!(refusal(&issuers, &resources[0]).unwrap().1.contains("www.example.org"));
        assert_eq!(refusal(&issuers, &resources[1]), None);
        assert_eq!(used(&issuers, &resources).len(), 1);
        assert!(used(&issuers, &resources[1..]).is_empty());
    }
}
