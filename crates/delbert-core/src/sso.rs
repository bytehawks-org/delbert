//! Single sign-on through OpenID Connect (authorization code flow with PKCE), and the
//! administration of directory (LDAP / Active Directory) providers, which share the group
//! mappings and the account provisioning (`ldap.rs`, `POST /v1/auth/ldap/{provider}/login`).
//! SAML identity providers are connected through an OIDC broker (docs/RBAC.md "SAML").
//!
//! The Core is the relying party. A login goes: `GET /v1/auth/sso/{provider}/login` redirects to
//! the identity provider; its callback lands on `/v1/auth/sso/{provider}/callback`, where the code
//! is exchanged and the ID token validated (signature, issuer, audience, expiry, nonce) by the
//! `openidconnect` crate. The user is found or created from the stable `sub`, the groups claim is
//! mapped to roles, and the browser is redirected to the UI with a one-time `code` that the front
//! end exchanges for a session (`POST /v1/auth/sso/exchange`), so no token travels in a URL.
//!
//! Safety rules: a local account with the same name is never taken over (login is refused), roles
//! written by a login replace only the previous login's roles, and disabled users stay out.

use std::collections::HashSet;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use openidconnect::{
    AuthenticationFlow, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
    core::{CoreClient, CoreProviderMetadata, CoreResponseType},
    reqwest as oidc_reqwest,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, types::Uuid};
use utoipa::ToSchema;

use crate::{
    api::{ApiError, ApiResult, AppState},
    audit::{self, NewEvent},
    auth::{Authn, ClientIp, LoginResponse, hash_token, new_token, open_session, set_session_cookie},
    ldap::{self, LdapSettings},
};

const STATE_MINUTES: i32 = 10;
const CODE_SECONDS: i32 = 60;

fn err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    ApiError(status, msg.into())
}

// --- provider administration ---------------------------------------------------------------

#[derive(Serialize, Deserialize, ToSchema, Clone)]
pub struct Mapping {
    /// Group (or app role) name as it appears in the groups claim.
    pub group: String,
    pub role: String,
    /// Tenant the role applies to; absent = global.
    pub tenant: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct ProviderBody {
    /// Slug used in URLs; ignored on update.
    #[serde(default)]
    pub name: String,
    pub display_name: String,
    /// `oidc` (default) or `ldap`; ignored on update.
    #[serde(default)]
    pub kind: Option<String>,
    /// OIDC: issuer URL; `<issuer>/.well-known/openid-configuration` must exist.
    #[serde(default)]
    pub issuer: String,
    /// OIDC only.
    #[serde(default)]
    pub client_id: String,
    /// Absent on update keeps the stored secret; a public client has none.
    pub client_secret: Option<String>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub groups_claim: Option<String>,
    #[serde(default)]
    pub require_mapping: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub mappings: Vec<Mapping>,
    /// LDAP only: the directory settings (the bind password is write-only).
    #[serde(default)]
    pub ldap: Option<LdapSettings>,
}

#[derive(Serialize, ToSchema)]
pub struct ProviderOut {
    pub name: String,
    /// `oidc` or `ldap`.
    pub kind: String,
    /// LDAP only.
    pub ldap: Option<LdapSettings>,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    pub has_client_secret: bool,
    pub scopes: Vec<String>,
    pub groups_claim: String,
    pub require_mapping: bool,
    pub enabled: bool,
    pub mappings: Vec<Mapping>,
    /// Register this redirect URI at the identity provider.
    pub redirect_uri: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ProviderRow {
    id: Uuid,
    name: String,
    display_name: String,
    issuer: String,
    client_id: String,
    client_secret: Option<Vec<u8>>,
    scopes: Vec<String>,
    groups_claim: String,
    require_mapping: bool,
    enabled: bool,
    kind: String,
    ldap: Option<sqlx::types::Json<LdapSettings>>,
}

const COLUMNS: &str = "id, name, display_name, issuer, client_id, client_secret, scopes, groups_claim, require_mapping, enabled, kind, ldap";

fn redirect_uri(st: &AppState, name: &str) -> Option<String> {
    st.auth.public_url.as_ref().map(|u| format!("{}/v1/auth/sso/{name}/callback", u.trim_end_matches('/')))
}

async fn mappings_of(pool: &PgPool, provider: Uuid) -> ApiResult<Vec<Mapping>> {
    let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT m.group_name, r.name, t.name FROM sso_mappings m JOIN roles r ON r.id = m.role_id LEFT JOIN tenants t ON t.id = m.tenant_id \
         WHERE m.provider_id = $1 ORDER BY m.group_name, r.name, t.name NULLS FIRST",
    )
    .bind(provider)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(group, role, tenant)| Mapping { group, role, tenant }).collect())
}

async fn provider_out(st: &AppState, r: ProviderRow) -> ApiResult<ProviderOut> {
    Ok(ProviderOut {
        mappings: mappings_of(&st.pool, r.id).await?,
        redirect_uri: if r.kind == "oidc" { redirect_uri(st, &r.name) } else { None },
        ldap: r.ldap.map(|j| j.0),
        kind: r.kind,
        has_client_secret: r.client_secret.is_some(),
        name: r.name,
        display_name: r.display_name,
        issuer: r.issuer,
        client_id: r.client_id,
        scopes: r.scopes,
        groups_claim: r.groups_claim,
        require_mapping: r.require_mapping,
        enabled: r.enabled,
    })
}

fn check_issuer(st: &AppState, issuer: &str) -> ApiResult<()> {
    let url = url_scheme(issuer);
    match url {
        Some("https") => Ok(()),
        Some("http") if !st.auth.cookie_secure => Ok(()),
        _ => Err(err(StatusCode::UNPROCESSABLE_ENTITY, "issuer must be an https:// URL")),
    }
}

fn url_scheme(u: &str) -> Option<&str> {
    u.split_once("://").map(|(s, _)| s)
}

/// Replace the mappings of a provider after checking roles, tenants and role scopes.
async fn set_mappings(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, provider: Uuid, mappings: &[Mapping]) -> ApiResult<()> {
    sqlx::query("DELETE FROM sso_mappings WHERE provider_id = $1").bind(provider).execute(&mut **tx).await?;
    for m in mappings {
        if m.group.trim().is_empty() {
            return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "mapping group must not be empty"));
        }
        let role: Option<(Uuid, String)> = sqlx::query_as("SELECT id, scope FROM roles WHERE name = $1").bind(&m.role).fetch_optional(&mut **tx).await?;
        let (role_id, scope) = role.ok_or_else(|| err(StatusCode::UNPROCESSABLE_ENTITY, format!("unknown role '{}'", m.role)))?;
        let tenant_id: Option<Uuid> = match &m.tenant {
            Some(t) => Some(sqlx::query_scalar("SELECT id FROM tenants WHERE name = $1 AND archived_at IS NULL").bind(t).fetch_optional(&mut **tx).await?.ok_or_else(|| err(StatusCode::UNPROCESSABLE_ENTITY, format!("unknown tenant '{t}'")))?),
            None => None,
        };
        let fits = scope == "any" || (m.tenant.is_none() && scope == "global") || (m.tenant.is_some() && scope == "tenant");
        if !fits {
            return Err(err(StatusCode::UNPROCESSABLE_ENTITY, format!("role '{}' (scope {scope}) cannot be mapped {}", m.role, if m.tenant.is_some() { "to a tenant" } else { "globally" })));
        }
        sqlx::query("INSERT INTO sso_mappings (provider_id, group_name, role_id, tenant_id) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING").bind(provider).bind(m.group.trim()).bind(role_id).bind(tenant_id).execute(&mut **tx).await?;
    }
    Ok(())
}

/// The stored columns of a provider body, checked for its kind. An LDAP provider keeps its URL in
/// `issuer`, the service account in `client_id` (and its password in `client_secret`), the group
/// name attribute in `groups_claim` and the rest in `ldap` (migration `0039`).
struct Columns {
    issuer: String,
    client_id: String,
    /// `None`: unchanged on update.
    secret: Option<String>,
    scopes: Option<Vec<String>>,
    groups_claim: Option<String>,
    ldap: Option<sqlx::types::Json<LdapSettings>>,
}

fn columns(st: &AppState, kind: &str, body: &ProviderBody) -> ApiResult<Columns> {
    let bad = |m: String| err(StatusCode::UNPROCESSABLE_ENTITY, m);
    match kind {
        "oidc" => {
            check_issuer(st, &body.issuer)?;
            if body.client_id.is_empty() {
                return Err(bad("client_id is required".into()));
            }
            if body.scopes.as_ref().is_some_and(|v| !v.iter().any(|s| s == "openid")) {
                return Err(bad("scopes must include 'openid'".into()));
            }
            Ok(Columns { issuer: body.issuer.trim_end_matches('/').to_owned(), client_id: body.client_id.clone(), secret: body.client_secret.clone(), scopes: body.scopes.clone(), groups_claim: body.groups_claim.clone(), ldap: None })
        }
        "ldap" => {
            let mut l = body.ldap.clone().ok_or_else(|| bad("ldap settings are required".into()))?;
            ldap::check(&l, !st.auth.cookie_secure).map_err(bad)?;
            let secret = l.bind_password.take();
            Ok(Columns { issuer: l.url.clone(), client_id: l.bind_dn.clone().unwrap_or_default(), secret, scopes: Some(vec![]), groups_claim: Some(l.group_name_attr.clone()), ldap: Some(sqlx::types::Json(l)) })
        }
        _ => Err(bad("kind must be oidc or ldap".into())),
    }
}

#[utoipa::path(get, path = "/v1/sso/providers", tag = "sso", security(("bearer" = [])), responses((status = 200, body = Vec<ProviderOut>)))]
pub async fn list_providers(State(st): State<AppState>, Authn(user): Authn) -> ApiResult<Json<Vec<ProviderOut>>> {
    user.require_global("sso:read")?;
    let rows: Vec<ProviderRow> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM sso_providers ORDER BY name")).fetch_all(&st.pool).await?;
    let mut out = Vec::new();
    for r in rows {
        out.push(provider_out(&st, r).await?);
    }
    Ok(Json(out))
}

#[utoipa::path(get, path = "/v1/sso/providers/{name}", tag = "sso", security(("bearer" = [])), params(("name" = String, Path)), responses((status = 200, body = ProviderOut), (status = 404)))]
pub async fn get_provider(State(st): State<AppState>, Authn(user): Authn, Path(name): Path<String>) -> ApiResult<Json<ProviderOut>> {
    user.require_global("sso:read")?;
    let r: Option<ProviderRow> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM sso_providers WHERE name = $1")).bind(&name).fetch_optional(&st.pool).await?;
    Ok(Json(provider_out(&st, r.ok_or_else(|| err(StatusCode::NOT_FOUND, "provider not found"))?).await?))
}

#[utoipa::path(post, path = "/v1/sso/providers", tag = "sso", security(("bearer" = [])), request_body = ProviderBody,
    responses((status = 201, body = ProviderOut), (status = 409), (status = 422)))]
pub async fn create_provider(State(st): State<AppState>, Authn(user): Authn, Json(body): Json<ProviderBody>) -> ApiResult<(StatusCode, Json<ProviderOut>)> {
    user.require_global("sso:write")?;
    crate::api::check_token(&body.name, "provider")?;
    let key = st.secrets_key.as_ref().ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "SSO needs DELBERT_SECRETS_KEY_FILE"))?;
    let kind = body.kind.as_deref().unwrap_or("oidc");
    let c = columns(&st, kind, &body)?;
    let secret = c.secret.as_deref().filter(|s| !s.is_empty()).map(|s| crate::secrets::seal(key, s.as_bytes())).transpose()?;
    let mut tx = st.pool.begin().await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO sso_providers (name, display_name, issuer, client_id, client_secret, scopes, groups_claim, require_mapping, enabled, kind, ldap) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id",
    )
    .bind(&body.name)
    .bind(&body.display_name)
    .bind(&c.issuer)
    .bind(&c.client_id)
    .bind(secret)
    .bind(c.scopes.clone().unwrap_or_else(|| vec!["openid".into(), "profile".into(), "email".into()]))
    .bind(c.groups_claim.as_deref().unwrap_or("groups"))
    .bind(body.require_mapping.unwrap_or(true))
    .bind(body.enabled.unwrap_or(true))
    .bind(kind)
    .bind(&c.ldap)
    .fetch_one(&mut *tx)
    .await?;
    set_mappings(&mut tx, id, &body.mappings).await?;
    audit::append(&mut tx, &NewEvent { tenant_id: None, actor: &user.username, action: "sso.create", target: Some(&body.name), outcome: "ok", details: json!({ "kind": kind, "issuer": c.issuer, "mappings": body.mappings.len() }) }).await?;
    tx.commit().await?;
    let r: ProviderRow = sqlx::query_as(&format!("SELECT {COLUMNS} FROM sso_providers WHERE id = $1")).bind(id).fetch_one(&st.pool).await?;
    Ok((StatusCode::CREATED, Json(provider_out(&st, r).await?)))
}

#[utoipa::path(put, path = "/v1/sso/providers/{name}", tag = "sso", security(("bearer" = [])), request_body = ProviderBody, params(("name" = String, Path)),
    responses((status = 204), (status = 404), (status = 422)))]
pub async fn update_provider(State(st): State<AppState>, Authn(user): Authn, Path(name): Path<String>, Json(body): Json<ProviderBody>) -> ApiResult<StatusCode> {
    user.require_global("sso:write")?;
    let key = st.secrets_key.as_ref().ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "SSO needs DELBERT_SECRETS_KEY_FILE"))?;
    let mut tx = st.pool.begin().await?;
    let row: Option<(Uuid, String)> = sqlx::query_as("SELECT id, kind FROM sso_providers WHERE name = $1 FOR UPDATE").bind(&name).fetch_optional(&mut *tx).await?;
    let (id, kind) = row.ok_or_else(|| err(StatusCode::NOT_FOUND, "provider not found"))?;
    let c = columns(&st, &kind, &body)?;
    sqlx::query("UPDATE sso_providers SET display_name = $2, issuer = $3, client_id = $4, ldap = $5 WHERE id = $1").bind(id).bind(&body.display_name).bind(&c.issuer).bind(&c.client_id).bind(&c.ldap).execute(&mut *tx).await?;
    if let Some(secret) = c.secret.as_deref() {
        let sealed = (!secret.is_empty()).then(|| crate::secrets::seal(key, secret.as_bytes())).transpose()?;
        sqlx::query("UPDATE sso_providers SET client_secret = $2 WHERE id = $1").bind(id).bind(sealed).execute(&mut *tx).await?;
    }
    if let Some(v) = &c.scopes {
        sqlx::query("UPDATE sso_providers SET scopes = $2 WHERE id = $1").bind(id).bind(v).execute(&mut *tx).await?;
    }
    if let Some(v) = &c.groups_claim {
        sqlx::query("UPDATE sso_providers SET groups_claim = $2 WHERE id = $1").bind(id).bind(v).execute(&mut *tx).await?;
    }
    if let Some(v) = body.require_mapping {
        sqlx::query("UPDATE sso_providers SET require_mapping = $2 WHERE id = $1").bind(id).bind(v).execute(&mut *tx).await?;
    }
    if let Some(v) = body.enabled {
        sqlx::query("UPDATE sso_providers SET enabled = $2 WHERE id = $1").bind(id).bind(v).execute(&mut *tx).await?;
    }
    set_mappings(&mut tx, id, &body.mappings).await?;
    audit::append(&mut tx, &NewEvent { tenant_id: None, actor: &user.username, action: "sso.update", target: Some(&name), outcome: "ok", details: json!({ "mappings": body.mappings.len(), "enabled": body.enabled }) }).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/v1/sso/providers/{name}", tag = "sso", security(("bearer" = [])), params(("name" = String, Path)),
    responses((status = 204), (status = 404), (status = 409, description = "Users still belong to it")))]
pub async fn delete_provider(State(st): State<AppState>, Authn(user): Authn, Path(name): Path<String>) -> ApiResult<StatusCode> {
    user.require_global("sso:write")?;
    let mut tx = st.pool.begin().await?;
    let n = sqlx::query("DELETE FROM sso_providers WHERE name = $1").bind(&name).execute(&mut *tx).await?.rows_affected();
    if n == 0 {
        return Err(err(StatusCode::NOT_FOUND, "provider not found"));
    }
    audit::append(&mut tx, &NewEvent { tenant_id: None, actor: &user.username, action: "sso.delete", target: Some(&name), outcome: "ok", details: json!({}) }).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
pub struct TestResult {
    pub ok: bool,
    pub detail: String,
}

#[utoipa::path(post, path = "/v1/sso/providers/{name}/test", tag = "sso", security(("bearer" = [])), params(("name" = String, Path)),
    responses((status = 200, body = TestResult), (status = 404)))]
pub async fn test_provider(State(st): State<AppState>, Authn(user): Authn, Path(name): Path<String>) -> ApiResult<Json<TestResult>> {
    user.require_global("sso:write")?;
    let p = load_provider(&st, &name, false).await?;
    if let Some(settings) = &p.ldap {
        let service = service_password(&st, &p)?;
        return Ok(Json(match ldap::probe(&settings.0, service.as_deref()).await {
            Ok(()) => TestResult { ok: true, detail: "connected, bound and read the user base".into() },
            Err(e) => TestResult { ok: false, detail: e },
        }));
    }
    Ok(Json(match client_for(&st, &p).await {
        Ok(_) => TestResult { ok: true, detail: "discovery and keys fetched".into() },
        Err(e) => TestResult { ok: false, detail: e.1 },
    }))
}

// --- login ---------------------------------------------------------------------------------

#[derive(Serialize, ToSchema)]
pub struct PublicProvider {
    pub name: String,
    pub display_name: String,
    /// `oidc`: a redirect (`/v1/auth/sso/{name}/login`); `ldap`: a name and password form
    /// (`POST /v1/auth/ldap/{name}/login`).
    pub kind: String,
}

#[utoipa::path(get, path = "/v1/auth/sso/providers", tag = "auth", responses((status = 200, body = Vec<PublicProvider>)))]
pub async fn public_providers(State(st): State<AppState>) -> ApiResult<Json<Vec<PublicProvider>>> {
    let rows: Vec<(String, String, String)> = sqlx::query_as("SELECT name, display_name, kind FROM sso_providers WHERE enabled ORDER BY display_name").fetch_all(&st.pool).await?;
    Ok(Json(rows.into_iter().map(|(name, display_name, kind)| PublicProvider { name, display_name, kind }).collect()))
}

async fn load_provider(st: &AppState, name: &str, must_be_enabled: bool) -> ApiResult<ProviderRow> {
    let r: Option<ProviderRow> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM sso_providers WHERE name = $1")).bind(name).fetch_optional(&st.pool).await?;
    r.filter(|p| p.enabled || !must_be_enabled).ok_or_else(|| err(StatusCode::NOT_FOUND, "provider not found"))
}

async fn oidc_provider(st: &AppState, name: &str) -> ApiResult<ProviderRow> {
    load_provider(st, name, true).await.ok().filter(|p| p.kind == "oidc").ok_or_else(|| err(StatusCode::NOT_FOUND, "provider not found"))
}

/// The LDAP service account's password, unsealed.
fn service_password(st: &AppState, p: &ProviderRow) -> ApiResult<Option<String>> {
    match (&p.client_secret, &st.secrets_key) {
        (Some(sealed), Some(key)) => Ok(Some(String::from_utf8_lossy(&crate::secrets::open(key, sealed)?).into_owned())),
        (Some(_), None) => Err(err(StatusCode::SERVICE_UNAVAILABLE, "SSO needs DELBERT_SECRETS_KEY_FILE")),
        _ => Ok(None),
    }
}

fn http_client() -> Result<oidc_reqwest::Client, ApiError> {
    // No redirects: following them is an SSRF vector the OIDC specification does not need.
    oidc_reqwest::ClientBuilder::new().redirect(oidc_reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(15)).build().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn client_for(st: &AppState, p: &ProviderRow) -> Result<CoreClient<openidconnect::EndpointSet, openidconnect::EndpointNotSet, openidconnect::EndpointNotSet, openidconnect::EndpointNotSet, openidconnect::EndpointMaybeSet, openidconnect::EndpointMaybeSet>, ApiError> {
    let http = http_client()?;
    let issuer = IssuerUrl::new(p.issuer.clone()).map_err(|e| err(StatusCode::BAD_GATEWAY, format!("invalid issuer: {e}")))?;
    let meta = CoreProviderMetadata::discover_async(issuer, &http).await.map_err(|e| err(StatusCode::BAD_GATEWAY, format!("discovery failed: {e}")))?;
    let secret = match (&p.client_secret, &st.secrets_key) {
        (Some(sealed), Some(key)) => Some(ClientSecret::new(String::from_utf8_lossy(&crate::secrets::open(key, sealed)?).into_owned())),
        _ => None,
    };
    let uri = redirect_uri(st, &p.name).ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "DELBERT_PUBLIC_URL is not set"))?;
    Ok(CoreClient::from_provider_metadata(meta, ClientId::new(p.client_id.clone()), secret).set_redirect_uri(RedirectUrl::new(uri).map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?))
}

#[utoipa::path(get, path = "/v1/auth/sso/{provider}/login", tag = "auth", params(("provider" = String, Path)),
    responses((status = 303, description = "Redirect to the identity provider"), (status = 404)))]
pub async fn start(State(st): State<AppState>, Path(provider): Path<String>) -> ApiResult<Redirect> {
    let p = oidc_provider(&st, &provider).await?;
    let client = client_for(&st, &p).await?;
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let mut req = client.authorize_url(AuthenticationFlow::<CoreResponseType>::AuthorizationCode, CsrfToken::new_random, Nonce::new_random).set_pkce_challenge(challenge);
    for s in p.scopes.iter().filter(|s| *s != "openid") {
        req = req.add_scope(Scope::new(s.clone()));
    }
    let (url, state, nonce) = req.url();
    sqlx::query("INSERT INTO sso_states (state_hash, provider_id, nonce, pkce_verifier) VALUES ($1, $2, $3, $4)")
        .bind(hash_token(state.secret()))
        .bind(p.id)
        .bind(nonce.secret())
        .bind(verifier.secret())
        .execute(&st.pool)
        .await?;
    sqlx::query("DELETE FROM sso_states WHERE created_at < now() - make_interval(mins => $1)").bind(STATE_MINUTES).execute(&st.pool).await?;
    Ok(Redirect::to(url.as_str()))
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Why a login was refused, for the audit trail and (briefly) the redirect.
fn refuse(st: &AppState, reason: &str) -> Response {
    let base = st.auth.ui_url.clone().unwrap_or_else(|| "/".into());
    let sep = if base.contains('?') { '&' } else { '?' };
    Redirect::to(&format!("{base}{sep}sso_error={}", reason.replace(' ', "+"))).into_response()
}

#[utoipa::path(get, path = "/v1/auth/sso/{provider}/callback", tag = "auth", params(("provider" = String, Path)),
    responses((status = 303, description = "Redirect to the UI with ?code= (or ?sso_error=)")))]
pub async fn callback(State(st): State<AppState>, ClientIp(ip): ClientIp, Path(provider): Path<String>, Query(q): Query<CallbackQuery>) -> ApiResult<Response> {
    let audit_denied = |reason: String| {
        let (st, provider, ip) = (st.clone(), provider.clone(), ip.clone());
        async move {
            if let Ok(mut tx) = st.pool.begin().await {
                let _ = audit::append(&mut tx, &NewEvent { tenant_id: None, actor: &format!("sso:{provider}"), action: "auth.sso", target: None, outcome: "denied", details: json!({ "reason": reason, "ip": ip }) }).await;
                let _ = tx.commit().await;
            }
        }
    };
    if let Some(e) = &q.error {
        audit_denied(format!("{e}: {}", q.error_description.clone().unwrap_or_default())).await;
        return Ok(refuse(&st, "the identity provider refused the login"));
    }
    let (Some(code), Some(state)) = (q.code, q.state) else { return Ok(refuse(&st, "invalid callback")) };

    // The state is single use and bound to this provider.
    let p = oidc_provider(&st, &provider).await?;
    let stored: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM sso_states WHERE state_hash = $1 AND provider_id = $2 AND created_at > now() - make_interval(mins => $3) RETURNING nonce, pkce_verifier",
    )
    .bind(hash_token(&state))
    .bind(p.id)
    .bind(STATE_MINUTES)
    .fetch_optional(&st.pool)
    .await?;
    let Some((nonce, verifier)) = stored else {
        audit_denied("unknown or expired state".into()).await;
        return Ok(refuse(&st, "login expired, try again"));
    };

    let identity = match fetch_identity(&st, &p, &code, &nonce, &verifier).await {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!("SSO login via {provider} failed: {}", e.1);
            audit_denied(e.1).await;
            return Ok(refuse(&st, "the identity token was not accepted"));
        }
    };
    match provision(&st, &p, &identity).await {
        Ok(user_id) => {
            let code = new_token();
            sqlx::query("INSERT INTO sso_codes (code_hash, user_id, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3))").bind(hash_token(&code)).bind(user_id).bind(CODE_SECONDS as f64).execute(&st.pool).await?;
            sqlx::query("DELETE FROM sso_codes WHERE expires_at < now()").execute(&st.pool).await?;
            let mut tx = st.pool.begin().await?;
            audit::append(&mut tx, &NewEvent { tenant_id: None, actor: &identity.username, action: "auth.sso", target: Some(&provider), outcome: "ok", details: json!({ "ip": ip, "groups": identity.groups.len() }) }).await?;
            tx.commit().await?;
            let base = st.auth.ui_url.clone().unwrap_or_else(|| "/".into());
            let sep = if base.contains('?') { '&' } else { '?' };
            Ok(Redirect::to(&format!("{base}{sep}code={code}")).into_response())
        }
        Err(e) => {
            audit_denied(format!("{}: {}", identity.username, e.1)).await;
            Ok(refuse(&st, &e.1))
        }
    }
}

struct Identity {
    subject: String,
    username: String,
    groups: HashSet<String>,
}

async fn fetch_identity(st: &AppState, p: &ProviderRow, code: &str, nonce: &str, verifier: &str) -> Result<Identity, ApiError> {
    let client = client_for(st, p).await?;
    let http = http_client()?;
    let token = client
        .exchange_code(AuthorizationCode::new(code.to_owned()))
        .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("token endpoint missing: {e}")))?
        .set_pkce_verifier(PkceCodeVerifier::new(verifier.to_owned()))
        .request_async(&http)
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("code exchange failed: {e}")))?;
    let id_token = openidconnect::TokenResponse::id_token(&token).ok_or_else(|| err(StatusCode::BAD_GATEWAY, "no ID token in the response"))?;
    let nonce = Nonce::new(nonce.to_owned());
    // Signature, issuer, audience, expiry and nonce are checked here.
    let claims = id_token.claims(&client.id_token_verifier(), &nonce).map_err(|e| err(StatusCode::BAD_GATEWAY, format!("ID token rejected: {e}")))?;
    let subject = claims.subject().as_str().to_owned();
    let username = claims
        .preferred_username()
        .map(|u| u.as_str().to_owned())
        .or_else(|| claims.email().map(|e| e.as_str().to_owned()))
        .unwrap_or_else(|| subject.clone());

    // The groups claim is not a standard one: read it from the (already verified) token payload.
    let raw = id_token.to_string();
    let payload = raw.split('.').nth(1).and_then(|s| data_encoding::BASE64URL_NOPAD.decode(s.trim_end_matches('=').as_bytes()).ok()).and_then(|b| serde_json::from_slice::<Value>(&b).ok()).unwrap_or(Value::Null);
    let groups = match &payload[&p.groups_claim] {
        Value::Array(a) => a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect(),
        Value::String(s) => HashSet::from([s.clone()]),
        _ => HashSet::new(),
    };
    Ok(Identity { subject, username, groups })
}

fn sanitize_username(raw: &str) -> String {
    let s: String = raw.chars().map(|c| if c.is_ascii_alphanumeric() || "._-@".contains(c) { c } else { '_' }).take(64).collect();
    if s.len() < 3 { format!("sso_{s}") } else { s }
}

/// Find or create the user for this identity and replace the roles the last login gave them.
async fn provision(st: &AppState, p: &ProviderRow, id: &Identity) -> Result<Uuid, ApiError> {
    let mut tx = st.pool.begin().await?;
    // Which roles do the user's groups give?
    let groups: Vec<String> = id.groups.iter().cloned().collect();
    let granted: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as("SELECT role_id, tenant_id FROM sso_mappings WHERE provider_id = $1 AND group_name = ANY($2)").bind(p.id).bind(&groups).fetch_all(&mut *tx).await?;
    if granted.is_empty() && p.require_mapping {
        // Someone removed from every group loses what earlier logins gave them, not just the next login.
        sqlx::query("DELETE FROM user_roles WHERE source = $3 AND user_id IN (SELECT id FROM users WHERE sso_provider_id = $1 AND sso_subject = $2)")
            .bind(p.id)
            .bind(&id.subject)
            .bind(format!("sso:{}", p.name))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Err(err(StatusCode::FORBIDDEN, "none of your groups is allowed to sign in"));
    }

    let existing: Option<(Uuid, bool)> = sqlx::query_as("SELECT id, active FROM users WHERE sso_provider_id = $1 AND sso_subject = $2 FOR UPDATE").bind(p.id).bind(&id.subject).fetch_optional(&mut *tx).await?;
    let user_id = match existing {
        Some((uid, active)) => {
            if !active {
                return Err(err(StatusCode::FORBIDDEN, "this account is disabled"));
            }
            uid
        }
        None => {
            let username = sanitize_username(&id.username);
            // A name that already exists is never adopted: linking by name would let anyone who can set
            // that attribute at the identity provider take over a local (possibly administrator) account.
            let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE username = $1)").bind(&username).fetch_one(&mut *tx).await?;
            if taken {
                return Err(err(StatusCode::CONFLICT, "an account with this name already exists; ask an administrator"));
            }
            // '!' is not a valid password hash: this account has no local password.
            let uid: Uuid = sqlx::query_scalar("INSERT INTO users (username, password_hash, sso_provider_id, sso_subject) VALUES ($1, '!sso', $2, $3) RETURNING id").bind(&username).bind(p.id).bind(&id.subject).fetch_one(&mut *tx).await?;
            audit::append(&mut tx, &NewEvent { tenant_id: None, actor: &format!("sso:{}", p.name), action: "user.create", target: Some(&username), outcome: "ok", details: json!({ "sso": p.name }) }).await?;
            uid
        }
    };
    let source = format!("sso:{}", p.name);
    sqlx::query("DELETE FROM user_roles WHERE user_id = $1 AND source = $2").bind(user_id).bind(&source).execute(&mut *tx).await?;
    for (role_id, tenant_id) in granted {
        sqlx::query("INSERT INTO user_roles (user_id, role_id, tenant_id, source) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING").bind(user_id).bind(role_id).bind(tenant_id).bind(&source).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(user_id)
}

#[derive(Deserialize, ToSchema)]
pub struct DirectoryLogin {
    pub username: String,
    pub password: String,
    /// Also set the session cookie and return a CSRF token.
    #[serde(default)]
    pub cookie: bool,
}

#[utoipa::path(post, path = "/v1/auth/ldap/{provider}/login", tag = "auth", params(("provider" = String, Path)), request_body = DirectoryLogin,
    description = "Log in with a directory (LDAP / Active Directory) account. Like `POST /v1/auth/login`: with MFA enrolled the session waits for the second factor (`mfa_required`).",
    responses((status = 200, body = LoginResponse), (status = 401, description = "Invalid credentials"), (status = 403, description = "No mapped group, or the account is disabled"),
        (status = 404), (status = 409, description = "A local account has this name"), (status = 429), (status = 502, description = "The directory is not reachable or misconfigured")))]
pub async fn ldap_login(State(st): State<AppState>, ClientIp(ip): ClientIp, headers: HeaderMap, Path(provider): Path<String>, Json(body): Json<DirectoryLogin>) -> ApiResult<Response> {
    use crate::auth::{password_session, record_attempt, throttled, too_many};
    let key = format!("ldap:{provider}:{}", body.username.chars().take(256).collect::<String>());
    let audit_login = |outcome: &'static str, details: Value| {
        let (st, actor) = (st.clone(), key.clone());
        async move {
            let mut tx = st.pool.begin().await?;
            audit::append(&mut tx, &NewEvent { tenant_id: None, actor: &actor, action: "auth.login", target: None, outcome, details }).await?;
            tx.commit().await?;
            Ok::<_, ApiError>(())
        }
    };
    if throttled(&st.pool, &key, &ip).await? {
        audit_login("throttled", json!({ "ip": ip })).await?;
        return Err(too_many());
    }
    let p = load_provider(&st, &provider, true).await.ok().filter(|p| p.kind == "ldap").ok_or_else(|| err(StatusCode::NOT_FOUND, "provider not found"))?;
    let settings = p.ldap.as_ref().map(|j| j.0.clone()).ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "LDAP settings missing"))?;
    let service = service_password(&st, &p)?;
    let found = match ldap::login(&settings, service.as_deref(), &body.username, &body.password).await {
        Ok(f) => f,
        Err(ldap::Failure::Denied) => {
            record_attempt(&st.pool, &key, &ip, false).await?;
            audit_login("denied", json!({ "ip": ip })).await?;
            return Err(err(StatusCode::UNAUTHORIZED, "invalid credentials"));
        }
        Err(ldap::Failure::Directory(e)) => {
            tracing::warn!("LDAP login via {provider} failed: {e}");
            audit_login("failed", json!({ "ip": ip, "reason": e })).await?;
            return Err(err(StatusCode::BAD_GATEWAY, "the directory is not available"));
        }
    };
    let identity = Identity { subject: found.subject, username: found.username, groups: found.groups };
    let user_id = match provision(&st, &p, &identity).await {
        Ok(u) => u,
        Err(e) => {
            record_attempt(&st.pool, &key, &ip, false).await?;
            audit_login("denied", json!({ "ip": ip, "reason": e.1 })).await?;
            return Err(e);
        }
    };
    let (username, mfa): (String, bool) = sqlx::query_as("SELECT username, totp_enabled FROM users WHERE id = $1").bind(user_id).fetch_one(&st.pool).await?;
    // With MFA the attempt counts as successful only after the second factor (as for local logins).
    if !mfa {
        record_attempt(&st.pool, &key, &ip, true).await?;
    }
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(|v| v.chars().take(200).collect::<String>());
    let tx = st.pool.begin().await?;
    password_session(&st, tx, user_id, mfa, &username, &ip, ua, body.cookie, json!({ "ip": ip, "cookie": body.cookie, "ldap": p.name, "groups": identity.groups.len() })).await
}

#[derive(Deserialize, ToSchema)]
pub struct ExchangeBody {
    pub code: String,
    /// Also set the session cookie and return a CSRF token.
    #[serde(default)]
    pub cookie: bool,
}

#[utoipa::path(post, path = "/v1/auth/sso/exchange", tag = "auth", request_body = ExchangeBody,
    responses((status = 200, body = LoginResponse), (status = 401, description = "Unknown, used or expired code")))]
pub async fn exchange(State(st): State<AppState>, ClientIp(ip): ClientIp, headers: HeaderMap, Json(body): Json<ExchangeBody>) -> ApiResult<Response> {
    let user: Option<Uuid> = sqlx::query_scalar("DELETE FROM sso_codes WHERE code_hash = $1 AND expires_at > now() RETURNING user_id").bind(hash_token(&body.code)).fetch_optional(&st.pool).await?;
    let user = user.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid or expired code"))?;
    // The account may have been disabled in the meantime.
    let active: bool = sqlx::query_scalar("SELECT active FROM users WHERE id = $1").bind(user).fetch_one(&st.pool).await?;
    if !active {
        return Err(err(StatusCode::UNAUTHORIZED, "invalid or expired code"));
    }
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(|v| v.chars().take(200).collect::<String>());
    let login = open_session(&st, user, &ip, ua, body.cookie).await?;
    let token = login.token.clone();
    let mut resp = Json(login).into_response();
    if body.cookie {
        set_session_cookie(&st, &mut resp, &token);
    }
    Ok(resp)
}
