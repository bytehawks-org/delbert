//! REST API of the Core (JSON). Everything except `/healthz`, `/v1/ca`, `/v1/auth/login`
//! and the API documentation requires a session token and the matching
//! permission (see `auth.rs`). Agents use the NATS path (`bus.rs`), not this API.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use delbert_wire::{EffectivePolicy, SCHEMA, Signer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, types::Uuid};
use utoipa::ToSchema;

use crate::{
    audit::{self, NewEvent},
    approval,
    auth::{self, Authn},
    compile::{self, Conflict, PolicyInput, Strategy},
};

/// What the status endpoint reports about audit export and retention.
#[derive(Clone, Default)]
pub struct AuditExport {
    /// `syslog` or `http`.
    pub sink: Option<String>,
    pub retention_days: Option<i32>,
}

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    /// Policy Signing Key for the `core` signing mode; `None` disables issuing.
    pub signer: Option<Arc<Signer>>,
    pub ttl_secs: i64,
    pub strategies: Arc<Vec<Strategy>>,
    /// Message bus for notifications; `None` runs the Core without NATS.
    pub bus: Option<crate::bus::Bus>,
    /// Closes the NATS connections of revoked agents and proxies (with the callout only).
    pub revoker: Option<Arc<crate::bus_auth::Revoker>>,
    /// Serve `/openapi.json` and `/swagger-ui`.
    pub docs: bool,
    /// Core key that seals tenant secrets at rest; `None` disables the secret store.
    pub secrets_key: Option<Arc<crate::secrets::SecretsKeys>>,
    /// Internal CA for enrollment; `None` disables enrollment.
    pub pki: Option<Arc<dyn delbert_pki::CertificateAuthority>>,
    /// Validity of agent certificates, in days.
    pub agent_cert_days: i64,
    /// NATS URL handed to agents at enrollment.
    pub public_nats_url: Option<String>,
    /// Where artifact content lives (local directory or S3-compatible).
    pub blobs: crate::blobs::Blobs,
    pub auth: AuthConfig,
    /// CA rotation (docs/ROTATION.md): other CA certificates (PEM) agents and proxies must trust,
    /// fingerprints they must forget, and "renew certificates issued before" (Unix seconds).
    pub ca_rotation: CaRotation,
    /// Signing-key rotation to announce to agents in every policy (docs/ROTATION.md).
    pub trust: Option<delbert_wire::TrustUpdate>,
    /// Keys agents should know at enrollment besides the active one.
    pub published_keys: Vec<delbert_wire::TrustedKey>,
    /// Former signing keys still needed to verify old audit anchors (`DELBERT_AUDIT_ANCHOR_KEYS`),
    /// kept apart from `published_keys` so that retiring a key on the agents does not
    /// invalidate the anchors it signed.
    pub audit_keys: Vec<delbert_wire::TrustedKey>,
    /// Dedicated key for the audit anchors (`DELBERT_AUDIT_SIGNING_KEY_FILE`); the policy-signing key is used when absent.
    pub audit_signer: Option<Arc<Signer>>,
    /// File each new audit anchor is appended to as an NDJSON line (`DELBERT_AUDIT_ANCHOR_FILE`).
    pub audit_anchor_file: Option<std::path::PathBuf>,
    /// SIEM sink and retention, as configured (for the status endpoint; the loops run from main).
    pub audit_export: AuditExport,
    /// Certificate expiry alert thresholds in days, largest first (`DELBERT_CERT_ALERT_DAYS`).
    pub cert_alert_days: Arc<Vec<i32>>,
    pub content: ContentConfig,
    /// Whether new tenants require policy approval (`DELBERT_APPROVAL_DEFAULT`).
    pub approval_default: bool,
    /// Hints that something changed, for the live status stream (`stream.rs`).
    pub changes: tokio::sync::broadcast::Sender<crate::stream::Change>,
}

#[derive(Clone, Debug, Default)]
pub struct CaRotation {
    pub extra_cas: Vec<String>,
    pub retire: Vec<String>,
    pub renew_issued_before: Option<i64>,
}

impl AppState {
    /// The key that signs audit anchors: the dedicated one if configured, else the policy-signing key.
    pub fn anchor_signer(&self) -> Option<Arc<Signer>> {
        self.audit_signer.clone().or_else(|| self.signer.clone())
    }

    /// Every public key an audit anchor may have been signed with: the current signers, the published
    /// and the retired-but-kept ones, so a switch of key does not invalidate older anchors.
    pub fn anchor_verifier(&self) -> delbert_wire::Verifier {
        let mut keys: Vec<delbert_wire::TrustedKey> = self.published_keys.iter().chain(&self.audit_keys).cloned().collect();
        keys.extend(self.signer.iter().map(|s| delbert_wire::TrustedKey { kid: s.kid().to_owned(), public_key: s.public_key_b64() }));
        audit::anchor_keys(self.audit_signer.as_deref(), &keys)
    }

    /// PEM bundle handed to enrolling components: the active CA first, then the announced ones.
    pub fn ca_bundle(&self) -> Option<String> {
        let ca = self.pki.as_ref()?;
        Some(std::iter::once(ca.cert_pem()).chain(self.ca_rotation.extra_cas.iter().map(String::as_str)).map(|p| format!("{}\n", p.trim())).collect())
    }
}

/// Where content sources live and what they may reach.
#[derive(Clone, Debug)]
pub struct ContentConfig {
    /// `directory` sources are names under this directory; git mirrors are kept in `<dir>/.git-mirrors`.
    pub dir: std::path::PathBuf,
    /// Tenant administrators may define git sources (the Core then fetches from URLs they choose).
    pub allow_tenant_git: bool,
    /// Allow `file://` remotes (tests and air-gapped local repositories).
    pub allow_file: bool,
    /// Poll due sources in the background.
    pub poll: bool,
}

impl Default for ContentConfig {
    fn default() -> Self {
        ContentConfig { dir: std::path::PathBuf::from("./data/content"), allow_tenant_git: false, allow_file: false, poll: false }
    }
}

/// Browser-session and login policy (docs/RBAC.md).
#[derive(Clone, Debug)]
pub struct AuthConfig {
    /// Add `Secure` to the session cookie (turn off only for plain-HTTP development).
    pub cookie_secure: bool,
    /// Take the client address from `X-Forwarded-For` (only behind trusted reverse proxies).
    pub trust_forwarded: bool,
    /// How many trusted reverse proxies append to `X-Forwarded-For`: the client is the entry that
    /// many from the right (1 = the address the single, nearest proxy saw). Entries further left are
    /// client-supplied and ignored. Only used with `trust_forwarded`.
    pub forwarded_hops: usize,
    /// Who must have a second factor.
    pub mfa: MfaPolicy,
    /// Public base URL of the Core (`https://delbert.example.com`): single sign-on redirect URIs.
    pub public_url: Option<String>,
    /// Where the browser lands after single sign-on, with `?code=` to exchange for a session.
    pub ui_url: Option<String>,
    /// Who may still use a local password.
    pub local_login: LocalLogin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalLogin {
    All,
    /// Only users with a global role (break-glass administrators); everybody else signs in via SSO.
    Admins,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MfaPolicy {
    /// Optional for everybody.
    Optional,
    /// Required for users with a global role.
    Admins,
    /// Required for everybody.
    All,
}

impl Default for AuthConfig {
    fn default() -> Self {
        AuthConfig { cookie_secure: true, trust_forwarded: false, forwarded_hops: 1, mfa: MfaPolicy::Optional, public_url: None, ui_url: None, local_login: LocalLogin::All }
    }
}

// --- errors -------------------------------------------------------------------------

/// Response headers for the JSON API: no caching of tokens, secrets lists or the audit trail by a
/// browser or an intermediary, no content sniffing, no rendering as a page. Headers a handler set
/// itself are kept.
async fn api_security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    use axum::http::HeaderValue;
    let docs = req.uri().path().starts_with("/swagger-ui") || req.uri().path() == "/openapi.json";
    let mut resp = next.run(req).await;
    if docs {
        return resp; // the documentation is a page with its own scripts
    }
    let h = resp.headers_mut();
    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("content-security-policy", "default-src 'none'; frame-ancestors 'none'"),
    ] {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    }
    resp
}

pub struct ApiError(pub StatusCode, pub String);

impl ApiError {
    fn new(status: StatusCode, msg: impl Into<String>) -> Self {
        ApiError(status, msg.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        if let Some(db) = e.as_database_error() {
            if db.is_unique_violation() {
                return ApiError::new(StatusCode::CONFLICT, "already exists");
            }
            if db.is_foreign_key_violation() {
                return ApiError::new(StatusCode::CONFLICT, "still in use");
            }
            // 22021: a NUL byte or invalid UTF-8 in a text value; 22P05: `\u0000` in a JSON value.
            // PostgreSQL cannot store them: the client sent bad data, not the server failed.
            if matches!(db.code().as_deref(), Some("22021" | "22P05")) {
                return ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "the request contains characters that cannot be stored (NUL)");
            }
        }
        tracing::error!("database error: {e}");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

impl From<audit::AuditError> for ApiError {
    fn from(e: audit::AuditError) -> Self {
        if let audit::AuditError::Db(db) = e {
            return db.into();
        }
        tracing::error!("audit error: {e}");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

// --- router ----------------------------------------------------------------------------

pub fn router(state: AppState) -> Router {
    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/ca", get(ca_certificate))
        .route("/v1/auth/login", post(auth::login))
        .route("/v1/auth/logout", post(auth::logout))
        .route("/v1/content/sources", get(crate::content::list_sources).post(crate::content::create_source))
        .route("/v1/content/sources/{name}", get(crate::content::get_source).put(crate::content::update_source).delete(crate::content::delete_source))
        .route("/v1/content/sources/{name}/sync", post(crate::content::sync_now))
        .route("/v1/content/sources/{name}/files", get(crate::content::tree))
        .route("/v1/content/sources/{name}/file", get(crate::content::file))
        .route("/v1/content/sources/{name}/validate", post(crate::content::validate))
        .route("/v1/content/sources/{name}/commits", post(crate::content::commit))
        .route("/v1/content/sources/{name}/snapshots", get(crate::content::list_snapshots))
        .route("/v1/content/sources/{name}/snapshots/{id}", get(crate::content::get_snapshot))
        .route("/v1/auth/mfa", post(auth::complete_mfa))
        .route("/v1/auth/sso/providers", get(crate::sso::public_providers))
        .route("/v1/auth/sso/exchange", post(crate::sso::exchange))
        .route("/v1/auth/ldap/{provider}/login", post(crate::sso::ldap_login))
        .route("/v1/auth/sso/{provider}/login", get(crate::sso::start))
        .route("/v1/auth/sso/{provider}/callback", get(crate::sso::callback))
        .route("/v1/sso/providers", get(crate::sso::list_providers).post(crate::sso::create_provider))
        .route("/v1/sso/providers/{name}", get(crate::sso::get_provider).put(crate::sso::update_provider).delete(crate::sso::delete_provider))
        .route("/v1/sso/providers/{name}/test", post(crate::sso::test_provider))
        .route("/v1/me/mfa/enroll", post(auth::mfa_enroll))
        .route("/v1/me/mfa/confirm", post(auth::mfa_confirm))
        .route("/v1/me/mfa/disable", post(auth::mfa_disable))
        .route("/v1/me/tokens", get(auth::list_tokens).post(auth::create_token))
        .route("/v1/me/tokens/{id}", axum::routing::delete(auth::revoke_token))
        .route("/v1/me/sessions", get(auth::my_sessions))
        .route("/v1/me/sessions/{id}", axum::routing::delete(auth::revoke_session))
        .route("/v1/users/{username}/mfa", axum::routing::delete(auth::admin_reset_mfa))
        .route("/v1/users/{username}/sessions", axum::routing::delete(auth::admin_revoke_sessions))
        .route("/v1/stream", get(crate::stream::events))
        .route("/v1/overview", get(crate::overview::overview))
        .route("/v1/me", get(auth::me))
        .route("/v1/users", get(auth::list_users).post(auth::create_user))
        .route("/v1/users/{username}", put(auth::update_user).delete(auth::delete_user))
        .route("/v1/permissions", get(auth::list_permissions))
        .route("/v1/roles", get(auth::list_roles).post(auth::create_role))
        .route("/v1/roles/{name}", put(auth::update_role).delete(auth::delete_role))
        .route("/v1/tenants/{tenant}/assignments", get(auth::list_tenant_assignments))
        .route("/v1/tenants/{tenant}/assignments/{username}", put(auth::set_tenant_assignments))
        .route("/v1/enroll", post(crate::enroll::enroll))
        .route("/v1/proxies", get(crate::proxies::list_proxies).post(crate::proxies::create_proxy))
        .route("/v1/proxies/enroll", post(crate::proxies::enroll_proxy))
        .route("/v1/proxies/{site}/renew", post(crate::proxies::renew_proxy))
        .route("/v1/proxies/{name}", axum::routing::delete(crate::proxies::delete_proxy))
        .route("/v1/proxy/enroll-agent", post(crate::proxies::proxy_enroll_agent))
        .route("/v1/proxy/{site}/artifacts/{tenant}/{name}", get(crate::proxies::proxy_artifact))
        .route("/v1/secrets/key", get(crate::secrets::key_status))
        .route("/v1/secrets/reseal", post(crate::secrets::reseal))
        .route("/v1/tenants/{tenant}/secrets", get(crate::secrets::list_secrets))
        .route("/v1/tenants/{tenant}/secrets/{name}", get(crate::secrets::get_secret).put(crate::secrets::put_secret).delete(crate::secrets::delete_secret))
        .route("/v1/tenants/{tenant}/secrets/{name}/generate", post(crate::secrets::generate_secret))
        .route("/v1/tenants/{tenant}/secrets/{name}/rollback", post(crate::secrets::rollback_secret))
        .route("/v1/tenants/{tenant}/secrets/{name}/usage", get(crate::secrets::secret_usage))
        .route("/v1/tenants/{tenant}/secrets/{name}/import", post(crate::tls_central::import_secret))
        .route("/v1/tenants/{tenant}/secrets/{name}/acme", get(crate::tls_central::get_secret_acme).put(crate::tls_central::put_secret_acme).delete(crate::tls_central::delete_secret_acme))
        .route("/v1/tenants/{tenant}/secrets/{name}/acme/renew", post(crate::tls_central::renew_secret_acme))
        .route("/v1/tenants/{tenant}/artifacts", get(crate::artifacts::list_artifacts))
        .route(
            "/v1/tenants/{tenant}/artifacts/{name}",
            put(crate::artifacts::put_artifact).delete(crate::artifacts::delete_artifact).layer(axum::extract::DefaultBodyLimit::max(crate::artifacts::MAX_ARTIFACT_BYTES + 1024)),
        )
        .route("/v1/agent/{tenant}/{agent}/artifacts/{name}", get(crate::artifacts::agent_download))
        .route("/v1/globals/artifacts", get(crate::artifacts::list_global_artifacts))
        .route("/v1/globals/variables", get(crate::variables::list_global))
        .route("/v1/globals/variables/{name}", put(crate::variables::put_global).delete(crate::variables::delete_global))
        .route("/v1/globals/settings", get(crate::changes::get_global_settings).put(crate::changes::put_global_settings))
        .route("/v1/globals/changes", get(crate::changes::list_global_changes))
        .route("/v1/globals/changes/{id}", get(crate::changes::get_global_change))
        .route("/v1/globals/changes/{id}/content", get(crate::changes::global_change_content))
        .route("/v1/globals/changes/{id}/approve", post(crate::changes::approve_global_change))
        .route("/v1/globals/changes/{id}/reject", post(crate::changes::reject_global_change))
        .route("/v1/globals/changes/{id}/withdraw", post(crate::changes::withdraw_global_change))
        .route("/v1/tenants/{tenant}/changes", get(crate::changes::list_tenant_changes))
        .route("/v1/tenants/{tenant}/changes/{id}", get(crate::changes::get_tenant_change))
        .route("/v1/tenants/{tenant}/changes/{id}/content", get(crate::changes::tenant_change_content))
        .route("/v1/tenants/{tenant}/changes/{id}/approve", post(crate::changes::approve_tenant_change))
        .route("/v1/tenants/{tenant}/changes/{id}/reject", post(crate::changes::reject_tenant_change))
        .route("/v1/tenants/{tenant}/changes/{id}/withdraw", post(crate::changes::withdraw_tenant_change))
        .route("/v1/users/{username}/tokens", get(crate::auth::list_user_tokens).post(crate::auth::create_user_token))
        .route("/v1/users/{username}/tokens/{id}", axum::routing::delete(crate::auth::revoke_user_token))
        .route("/v1/tenants/{tenant}/variables", get(crate::variables::list_variables))
        .route("/v1/tenants/{tenant}/variables/{name}", put(crate::variables::put_variable).delete(crate::variables::delete_variable))
        .route("/v1/tenants/{tenant}/agents/{agent}/variables", get(crate::variables::resolved))
        .route("/v1/tenants/{tenant}/agents/{agent}/render", get(crate::variables::render))
        .route(
            "/v1/globals/artifacts/{name}",
            put(crate::artifacts::put_global_artifact).delete(crate::artifacts::delete_global_artifact).layer(axum::extract::DefaultBodyLimit::max(crate::artifacts::MAX_ARTIFACT_BYTES + 1024)),
        )
        .route("/v1/tenants/{tenant}/enrollment-keys", get(crate::enroll::list_keys).post(crate::enroll::create_key))
        .route("/v1/tenants/{tenant}/enrollment-keys/{id}", axum::routing::delete(crate::enroll::revoke_key))
        .route("/v1/tenants", get(list_tenants).post(create_tenant))
        .route("/v1/tenants/{tenant}", axum::routing::delete(archive_tenant))
        .route("/v1/tenants/{tenant}/agents", get(list_agents).post(create_agent))
        .route("/v1/tenants/{tenant}/agents/{agent}", put(update_agent).delete(delete_agent))
        .route("/v1/tenants/{tenant}/agents/{agent}/effective", get(effective))
        .route("/v1/tenants/{tenant}/certificates", get(crate::certinv::list_certificates))
        .route("/v1/tenants/{tenant}/certificates/{id}", axum::routing::delete(crate::certinv::forget_certificate))
        .route("/v1/tenants/{tenant}/acme-issuers", get(crate::acme_issuers::list_acme_issuers))
        .route(
            "/v1/tenants/{tenant}/acme-issuers/{name}",
            get(crate::acme_issuers::get_acme_issuer).put(crate::acme_issuers::put_acme_issuer).delete(crate::acme_issuers::delete_acme_issuer),
        )
        .route("/v1/tenants/{tenant}/agents/{agent}/remediation/force", post(crate::remediation::force).delete(crate::remediation::cancel))
        .route("/v1/tenants/{tenant}/policies", get(list_policies).post(create_policy))
        .route("/v1/tenants/{tenant}/policies/validate", post(validate_policy_dry_run))
        .route("/v1/tenants/{tenant}/policies/{name}", get(get_policy).delete(delete_policy))
        .route("/v1/tenants/{tenant}/settings", get(approval::get_settings).put(approval::put_settings))
        .route("/v1/tenants/{tenant}/resolutions", get(crate::resolutions::list).post(crate::resolutions::create))
        .route("/v1/tenants/{tenant}/resolutions/{id}", axum::routing::put(crate::resolutions::update).delete(crate::resolutions::delete))
        .route("/v1/tenants/{tenant}/resolutions/{id}/approve", post(crate::resolutions::approve))
        .route("/v1/tenants/{tenant}/policies/{name}/versions", get(approval::list_versions))
        .route("/v1/tenants/{tenant}/policies/{name}/versions/{version}", get(approval::get_version))
        .route("/v1/tenants/{tenant}/policies/{name}/versions/{version}/submit", post(approval::submit))
        .route("/v1/tenants/{tenant}/policies/{name}/versions/{version}/approve", post(approval::approve))
        .route("/v1/tenants/{tenant}/policies/{name}/versions/{version}/reject", post(approval::reject))
        .route("/v1/tenants/{tenant}/policies/{name}/versions/{version}/activate", post(approval::activate))
        .route("/v1/tenants/{tenant}/policies/{name}/versions/{version}/rollback", post(approval::rollback))
        .route("/v1/signing/keys", get(crate::signing::status))
        .route("/v1/pki/ca", get(crate::signing::ca_status))
        .route("/v1/pki/crl", get(crate::crl::crl))
        .route("/v1/tenants/{tenant}/deliveries", get(crate::deliveries::list))
        .route("/v1/tenants/{tenant}/deliveries/{name}", get(crate::deliveries::get).put(crate::deliveries::put).delete(crate::deliveries::delete))
        .route("/v1/agent/{tenant}/{agent}/deliveries/{name}", get(crate::deliveries::fetch))
        .route("/v1/agent/{tenant}/{agent}/events", post(crate::agent_events::post))
        .route("/v1/audit", get(crate::audit_api::list))
        .route("/v1/audit/export", get(crate::audit_api::export))
        .route("/v1/audit/verify", get(audit_verify))
        .route("/v1/audit/anchors", get(audit_anchors).post(audit_anchor_now))
        .route("/v1/audit/siem", get(crate::siem::export_status));
    if state.docs {
        app = app.merge(crate::openapi::docs());
    }
    app.layer(axum::middleware::from_fn(api_security_headers)).with_state(state)
}

/// The CA certificates of this installation (PEM). Public on purpose: a certificate is not a
/// secret, and a new agent that has only a fingerprint (`--ca-sha256`) fetches it here before it
/// can trust this server; it accepts only the certificate whose SHA-256 matches.
#[utoipa::path(get, path = "/v1/ca", tag = "system", responses((status = 200, description = "PEM bundle of the CA certificates", content_type = "application/x-pem-file", body = String), (status = 404, description = "No CA configured")))]
pub async fn ca_certificate(State(st): State<AppState>) -> axum::response::Response {
    use axum::response::IntoResponse;
    match st.ca_bundle() {
        Some(pem) => ([(axum::http::header::CONTENT_TYPE, "application/x-pem-file")], pem).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[utoipa::path(get, path = "/healthz", tag = "system", responses((status = 200, description = "OK"), (status = 503, description = "Database unavailable")))]
pub async fn healthz(State(st): State<AppState>) -> (StatusCode, Json<Value>) {
    match sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&st.pool).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "status": "ok" }))),
        Err(e) => {
            tracing::error!("health check failed: {e}");
            (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "status": "database unavailable" })))
        }
    }
}

// --- helpers ---------------------------------------------------------------------------

/// Names used in URLs and signed policies.
fn valid_name(name: &str) -> bool {
    (1..=128).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

/// Names that become NATS subject tokens (tenants, agents): no dots or wildcards.
pub(crate) fn check_token(name: &str, what: &str) -> ApiResult<()> {
    if valid_name(name) && !name.contains('.') {
        Ok(())
    } else {
        Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("invalid {what} name (1-128 of letters, digits, - _)")))
    }
}

pub(crate) fn check_name(name: &str, what: &str) -> ApiResult<()> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("invalid {what} name (1-128 of letters, digits, - _ .)")))
    }
}

pub(crate) async fn tenant_id(pool: &PgPool, name: &str) -> ApiResult<Uuid> {
    sqlx::query_scalar("SELECT id FROM tenants WHERE name = $1 AND archived_at IS NULL")
        .bind(name)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "tenant not found"))
}

/// Tell one agent to pull again (best effort: the periodic pull is the safety net).
pub(crate) async fn notify_agent(st: &AppState, tenant: &str, agent: &str) {
    if let Some(bus) = &st.bus {
        bus.notify(tenant, agent).await;
    }
}

/// Tell the proxy that serves this agent (if any) that its list of agents changed.
pub(crate) async fn notify_proxy_of(st: &AppState, tenant: &str, agent: &str) {
    let Some(bus) = &st.bus else { return };
    let site: Result<Option<String>, _> = sqlx::query_scalar(
        "SELECT p.name FROM agents a JOIN tenants t ON t.id = a.tenant_id JOIN proxies p ON p.id = a.proxy_id WHERE t.name = $1 AND a.name = $2",
    )
    .bind(tenant)
    .bind(agent)
    .fetch_optional(&st.pool)
    .await;
    if let Ok(Some(site)) = site {
        bus.notify_proxy(&site).await;
    }
}

/// Policies are tenant-wide, so every agent of the tenant is told to pull.
pub(crate) async fn notify_tenant(st: &AppState, tenant: &str, tenant_id: Uuid) {
    let Some(bus) = &st.bus else { return };
    match sqlx::query_scalar::<_, String>("SELECT name FROM agents WHERE tenant_id = $1").bind(tenant_id).fetch_all(&st.pool).await {
        Ok(agents) => {
            for agent in agents {
                bus.notify(tenant, &agent).await;
            }
        }
        Err(e) => tracing::warn!("cannot list agents to notify: {e}"),
    }
}

/// A change that concerns every tenant (global artifacts and variables): all agents pull.
pub(crate) async fn notify_all(st: &AppState) {
    let Some(bus) = &st.bus else { return };
    match sqlx::query_as::<_, (String, String)>("SELECT t.name, a.name FROM agents a JOIN tenants t ON t.id = a.tenant_id WHERE t.archived_at IS NULL").fetch_all(&st.pool).await {
        Ok(agents) => {
            for (tenant, agent) in agents {
                bus.notify(&tenant, &agent).await;
            }
        }
        Err(e) => tracing::warn!("cannot list agents to notify: {e}"),
    }
}

// --- tenants ---------------------------------------------------------------------------

#[derive(Deserialize, ToSchema)]
pub struct NewTenant {
    pub name: String,
}

#[derive(Serialize, ToSchema)]
pub struct TenantOut {
    pub id: String,
    pub name: String,
}

#[utoipa::path(post, path = "/v1/tenants", tag = "tenants", security(("bearer" = [])), request_body = NewTenant,
    responses((status = 201, body = TenantOut), (status = 409, description = "Already exists"), (status = 422)))]
pub async fn create_tenant(State(st): State<AppState>, Authn(user): Authn, Json(body): Json<NewTenant>) -> ApiResult<(StatusCode, Json<TenantOut>)> {
    user.require_global("tenants:create")?;
    check_token(&body.name, "tenant")?;
    let mut tx = st.pool.begin().await?;
    let id: Uuid = sqlx::query_scalar("INSERT INTO tenants (name, approval_required) VALUES ($1, $2) RETURNING id").bind(&body.name).bind(st.approval_default).fetch_one(&mut *tx).await?;
    audit::append(&mut tx, &NewEvent { tenant_id: Some(id), actor: &user.username, action: "tenant.create", target: Some(&body.name), outcome: "ok", details: json!({}) }).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(TenantOut { id: id.to_string(), name: body.name })))
}

/// Archives a tenant (see migration `0018`): it needs `tenants:delete`, a tenant without agents, and it
/// revokes what could still reach it (enrollment keys, tenant-scoped API tokens, role assignments)
/// and stops its tenant-owned content sources. Audit events and policy versions are kept.
#[utoipa::path(delete, path = "/v1/tenants/{tenant}", tag = "tenants", security(("bearer" = [])), params(("tenant" = String, Path)),
    responses((status = 204), (status = 403), (status = 404), (status = 409, description = "The tenant still has agents")))]
pub async fn archive_tenant(State(st): State<AppState>, Authn(user): Authn, Path(tenant): Path<String>) -> ApiResult<StatusCode> {
    user.require_global("tenants:delete")?;
    let tid = tenant_id(&st.pool, &tenant).await?;
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT id FROM tenants WHERE id = $1 FOR UPDATE").bind(tid).execute(&mut *tx).await?;
    let agents: i64 = sqlx::query_scalar("SELECT count(*) FROM agents WHERE tenant_id = $1").bind(tid).fetch_one(&mut *tx).await?;
    if agents > 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("the tenant still has {agents} agent(s): delete them first")));
    }
    sqlx::query("UPDATE tenants SET archived_at = now() WHERE id = $1").bind(tid).execute(&mut *tx).await?;
    sqlx::query("UPDATE enrollment_keys SET revoked = true WHERE tenant_id = $1").bind(tid).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM api_tokens WHERE tenant_id = $1").bind(tid).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM user_roles WHERE tenant_id = $1").bind(tid).execute(&mut *tx).await?;
    sqlx::query("UPDATE content_sources SET enabled = false WHERE tenant_id = $1").bind(tid).execute(&mut *tx).await?;
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action: "tenant.archive", target: Some(&tenant), outcome: "ok", details: json!({}) }).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/v1/tenants", tag = "tenants", security(("bearer" = [])), responses((status = 200, body = Vec<TenantOut>)))]
pub async fn list_tenants(State(st): State<AppState>, Authn(user): Authn) -> ApiResult<Json<Vec<TenantOut>>> {
    // Only the tenants the caller can reach (all of them for a global grant).
    let rows: Vec<(Uuid, String)> = match user.tenants_with("tenants:read") {
        None => sqlx::query_as("SELECT id, name FROM tenants WHERE archived_at IS NULL ORDER BY name").fetch_all(&st.pool).await?,
        Some(ids) => sqlx::query_as("SELECT id, name FROM tenants WHERE id = ANY($1) AND archived_at IS NULL ORDER BY name").bind(ids).fetch_all(&st.pool).await?,
    };
    Ok(Json(rows.into_iter().map(|(id, name)| TenantOut { id: id.to_string(), name }).collect()))
}

// --- agents ----------------------------------------------------------------------------

#[derive(Deserialize, ToSchema)]
pub struct NewAgent {
    pub name: String,
    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct AgentUpdate {
    pub groups: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct AgentOut {
    pub name: String,
    pub groups: Vec<String>,
    /// Version of the last compiled policy for this agent.
    pub effective_version: i64,
    /// Version the agent reported applying.
    pub reported_version: Option<i64>,
    pub compliant: Option<bool>,
    /// Unix seconds of the last report.
    pub reported_at: Option<i64>,
    /// Proxy that serves this agent, if it enrolled through one.
    pub proxy: Option<String>,
    /// Host facts the agent reported about itself (OS family, distribution, version, kernel,
    /// hostname, domain, IPs): informational, never used for a decision. Absent until reported.
    pub facts: Option<serde_json::Value>,
    /// Unix seconds when the facts were last received.
    pub facts_at: Option<i64>,
    /// Present while the agent is inconsistent with its policy: a failed update was rolled back
    /// (or its services stopped) and the failed version is quarantined. `state`, `failed_version`,
    /// `running_version`, `resource`, `reason`, `at`, `steps`, `forced_kill`.
    pub remediation: Option<serde_json::Value>,
    /// A force (release of the quarantined version) was decided and the agent has not obeyed it yet.
    pub force_pending: bool,
}

#[utoipa::path(post, path = "/v1/tenants/{tenant}/agents", tag = "agents", security(("bearer" = [])), request_body = NewAgent,
    params(("tenant" = String, Path)), responses((status = 201, body = AgentOut), (status = 404), (status = 409), (status = 422)))]
pub async fn create_agent(State(st): State<AppState>, Authn(user): Authn, Path(tenant): Path<String>, Json(body): Json<NewAgent>) -> ApiResult<(StatusCode, Json<AgentOut>)> {
    check_token(&body.name, "agent")?;
    body.groups.iter().try_for_each(|g| check_name(g, "group"))?;
    let tid = user.tenant(&st.pool, &tenant, "agents:write").await?;
    let mut tx = st.pool.begin().await?;
    sqlx::query("INSERT INTO agents (tenant_id, name, groups) VALUES ($1, $2, $3)").bind(tid).bind(&body.name).bind(&body.groups).execute(&mut *tx).await?;
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action: "agent.create", target: Some(&body.name), outcome: "ok", details: json!({ "groups": body.groups }) }).await?;
    tx.commit().await?;
    notify_agent(&st, &tenant, &body.name).await;
    Ok((StatusCode::CREATED, Json(AgentOut { name: body.name, groups: body.groups, effective_version: 0, reported_version: None, compliant: None, reported_at: None, proxy: None, facts: None, facts_at: None, remediation: None, force_pending: false })))
}

/// Keyset paging of a list ordered by name: `?limit=100&after=<last name of the previous page>`.
/// A list that grows with the fleet is never returned without a bound: without `limit` the cap
/// is [`Page::MAX`]. When more rows exist the response carries `X-Next-After`, the value to pass
/// as `after`; the body stays a plain array, so a client that does not page keeps working.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Page {
    /// Most rows to return (1 to 10000; default 10000).
    pub limit: Option<i64>,
    /// Return the rows whose name sorts after this one.
    pub after: Option<String>,
}

impl Page {
    pub const MAX: i64 = 10_000;
    pub const NEXT_HEADER: &'static str = "x-next-after";

    pub fn limit(&self) -> i64 {
        self.limit.unwrap_or(Self::MAX).clamp(1, Self::MAX)
    }

    /// Cut `rows` (fetched with `limit() + 1`) to the page and say where the next one starts.
    pub fn cut<T>(&self, rows: &mut Vec<T>, name: impl Fn(&T) -> &str) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        if rows.len() as i64 > self.limit() {
            rows.truncate(self.limit() as usize);
            // Names are restricted to header-safe characters; an odd one simply gets no header.
            if let Some(value) = rows.last().and_then(|r| axum::http::HeaderValue::from_str(name(r)).ok()) {
                headers.insert(Self::NEXT_HEADER, value);
            }
        }
        headers
    }
}

/// Keyset paging of a history, newest first, by a number that only grows (a version, an id):
/// `?limit=50&after=<last number of the previous page>` returns the rows *older* than `after`.
/// Without `limit` the cap is [`Page::MAX`]; `X-Next-After` says where the next page starts.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SeqPage {
    /// Most rows to return (1 to 10000; default 10000).
    pub limit: Option<i64>,
    /// Return the rows older (lower number) than this one.
    pub after: Option<i64>,
}

impl SeqPage {
    pub fn limit(&self) -> i64 {
        self.limit.unwrap_or(Page::MAX).clamp(1, Page::MAX)
    }

    /// Upper bound (exclusive) for the query: `i64::MAX` on the first page.
    pub fn below(&self) -> i64 {
        self.after.unwrap_or(i64::MAX)
    }

    /// Cut `rows` (fetched with `limit() + 1`) to the page and say where the next one starts.
    pub fn cut<T>(&self, rows: &mut Vec<T>, seq: impl Fn(&T) -> i64) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        if rows.len() as i64 > self.limit() {
            rows.truncate(self.limit() as usize);
            if let Some(last) = rows.last() {
                headers.insert(Page::NEXT_HEADER, axum::http::HeaderValue::from(seq(last)));
            }
        }
        headers
    }
}

/// Filters of the agents list.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AgentFilter {
    /// Only agents in this group.
    pub group: Option<String>,
    /// Only agents whose last report was compliant (`true`) or not (`false`); agents that never
    /// reported match neither.
    pub compliant: Option<bool>,
}

#[utoipa::path(get, path = "/v1/tenants/{tenant}/agents", tag = "agents", security(("bearer" = [])),
    params(("tenant" = String, Path), Page, AgentFilter), responses((status = 200, body = Vec<AgentOut>, headers(("x-next-after" = String, description = "Present when more agents exist: pass it as `after`"))), (status = 404)))]
pub async fn list_agents(
    State(st): State<AppState>,
    Authn(user): Authn,
    Path(tenant): Path<String>,
    axum::extract::Query(page): axum::extract::Query<Page>,
    axum::extract::Query(filter): axum::extract::Query<AgentFilter>,
) -> ApiResult<(axum::http::HeaderMap, Json<Vec<AgentOut>>)> {
    let tid = user.tenant(&st.pool, &tenant, "agents:read").await?;
    let rows: Vec<(String, Vec<String>, i64, Option<i64>, Option<bool>, Option<i64>, Option<String>, Option<serde_json::Value>, Option<i64>, Option<serde_json::Value>, bool)> = sqlx::query_as(
        "SELECT a.name, a.groups, a.effective_version, r.version, r.compliant, (EXTRACT(EPOCH FROM r.received_at))::bigint, p.name, r.facts, (EXTRACT(EPOCH FROM r.facts_at))::bigint, \
                CASE WHEN jsonb_typeof(r.report->'remediation') = 'object' THEN r.report->'remediation' END, \
                COALESCE(a.force_id IS NOT NULL AND COALESCE((r.report->'remediation'->>'at')::bigint, 0) <= EXTRACT(EPOCH FROM a.forced_at), false) \
         FROM agents a LEFT JOIN agent_reports r ON r.agent_id = a.id LEFT JOIN proxies p ON p.id = a.proxy_id \
         WHERE a.tenant_id = $1 AND ($2::text IS NULL OR a.name > $2) \
           AND ($4::text IS NULL OR $4 = ANY(a.groups)) AND ($5::boolean IS NULL OR r.compliant = $5) \
         ORDER BY a.name LIMIT $3",
    )
    .bind(tid)
    .bind(page.after.as_deref())
    .bind(page.limit() + 1)
    .bind(filter.group.as_deref())
    .bind(filter.compliant)
    .fetch_all(&st.pool)
    .await?;
    let mut agents: Vec<AgentOut> = rows
        .into_iter()
        .map(|(name, groups, effective_version, reported_version, compliant, reported_at, proxy, facts, facts_at, remediation, force_pending)| AgentOut { name, groups, effective_version, reported_version, compliant, reported_at, proxy, facts, facts_at, remediation, force_pending })
        .collect();
    let headers = page.cut(&mut agents, |a| &a.name);
    Ok((headers, Json(agents)))
}

#[utoipa::path(put, path = "/v1/tenants/{tenant}/agents/{agent}", tag = "agents", security(("bearer" = [])), request_body = AgentUpdate,
    params(("tenant" = String, Path), ("agent" = String, Path)), responses((status = 204), (status = 404), (status = 422)))]
pub async fn update_agent(State(st): State<AppState>, Authn(user): Authn, Path((tenant, agent)): Path<(String, String)>, Json(body): Json<AgentUpdate>) -> ApiResult<StatusCode> {
    body.groups.iter().try_for_each(|g| check_name(g, "group"))?;
    let tid = user.tenant(&st.pool, &tenant, "agents:write").await?;
    let mut tx = st.pool.begin().await?;
    let n = sqlx::query("UPDATE agents SET groups = $3 WHERE tenant_id = $1 AND name = $2").bind(tid).bind(&agent).bind(&body.groups).execute(&mut *tx).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "agent not found"));
    }
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action: "agent.update", target: Some(&agent), outcome: "ok", details: json!({ "groups": body.groups }) }).await?;
    tx.commit().await?;
    notify_agent(&st, &tenant, &agent).await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/v1/tenants/{tenant}/agents/{agent}", tag = "agents", security(("bearer" = [])),
    params(("tenant" = String, Path), ("agent" = String, Path)), responses((status = 204), (status = 404)))]
pub async fn delete_agent(State(st): State<AppState>, Authn(user): Authn, Path((tenant, agent)): Path<(String, String)>) -> ApiResult<StatusCode> {
    let tid = user.tenant(&st.pool, &tenant, "agents:write").await?;
    let site: Option<String> = sqlx::query_scalar("SELECT p.name FROM agents a JOIN proxies p ON p.id = a.proxy_id WHERE a.tenant_id = $1 AND a.name = $2").bind(tid).bind(&agent).fetch_optional(&st.pool).await?;
    let mut tx = st.pool.begin().await?;
    let n = sqlx::query("DELETE FROM agents WHERE tenant_id = $1 AND name = $2").bind(tid).bind(&agent).execute(&mut *tx).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "agent not found"));
    }
    let revoked = crate::crl::revoke(&mut *tx, &crate::crl::agent_subject(&tenant, &agent), None).await?;
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action: "agent.delete", target: Some(&agent), outcome: "ok", details: json!({ "certificates_revoked": revoked }) }).await?;
    tx.commit().await?;
    crate::bus_auth::revoke(&st, format!("agent:{tenant}/{agent}"), None);
    if let (Some(bus), Some(site)) = (&st.bus, site) {
        bus.notify_proxy(&site).await; // the site stops serving it
    }
    Ok(StatusCode::NO_CONTENT)
}

// --- policies --------------------------------------------------------------------------

#[derive(Deserialize, ToSchema)]
pub struct NewPolicy {
    /// Policy in the YAML authoring format (docs/POLICY.md).
    pub yaml: String,
}

#[derive(Serialize, ToSchema)]
pub struct PolicyVersionOut {
    pub name: String,
    pub version: i64,
    /// `false` when the tenant requires approval: the version is a draft.
    pub live: bool,
    /// Things worth a look that do not stop the save: variables a template or a `when` uses and
    /// a targeted agent would not have (they may be defined later; until then the resource fails
    /// on that agent). Empty when there is nothing to say.
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct PolicySummary {
    pub name: String,
    pub active: bool,
    pub latest_version: Option<i64>,
    /// Version the compiler uses; differs from the latest while a draft waits for approval.
    pub active_version: Option<i64>,
}

#[derive(Serialize, ToSchema)]
pub struct PolicyOut {
    pub name: String,
    pub active: bool,
    pub version: i64,
    pub yaml: String,
}

#[utoipa::path(post, path = "/v1/tenants/{tenant}/policies", tag = "policies", security(("bearer" = [])), request_body = NewPolicy,
    params(("tenant" = String, Path)), responses((status = 201, body = PolicyVersionOut), (status = 404), (status = 422, description = "Invalid policy")))]
pub async fn create_policy(State(st): State<AppState>, Authn(user): Authn, Path(tenant): Path<String>, Json(body): Json<NewPolicy>) -> ApiResult<(StatusCode, Json<PolicyVersionOut>)> {
    let tid = user.tenant(&st.pool, &tenant, "policies:write").await?;
    crate::content::ensure_unowned(&st.pool, tid, "policy", &parse_policy_name(&body.yaml)).await?;
    let mut saved = store_policy_version(&st, tid, &tenant, &body.yaml, &user.username).await?;
    saved.warnings = crate::variables::policy_warnings(&st, tid, &body.yaml).await;
    Ok((StatusCode::CREATED, Json(saved)))
}

#[derive(Serialize, ToSchema)]
pub struct PolicyCheck {
    pub name: String,
    /// Version a save would create.
    pub next_version: i64,
    /// A save creates a draft that needs approval (otherwise it goes live at once).
    pub approval_required: bool,
    /// The warnings a save would return (see `PolicyVersionOut.warnings`).
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Conflict impact once this version is live: the agents whose conflicts would change (at
    /// most `IMPACT_AGENTS` agents are compiled).
    #[serde(default)]
    pub impact: Vec<Impact>,
    /// More agents than `IMPACT_AGENTS`: the preview covers only the first ones by name.
    #[serde(default)]
    pub impact_truncated: bool,
}

/// How one agent's conflicts would change.
#[derive(Serialize, ToSchema)]
pub struct Impact {
    pub agent: String,
    /// Conflicts it would have and does not have now.
    pub added: Vec<Conflict>,
    /// Conflicts it has now and would not have.
    pub removed: Vec<Conflict>,
}

/// Agents an impact preview compiles at most.
pub const IMPACT_AGENTS: i64 = 1000;

/// The agents whose conflicts change when `candidate` goes live.
pub(crate) async fn impact(st: &AppState, tid: Uuid, candidate: &delbert_policy::Policy) -> ApiResult<(Vec<Impact>, bool)> {
    let ctx = load_context(st, tid).await?;
    let agents: Vec<(String, Vec<String>)> = sqlx::query_as("SELECT name, groups FROM agents WHERE tenant_id = $1 ORDER BY name LIMIT $2").bind(tid).bind(IMPACT_AGENTS + 1).fetch_all(&st.pool).await?;
    let truncated = agents.len() as i64 > IMPACT_AGENTS;
    let mut out = Vec::new();
    for (agent, groups) in agents.into_iter().take(IMPACT_AGENTS as usize) {
        let before = compile_agent(&ctx, &agent, &groups, None)?.conflicts;
        let after = compile_agent(&ctx, &agent, &groups, Some(candidate))?.conflicts;
        let added: Vec<Conflict> = after.iter().filter(|c| !before.contains(c)).cloned().collect();
        let removed: Vec<Conflict> = before.into_iter().filter(|c| !after.contains(c)).collect();
        if !added.is_empty() || !removed.is_empty() {
            out.push(Impact { agent, added, removed });
        }
    }
    Ok((out, truncated))
}

#[utoipa::path(post, path = "/v1/tenants/{tenant}/policies/validate", tag = "policies", security(("bearer" = [])), request_body = NewPolicy,
    description = "Runs the checks of a save without storing anything or writing audit events, and previews the conflicts the version would add or remove on each agent. Requires `policies:write`.",
    params(("tenant" = String, Path)), responses((status = 200, body = PolicyCheck), (status = 404), (status = 409, description = "Owned by a content source"), (status = 422, description = "Invalid policy")))]
pub async fn validate_policy_dry_run(State(st): State<AppState>, Authn(user): Authn, Path(tenant): Path<String>, Json(body): Json<NewPolicy>) -> ApiResult<Json<PolicyCheck>> {
    let tid = user.tenant(&st.pool, &tenant, "policies:write").await?;
    let name = validate_policy(&body.yaml, &tenant)?;
    crate::content::ensure_unowned(&st.pool, tid, "policy", &name).await?;
    let next_version: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(v.version), 0) + 1 FROM policies p JOIN policy_versions v ON v.policy_id = p.id WHERE p.tenant_id = $1 AND p.name = $2")
        .bind(tid)
        .bind(&name)
        .fetch_one(&st.pool)
        .await?;
    let approval_required: bool = sqlx::query_scalar("SELECT approval_required FROM tenants WHERE id = $1").bind(tid).fetch_one(&st.pool).await?;
    let warnings = crate::variables::policy_warnings(&st, tid, &body.yaml).await;
    let candidate = delbert_policy::from_yaml(&body.yaml).map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let (impact, impact_truncated) = impact(&st, tid, &candidate).await?;
    Ok(Json(PolicyCheck { name, next_version, approval_required, warnings, impact, impact_truncated }))
}

/// Parse and check a policy for a tenant; returns its name.
pub(crate) fn validate_policy(yaml: &str, tenant: &str) -> ApiResult<String> {
    let policy = delbert_policy::from_yaml(yaml).map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    if policy.metadata.tenant != tenant {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "metadata.tenant does not match the tenant"));
    }
    check_name(&policy.metadata.name, "policy")?;
    // Fail closed: a conditional policy must not silently apply everywhere.
    if policy.spec.target.when.is_some() {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "target.when is not supported yet"));
    }
    Ok(policy.metadata.name)
}

/// The name a policy YAML declares (empty when it does not parse: validation reports that later).
fn parse_policy_name(yaml: &str) -> String {
    delbert_policy::from_yaml(yaml).map(|p| p.metadata.name).unwrap_or_default()
}

/// Validate a policy YAML and store it as a new immutable version (live at once, or a draft when
/// the tenant requires approval). Shared by the API and content-source sync.
pub(crate) async fn store_policy_version(st: &AppState, tid: Uuid, tenant: &str, yaml: &str, actor: &str) -> ApiResult<PolicyVersionOut> {
    let name = validate_policy(yaml, tenant)?;

    let mut tx = st.pool.begin().await?;
    let approval_required: bool = sqlx::query_scalar("SELECT approval_required FROM tenants WHERE id = $1").bind(tid).fetch_one(&mut *tx).await?;
    // Upsert; a deactivated policy comes back only when a version is activated; the row lock serializes concurrent versions.
    let pid: Uuid = sqlx::query_scalar(
        "INSERT INTO policies (tenant_id, name) VALUES ($1, $2) ON CONFLICT (tenant_id, name) DO UPDATE SET active = policies.active RETURNING id",
    )
    .bind(tid)
    .bind(&name)
    .fetch_one(&mut *tx)
    .await?;
    let version: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) + 1 FROM policy_versions WHERE policy_id = $1").bind(pid).fetch_one(&mut *tx).await?;
    sqlx::query("INSERT INTO policy_versions (policy_id, version, yaml, created_by) VALUES ($1, $2, $3, $4)")
        .bind(pid)
        .bind(version)
        .bind(yaml)
        .bind(actor)
        .execute(&mut *tx)
        .await?;
    // Without approval the version goes live at once; with it, it is a draft until activated.
    if !approval_required {
        approval::set_active(&mut tx, pid, version, "activated", actor, None).await?;
    }
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: actor, action: "policy.create", target: Some(&name), outcome: "ok", details: json!({ "version": version, "live": !approval_required }) }).await?;
    tx.commit().await?;
    if !approval_required {
        notify_tenant(st, tenant, tid).await;
    }
    Ok(PolicyVersionOut { name, version, live: !approval_required, warnings: Vec::new() })
}

/// Filters of the policies list.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PolicyFilter {
    /// Only active (`true`) or inactive (`false`) policies.
    pub active: Option<bool>,
}

#[utoipa::path(get, path = "/v1/tenants/{tenant}/policies", tag = "policies", security(("bearer" = [])),
    params(("tenant" = String, Path), Page, PolicyFilter),
    responses((status = 200, body = Vec<PolicySummary>, headers(("x-next-after" = String, description = "Present when more policies exist: pass it as `after`"))), (status = 404)))]
pub async fn list_policies(
    State(st): State<AppState>,
    Authn(user): Authn,
    Path(tenant): Path<String>,
    axum::extract::Query(page): axum::extract::Query<Page>,
    axum::extract::Query(filter): axum::extract::Query<PolicyFilter>,
) -> ApiResult<(axum::http::HeaderMap, Json<Vec<PolicySummary>>)> {
    let tid = user.tenant(&st.pool, &tenant, "policies:read").await?;
    let rows: Vec<(String, bool, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT p.name, p.active, (SELECT MAX(version) FROM policy_versions v WHERE v.policy_id = p.id), p.active_version FROM policies p \
         WHERE p.tenant_id = $1 AND ($2::text IS NULL OR p.name > $2) AND ($4::boolean IS NULL OR p.active = $4) ORDER BY p.name LIMIT $3",
    )
    .bind(tid)
    .bind(page.after.as_deref())
    .bind(page.limit() + 1)
    .bind(filter.active)
    .fetch_all(&st.pool)
    .await?;
    let mut out: Vec<PolicySummary> = rows.into_iter().map(|(name, active, latest_version, active_version)| PolicySummary { name, active, latest_version, active_version }).collect();
    let headers = page.cut(&mut out, |p| &p.name);
    Ok((headers, Json(out)))
}

#[utoipa::path(get, path = "/v1/tenants/{tenant}/policies/{name}", tag = "policies", security(("bearer" = [])),
    params(("tenant" = String, Path), ("name" = String, Path)), responses((status = 200, body = PolicyOut), (status = 404)))]
pub async fn get_policy(State(st): State<AppState>, Authn(user): Authn, Path((tenant, name)): Path<(String, String)>) -> ApiResult<Json<PolicyOut>> {
    let tid = user.tenant(&st.pool, &tenant, "policies:read").await?;
    let row: Option<(bool, i64, String)> = sqlx::query_as(
        "SELECT p.active, v.version, v.yaml FROM policies p JOIN policy_versions v ON v.policy_id = p.id \
         WHERE p.tenant_id = $1 AND p.name = $2 ORDER BY v.version DESC LIMIT 1",
    )
    .bind(tid)
    .bind(&name)
    .fetch_optional(&st.pool)
    .await?;
    let (active, version, yaml) = row.ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "policy not found"))?;
    Ok(Json(PolicyOut { name, active, version, yaml }))
}

#[utoipa::path(delete, path = "/v1/tenants/{tenant}/policies/{name}", tag = "policies", security(("bearer" = [])),
    params(("tenant" = String, Path), ("name" = String, Path)), responses((status = 204), (status = 404)))]
pub async fn delete_policy(State(st): State<AppState>, Authn(user): Authn, Path((tenant, name)): Path<(String, String)>) -> ApiResult<StatusCode> {
    let tid = user.tenant(&st.pool, &tenant, "policies:write").await?;
    crate::content::ensure_unowned(&st.pool, tid, "policy", &name).await?;
    let mut tx = st.pool.begin().await?;
    let n = sqlx::query("UPDATE policies SET active = false WHERE tenant_id = $1 AND name = $2 AND active").bind(tid).bind(&name).execute(&mut *tx).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "active policy not found"));
    }
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action: "policy.deactivate", target: Some(&name), outcome: "ok", details: json!({}) }).await?;
    tx.commit().await?;
    notify_tenant(&st, &tenant, tid).await;
    Ok(StatusCode::NO_CONTENT)
}

// --- effective policy ------------------------------------------------------------------

#[derive(Serialize, ToSchema)]
pub struct Issued {
    /// Signed policy (JWS) for the agent.
    pub token: String,
    pub version: i64,
    pub conflicts: Vec<Conflict>,
}

#[utoipa::path(get, path = "/v1/tenants/{tenant}/agents/{agent}/effective", tag = "agents", security(("bearer" = [])),
    params(("tenant" = String, Path), ("agent" = String, Path)),
    responses((status = 200, body = Issued), (status = 404), (status = 503, description = "Signing key not configured")))]
pub async fn effective(State(st): State<AppState>, Authn(user): Authn, Path((tenant, agent)): Path<(String, String)>) -> ApiResult<Json<Issued>> {
    user.tenant(&st.pool, &tenant, "agents:preview").await?;
    Ok(Json(issue(&st, tenant, agent, &user.username).await?))
}

/// What compiling a tenant's agents needs from the database, loaded once (an issue reads it for one
/// agent, an impact preview for all of them).
pub(crate) struct TenantContext {
    policies: Vec<(String, delbert_policy::Policy)>,
    catalog: std::collections::BTreeMap<String, delbert_wire::ArtifactRef>,
    issuers: std::collections::BTreeMap<String, delbert_wire::AcmeIssuer>,
    /// The tenant's default chain, else the Core's.
    chain: Vec<compile::Strategy>,
    records: Vec<(String, String, String, String, i64)>,
}

pub(crate) async fn load_context(st: &AppState, tid: Uuid) -> ApiResult<TenantContext> {
    let sources: Vec<(String, String)> = sqlx::query_as(
        "SELECT p.name, v.yaml FROM policies p \
         JOIN policy_versions v ON v.policy_id = p.id AND v.version = p.active_version \
         WHERE p.tenant_id = $1 AND p.active ORDER BY p.name",
    )
    .bind(tid)
    .fetch_all(&st.pool)
    .await?;
    let mut policies = Vec::with_capacity(sources.len());
    for (name, yaml) in sources {
        let p = delbert_policy::from_yaml(&yaml).map_err(|e| {
            tracing::error!("stored policy '{name}' no longer parses: {e}");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "stored policy is invalid")
        })?;
        policies.push((name, p));
    }
    let tenant_chain: Option<String> = sqlx::query_scalar("SELECT conflict_strategy FROM tenants WHERE id = $1").bind(tid).fetch_one(&st.pool).await?;
    let chain = match tenant_chain.as_deref().map(compile::parse_chain) {
        Some(Ok(c)) => c,
        Some(Err(e)) => {
            tracing::error!("tenant conflict strategy no longer parses: {e}");
            st.strategies.to_vec()
        }
        None => st.strategies.to_vec(),
    };
    Ok(TenantContext {
        policies,
        catalog: crate::artifacts::catalog(st, tid).await?,
        issuers: crate::acme_issuers::load(&st.pool, tid).await?,
        chain,
        records: crate::resolutions::active(&st.pool, tid).await?,
    })
}

/// Compile the policies of `ctx` that target an agent (with `candidate` in place of the policy of
/// the same name, for a preview), without the agent's variable layers.
pub(crate) fn compile_agent(ctx: &TenantContext, agent: &str, groups: &[String], candidate: Option<&delbert_policy::Policy>) -> ApiResult<compile::Compiled> {
    use compile::specificity;
    let replaced = candidate.map(|c| c.metadata.name.as_str());
    let policies = ctx.policies.iter().filter(|(n, _)| Some(n.as_str()) != replaced).map(|(n, p)| (n.as_str(), p)).chain(candidate.map(|c| (c.metadata.name.as_str(), c)));
    let mut inputs = Vec::new();
    for (name, p) in policies {
        let target = &p.spec.target;
        let level = if target.agents.iter().any(|a| a == agent) {
            specificity::AGENT
        } else if target.groups.iter().any(|g| groups.contains(g)) {
            specificity::GROUP
        } else if target.groups.is_empty() && target.agents.is_empty() {
            specificity::TENANT
        } else {
            continue;
        };
        inputs.push(PolicyInput::new(name, p.spec.clone(), level));
    }
    let decisions = crate::resolutions::narrow(&ctx.records, agent, groups);
    let rules = compile::Rules { chain: &ctx.chain, decisions: &decisions };
    // A certificate whose issuer is missing, or that asks for names outside it, is left out.
    let mut compiled = compile::compile_with(&inputs, &rules, &ctx.catalog, &|r| crate::acme_issuers::refusal(&ctx.issuers, r));
    compiled.acme = crate::acme_issuers::used(&ctx.issuers, &compiled.resources);
    compiled.secrets.extend(crate::acme_issuers::secrets(&compiled.acme).collect::<Vec<_>>());
    delbert_policy::validate_resources(&compiled.resources).map_err(|e| {
        tracing::error!("compiled policy for {agent} is invalid: {e:?}");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "compiled policy is invalid")
    })?;
    Ok(compiled)
}

/// Compile the active policies that target an agent, with the artifact catalog (global and
/// tenant), the conflict rules and the agent's resolved variables applied. Shared by `issue` and
/// the render preview.
pub(crate) async fn compile_for(st: &AppState, tid: Uuid, agent: &str, groups: &[String]) -> ApiResult<compile::Compiled> {
    let ctx = load_context(st, tid).await?;
    let mut compiled = compile_agent(&ctx, agent, groups, None)?;
    let (resolved, conflicts) = crate::variables::resolve(st, tid, groups, agent).await?;
    crate::variables::overlay(&mut compiled, &resolved);
    compiled.conflicts.extend(conflicts);
    Ok(compiled)
}

/// Compile every active policy that targets the agent and sign the result.
/// Shared by the HTTP endpoint and the NATS responder (`actor` goes to the audit trail).
pub async fn issue(st: &AppState, tenant: String, agent: String, actor: &str) -> ApiResult<Issued> {
    let signer = st.signer.as_ref().ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "signing key not configured"))?;
    let tid = tenant_id(&st.pool, &tenant).await?;

    let mut tx = st.pool.begin().await?;
    let row: Option<(Uuid, Vec<String>, i64, Option<Vec<u8>>, Option<String>, Option<i64>, Option<String>)> =
        sqlx::query_as("SELECT id, groups, effective_version, effective_hash, enc_public_key, force_version, force_id FROM agents WHERE tenant_id = $1 AND name = $2 FOR UPDATE")
            .bind(tid)
            .bind(&agent)
            .fetch_optional(&mut *tx)
            .await?;
    let (agent_id, groups, mut version, stored_hash, enc_key, force_version, force_id) = row.ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "agent not found"))?;

    let mut compiled = compile_for(st, tid, &agent, &groups).await?;

    // Secrets: decrypt with the Core key, re-encrypt to this agent only. Missing ones are reported.
    let wanted: Vec<String> = compiled.secrets.iter().cloned().collect();
    let current = crate::secrets::load_current(st, tid, &wanted).await?;
    let versions: std::collections::BTreeMap<String, i64> = current.iter().map(|(k, (_, v))| (k.clone(), *v)).collect();
    let plain: std::collections::BTreeMap<String, Vec<u8>> = current.into_iter().map(|(k, (v, _))| (k, v)).collect();
    for name in wanted.iter().filter(|n| !plain.contains_key(*n)) {
        compiled.conflicts.push(Conflict { what: format!("secret '{name}'"), resources: vec![], resolution: "missing: not delivered".into() });
    }
    let mut sealed = std::collections::BTreeMap::new();
    let mut secret_digests = std::collections::BTreeMap::new();
    if !plain.is_empty() {
        let recipient = enc_key.as_deref().ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "agent has no encryption key (not enrolled)"))?;
        for (name, value) in &plain {
            use base64::Engine as _;
            let ciphertext = crate::secrets::seal_for_agent(recipient, value)?;
            sealed.insert(name.clone(), base64::engine::general_purpose::STANDARD.encode(ciphertext));
            // age output is randomized: the version tracks a digest of the plaintext instead.
            secret_digests.insert(name.clone(), Sha256::digest(value).iter().map(|b| format!("{b:02x}")).collect::<String>());
        }
    }

    // The version only moves when the compiled content changes.
    let content = serde_json::to_value((&compiled.vars, &compiled.resources, &compiled.artifacts, &secret_digests, &compiled.acme)).expect("serializable");
    let hash = Sha256::digest(delbert_wire::canonical::to_vec(&content).map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?).to_vec();
    if stored_hash.as_deref() != Some(&hash) {
        version += 1;
        sqlx::query("UPDATE agents SET effective_version = $2, effective_hash = $3 WHERE id = $1").bind(agent_id).bind(version).bind(&hash).execute(&mut *tx).await?;
        audit::append(
            &mut tx,
            &NewEvent {
                tenant_id: Some(tid),
                actor,
                action: "policy.issue",
                target: Some(&agent),
                outcome: if compiled.conflicts.is_empty() { "ok" } else { "conflicts" },
                details: json!({ "version": version, "resources": compiled.resources.len(), "conflicts": compiled.conflicts }),
            },
        )
        .await?;
    }
    // Which version of each secret this agent got: recorded (and audited) the first time.
    crate::secrets::record_issues(&mut tx, tid, agent_id, &agent, actor, &versions).await?;
    tx.commit().await?;

    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let token = signer
        .sign(&EffectivePolicy {
            schema: SCHEMA.into(),
            tenant,
            agent,
            name: "effective".into(),
            version: version as u64,
            issued_at: now,
            expires_at: now + st.ttl_secs,
            vars: compiled.vars,
            artifacts: compiled.artifacts,
            secrets: sealed,
            resources: compiled.resources,
            trust: st.trust.clone(),
            acme: compiled.acme,
            force: force_version.zip(force_id).map(|(v, id)| delbert_wire::Force { version: v as u64, id }),
        })
        .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    Ok(Issued { token, version, conflicts: compiled.conflicts })
}

#[utoipa::path(get, path = "/v1/audit/verify", tag = "audit", security(("bearer" = [])), responses((status = 200, body = audit::Verification)))]
pub async fn audit_verify(State(st): State<AppState>, Authn(user): Authn) -> ApiResult<Json<audit::Verification>> {
    user.require_global("audit:verify")?;
    Ok(Json(audit::verify(&st.pool, &st.anchor_verifier()).await?))
}

#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AnchorsQuery {
    /// How many anchors, newest first (default 100, at most 1000).
    pub limit: Option<i64>,
}

/// The signed anchors of the audit chain, newest first. Copy them somewhere the database
/// administrators cannot write (SIEM, WORM storage): see `docs/API.md` "Audit anchors".
#[utoipa::path(get, path = "/v1/audit/anchors", tag = "audit", security(("bearer" = [])), params(AnchorsQuery), responses((status = 200, body = Vec<audit::Anchor>)))]
pub async fn audit_anchors(State(st): State<AppState>, Authn(user): Authn, axum::extract::Query(q): axum::extract::Query<AnchorsQuery>) -> ApiResult<Json<Vec<audit::Anchor>>> {
    user.require_global("audit:verify")?;
    Ok(Json(audit::anchors(&st.pool, q.limit.unwrap_or(100).clamp(1, 1000)).await?))
}

/// Anchor the chain head now (the Core also does it periodically). `null` when the newest
/// anchor already covers the head. Audited.
#[utoipa::path(post, path = "/v1/audit/anchors", tag = "audit", security(("bearer" = [])), responses((status = 200, body = Option<audit::Anchor>), (status = 409, description = "no signing key configured")))]
pub async fn audit_anchor_now(State(st): State<AppState>, Authn(user): Authn) -> ApiResult<Json<Option<audit::Anchor>>> {
    user.require_global("audit:verify")?;
    let signer = st.anchor_signer().ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "no signing key is configured: audit anchors cannot be signed"))?;
    let anchor = audit::create_anchor(&st.pool, &signer).await?;
    if let Some(a) = &anchor {
        audit::emit(a, st.audit_anchor_file.as_deref()).await;
        let mut tx = st.pool.begin().await?;
        audit::append(&mut tx, &audit::NewEvent { tenant_id: None, actor: &user.username, action: "audit.anchor", target: Some(&a.id.to_string()), outcome: "ok", details: serde_json::json!({ "seq": a.seq, "events": a.events, "kid": a.kid }) }).await?;
        tx.commit().await?;
    }
    Ok(Json(anchor))
}
