//! Content-addressed artifacts: files that policies reference as
//! `artifact://<name>` (docs/POLICY.md). Versions are immutable. The compiled
//! policy pins the SHA-256 of the version in use; agents download it by hash over
//! HTTPS, authenticated with a proof of their identity key, and refuse anything
//! whose hash differs.
//!
//! **Global artifacts** (migration `0020`) belong to the platform and are inherited by every tenant:
//! `artifact://<name>` resolves to the tenant's own artifact first and to the global one otherwise,
//! so a tenant overrides a shared file simply by uploading one with the same name. Global content
//! is stored under the nil tenant id. Managing them needs `globals:write`.
//!
//! Content lives in the object store (`blobs.rs`: local directory or S3-compatible), never in
//! PostgreSQL, which keeps only name, version, size and hash. Uploads are buffered in memory
//! (`MAX_ARTIFACT_BYTES`); downloads are streamed.

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures::StreamExt;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use delbert_pki::authn::{self, Proof};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::{
    api::{ApiError, ApiResult, AppState, check_name, tenant_id},
    audit::{self, NewEvent},
    auth::Authn,
};

pub const MAX_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Serialize, ToSchema)]
pub struct ArtifactOut {
    pub name: String,
    pub version: i64,
    pub size: i64,
    pub sha256: String,
    /// `tenant` or `global` (inherited from the platform).
    pub origin: String,
    /// A tenant artifact that hides a global one of the same name.
    pub shadows_global: bool,
}

/// Content of global artifacts is stored under this tenant id.
pub const GLOBAL_TENANT: sqlx::types::Uuid = sqlx::types::Uuid::nil();

#[utoipa::path(put, path = "/v1/tenants/{tenant}/artifacts/{name}", tag = "artifacts", security(("bearer" = [])),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    params(("tenant" = String, Path), ("name" = String, Path)),
    responses((status = 201, description = "New version", body = ArtifactOut), (status = 200, description = "Same content as the latest version", body = ArtifactOut),
        (status = 202, description = "The tenant requires approval: a change request was submitted", body = crate::changes::ChangeRequestOut), (status = 413), (status = 422)))]
pub async fn put_artifact(State(st): State<AppState>, Authn(user): Authn, Path((tenant, name)): Path<(String, String)>, body: Bytes) -> ApiResult<Response> {
    let tid = user.tenant(&st.pool, &tenant, "artifacts:write").await?;
    crate::content::ensure_unowned(&st.pool, tid, "artifact", &name).await?;
    if crate::changes::tenant_approval(&st, tid).await? {
        check_name(&name, "artifact")?;
        if body.len() > MAX_ARTIFACT_BYTES {
            return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "artifact too large (64 MiB at most)".into()));
        }
        let sha: Vec<u8> = Sha256::digest(&body).to_vec();
        let size = body.len() as i64;
        if let Some(version) = same_as_latest(&st, Some(tid), &name, &sha).await? {
            return Ok((StatusCode::OK, Json(ArtifactOut { name, version, size, sha256: hex(&sha), origin: "tenant".into(), shadows_global: false })).into_response());
        }
        st.blobs.put(tid, &hex(&sha), body).await.map_err(blob_error)?;
        return crate::changes::submit(&st, &user.username, Some(tid), "artifact", "put", &name, "", "", json!({ "sha256": hex(&sha), "size": size })).await;
    }
    let (status, out) = store_artifact(&st, tid, &tenant, &name, body, &user.username).await?;
    Ok((status, Json(out)).into_response())
}

/// Store a new immutable artifact version (a no-op for identical content). Shared by the API and
/// content-source sync.
pub(crate) async fn store_artifact(st: &AppState, tid: sqlx::types::Uuid, tenant: &str, name: &str, body: Bytes, actor: &str) -> ApiResult<(StatusCode, ArtifactOut)> {
    check_name(name, "artifact")?;
    if body.len() > MAX_ARTIFACT_BYTES {
        return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "artifact too large (64 MiB at most)".into()));
    }
    let name = name.to_owned();
    let sha: Vec<u8> = Sha256::digest(&body).to_vec();
    let size = body.len() as i64;
    let out = |version: i64| ArtifactOut { name: name.clone(), version, size, sha256: hex(&sha), origin: "tenant".into(), shadows_global: false };
    if let Some(version) = same_as_latest(st, Some(tid), &name, &sha).await? {
        return Ok((StatusCode::OK, out(version)));
    }
    // Content first: an object without a row is harmless (and the same hash is idempotent),
    // a row without its object would break downloads.
    st.blobs.put(tid, &hex(&sha), body).await.map_err(blob_error)?;
    let mut tx = st.pool.begin().await?;
    let (status, version) = insert_version(&mut tx, Some(tid), &name, &sha, size, actor).await?;
    tx.commit().await?;
    if status == StatusCode::CREATED {
        crate::api::notify_tenant(st, tenant, tid).await;
    }
    Ok((status, out(version)))
}

/// The latest version when it already has this content (an upload is then a no-op).
pub(crate) async fn same_as_latest(st: &AppState, tid: Option<sqlx::types::Uuid>, name: &str, sha: &[u8]) -> ApiResult<Option<i64>> {
    let latest: Option<(i64, Vec<u8>)> = match tid {
        Some(t) => sqlx::query_as("SELECT version, sha256 FROM artifacts WHERE tenant_id = $1 AND name = $2 ORDER BY version DESC LIMIT 1").bind(t).bind(name).fetch_optional(&st.pool).await?,
        None => sqlx::query_as("SELECT version, sha256 FROM global_artifacts WHERE name = $1 ORDER BY version DESC LIMIT 1").bind(name).fetch_optional(&st.pool).await?,
    };
    match latest.filter(|(_, s)| s == sha) {
        Some((v, _)) if !retired(&st.pool, tid, name, v).await? => Ok(Some(v)),
        _ => Ok(None),
    }
}

/// Whether a retirement hides this version (docs/API.md "Artifacts").
async fn retired<'e>(exec: impl sqlx::PgExecutor<'e>, tid: Option<sqlx::types::Uuid>, name: &str, version: i64) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM artifact_retirements WHERE tenant_id = $1 AND name = $2 AND version >= $3)")
        .bind(tid.unwrap_or(GLOBAL_TENANT))
        .bind(name)
        .bind(version)
        .fetch_one(exec)
        .await
}

/// Record a new version of an artifact whose content is already in the object store, under the
/// tenant (`Some`) or globally (`None`), and audit it. `200` with the latest version when the
/// content is the same, `201` with the new one otherwise. Used by uploads and by approved
/// change requests (`changes.rs`).
pub(crate) async fn insert_version(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tid: Option<sqlx::types::Uuid>,
    name: &str,
    sha: &[u8],
    size: i64,
    actor: &str,
) -> ApiResult<(StatusCode, i64)> {
    // Serialize uploads of the same name.
    let lock = match tid {
        Some(t) => format!("{t}/{name}"),
        None => format!("global/{name}"),
    };
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))").bind(lock).execute(&mut **tx).await?;
    let latest: Option<(i64, Vec<u8>)> = match tid {
        Some(t) => sqlx::query_as("SELECT version, sha256 FROM artifacts WHERE tenant_id = $1 AND name = $2 ORDER BY version DESC LIMIT 1").bind(t).bind(name).fetch_optional(&mut **tx).await?,
        None => sqlx::query_as("SELECT version, sha256 FROM global_artifacts WHERE name = $1 ORDER BY version DESC LIMIT 1").bind(name).fetch_optional(&mut **tx).await?,
    };
    if let Some((version, latest_sha)) = &latest
        && latest_sha == sha
        && !retired(&mut **tx, tid, name, *version).await?
    {
        return Ok((StatusCode::OK, *version));
    }
    let version = latest.map_or(1, |(v, _)| v + 1);
    match tid {
        Some(t) => sqlx::query("INSERT INTO artifacts (tenant_id, name, version, sha256, size, created_by) VALUES ($1, $2, $3, $4, $5, $6)").bind(t),
        None => sqlx::query("INSERT INTO global_artifacts (name, version, sha256, size, created_by) VALUES ($1, $2, $3, $4, $5)"),
    }
    .bind(name)
    .bind(version)
    .bind(sha)
    .bind(size)
    .bind(actor)
    .execute(&mut **tx)
    .await?;
    let action = if tid.is_some() { "artifact.upload" } else { "artifact.global.upload" };
    audit::append(tx, &NewEvent { tenant_id: tid, actor, action, target: Some(name), outcome: "ok", details: json!({ "version": version, "size": size, "sha256": hex(sha) }) }).await?;
    Ok((StatusCode::CREATED, version))
}

#[utoipa::path(get, path = "/v1/tenants/{tenant}/artifacts", tag = "artifacts", security(("bearer" = [])),
    params(("tenant" = String, Path)), responses((status = 200, description = "Latest version of each artifact the tenant can use: its own and the inherited global ones", body = Vec<ArtifactOut>), (status = 404)))]
pub async fn list_artifacts(State(st): State<AppState>, Authn(user): Authn, Path(tenant): Path<String>) -> ApiResult<Json<Vec<ArtifactOut>>> {
    let tid = user.tenant(&st.pool, &tenant, "artifacts:read").await?;
    let global = latest_global(&st).await?;
    let mut out: Vec<ArtifactOut> = latest(&st, tid)
        .await?
        .into_iter()
        .map(|(name, version, size, sha256)| {
            let shadows_global = global.iter().any(|g| g.0 == name);
            ArtifactOut { name, version, size, sha256, origin: "tenant".into(), shadows_global }
        })
        .collect();
    let own: Vec<String> = out.iter().map(|a| a.name.clone()).collect();
    out.extend(global.into_iter().filter(|g| !own.contains(&g.0)).map(|(name, version, size, sha256)| ArtifactOut { name, version, size, sha256, origin: "global".into(), shadows_global: false }));
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Json(out))
}

/// Latest version of every artifact of a tenant: (name, version, size, hex sha256).
pub async fn latest(st: &AppState, tenant_id: sqlx::types::Uuid) -> Result<Vec<(String, i64, i64, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT name, version, size, encode(sha256, 'hex') FROM \
         (SELECT DISTINCT ON (name) name, version, size, sha256 FROM artifacts WHERE tenant_id = $1 ORDER BY name, version DESC) l \
         WHERE NOT EXISTS (SELECT 1 FROM artifact_retirements r WHERE r.tenant_id = $1 AND r.name = l.name AND r.version >= l.version) ORDER BY name",
    )
    .bind(tenant_id)
    .fetch_all(&st.pool)
    .await
}

/// Latest version of every global artifact: (name, version, size, hex sha256).
pub async fn latest_global(st: &AppState) -> Result<Vec<(String, i64, i64, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT name, version, size, encode(sha256, 'hex') FROM \
         (SELECT DISTINCT ON (name) name, version, size, sha256 FROM global_artifacts ORDER BY name, version DESC) l \
         WHERE NOT EXISTS (SELECT 1 FROM artifact_retirements r WHERE r.tenant_id = $1 AND r.name = l.name AND r.version >= l.version) ORDER BY name",
    )
    .bind(GLOBAL_TENANT)
    .fetch_all(&st.pool)
    .await
}

/// What a tenant's policies can reference: the global artifacts, overridden by the tenant's own.
pub async fn catalog(st: &AppState, tenant_id: sqlx::types::Uuid) -> Result<std::collections::BTreeMap<String, delbert_wire::ArtifactRef>, sqlx::Error> {
    let mut out = std::collections::BTreeMap::new();
    for (name, _, size, sha256) in latest_global(st).await?.into_iter().chain(latest(st, tenant_id).await?) {
        out.insert(name, delbert_wire::ArtifactRef { sha256, size: size as u64 });
    }
    Ok(out)
}

#[utoipa::path(put, path = "/v1/globals/artifacts/{name}", tag = "artifacts", security(("bearer" = [])),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    params(("name" = String, Path)),
    responses((status = 201, description = "New version", body = ArtifactOut), (status = 200, description = "Same content as the latest version", body = ArtifactOut),
        (status = 202, description = "Changes to globals need approval: a change request was submitted", body = crate::changes::ChangeRequestOut), (status = 413), (status = 422)))]
pub async fn put_global_artifact(State(st): State<AppState>, Authn(user): Authn, Path(name): Path<String>, body: Bytes) -> ApiResult<Response> {
    user.require_global("globals:write")?;
    check_name(&name, "artifact")?;
    if body.len() > MAX_ARTIFACT_BYTES {
        return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "artifact too large (64 MiB at most)".into()));
    }
    let sha: Vec<u8> = Sha256::digest(&body).to_vec();
    let size = body.len() as i64;
    let out = |version: i64| ArtifactOut { name: name.clone(), version, size, sha256: hex(&sha), origin: "global".into(), shadows_global: false };
    if let Some(version) = same_as_latest(&st, None, &name, &sha).await? {
        return Ok((StatusCode::OK, Json(out(version))).into_response());
    }
    st.blobs.put(GLOBAL_TENANT, &hex(&sha), body).await.map_err(blob_error)?;
    if crate::changes::globals_approval(&st).await? {
        return crate::changes::submit(&st, &user.username, None, "artifact", "put", &name, "", "", json!({ "sha256": hex(&sha), "size": size })).await;
    }
    let mut tx = st.pool.begin().await?;
    let (status, version) = insert_version(&mut tx, None, &name, &sha, size, &user.username).await?;
    tx.commit().await?;
    if status == StatusCode::CREATED {
        crate::api::notify_all(&st).await;
    }
    Ok((status, Json(out(version))).into_response())
}

// --- retirement (delete) -------------------------------------------------------------------

#[utoipa::path(delete, path = "/v1/tenants/{tenant}/artifacts/{name}", tag = "artifacts", security(("bearer" = [])), operation_id = "delete_artifact",
    params(("tenant" = String, Path), ("name" = String, Path)),
    description = "Retire the tenant's artifact: its versions stay in history, the name disappears (an inherited global artifact of the same name shows again). Refused while an active policy or a delivery of the tenant uses it and no global artifact takes its place. Requires `artifacts:write`.",
    responses((status = 204), (status = 202, description = "The tenant requires approval: a change request was submitted", body = crate::changes::ChangeRequestOut),
        (status = 404), (status = 409, description = "Still in use, or managed by a content source")))]
pub async fn delete_artifact(State(st): State<AppState>, Authn(user): Authn, Path((tenant, name)): Path<(String, String)>) -> ApiResult<Response> {
    let tid = user.tenant(&st.pool, &tenant, "artifacts:write").await?;
    crate::content::ensure_unowned(&st.pool, tid, "artifact", &name).await?;
    let mut tx = st.pool.begin().await?;
    let version = visible(&mut tx, Some(tid), &name).await?;
    unused(&mut tx, Some(tid), &name).await?;
    tx.rollback().await?;
    if crate::changes::tenant_approval(&st, tid).await? {
        return crate::changes::submit(&st, &user.username, Some(tid), "artifact", "delete", &name, "", "", json!({ "version": version })).await;
    }
    let mut tx = st.pool.begin().await?;
    retire(&mut tx, Some(tid), &name, &user.username).await?;
    tx.commit().await?;
    crate::api::notify_tenant(&st, &tenant, tid).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[utoipa::path(delete, path = "/v1/globals/artifacts/{name}", tag = "artifacts", security(("bearer" = [])), operation_id = "delete_global_artifact",
    params(("name" = String, Path)),
    description = "Retire a global artifact. Refused while an active policy or a delivery of a tenant without its own artifact of that name uses it. Requires `globals:write`.",
    responses((status = 204), (status = 202, description = "Changes to globals need approval: a change request was submitted", body = crate::changes::ChangeRequestOut),
        (status = 404), (status = 409, description = "Still in use")))]
pub async fn delete_global_artifact(State(st): State<AppState>, Authn(user): Authn, Path(name): Path<String>) -> ApiResult<Response> {
    user.require_global("globals:write")?;
    let mut tx = st.pool.begin().await?;
    let version = visible(&mut tx, None, &name).await?;
    unused(&mut tx, None, &name).await?;
    tx.rollback().await?;
    if crate::changes::globals_approval(&st).await? {
        return crate::changes::submit(&st, &user.username, None, "artifact", "delete", &name, "", "", json!({ "version": version })).await;
    }
    let mut tx = st.pool.begin().await?;
    retire(&mut tx, None, &name, &user.username).await?;
    tx.commit().await?;
    crate::api::notify_all(&st).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The latest version of a visible (not retired) artifact, or `404`.
async fn visible(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, tid: Option<sqlx::types::Uuid>, name: &str) -> ApiResult<i64> {
    let latest: Option<i64> = match tid {
        Some(t) => sqlx::query_scalar("SELECT max(version) FROM artifacts WHERE tenant_id = $1 AND name = $2").bind(t).bind(name).fetch_one(&mut **tx).await?,
        None => sqlx::query_scalar("SELECT max(version) FROM global_artifacts WHERE name = $1").bind(name).fetch_one(&mut **tx).await?,
    };
    match latest {
        Some(v) if !retired(&mut **tx, tid, name, v).await? => Ok(v),
        _ => Err(ApiError(StatusCode::NOT_FOUND, "artifact not found".into())),
    }
}

/// Refuse (`409`) while something would lose the artifact: an active policy whose current version
/// names `artifact://<name>`, or a delivery that lists it as a file. A tenant artifact that hides a
/// global one is free to go (the global one takes its place); a global artifact matters only to
/// the tenants without their own of that name.
async fn unused(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, tid: Option<sqlx::types::Uuid>, name: &str) -> ApiResult<()> {
    if tid.is_some() {
        let global = sqlx::query_scalar::<_, Option<i64>>("SELECT max(version) FROM global_artifacts WHERE name = $1").bind(name).fetch_one(&mut **tx).await?;
        if let Some(v) = global
            && !retired(&mut **tx, None, name, v).await?
        {
            return Ok(());
        }
    }
    // Names are letters, digits, `-`, `_` and `.` (`check_name`): only the dot needs escaping.
    let pattern = format!("artifact://{}([^A-Za-z0-9._-]|$)", name.replace('.', "\\."));
    let users: Vec<String> = sqlx::query_scalar(
        "WITH scope AS (SELECT id, name FROM tenants t WHERE ($1::uuid IS NULL OR t.id = $1) \
           AND ($1::uuid IS NOT NULL OR NOT EXISTS (SELECT 1 FROM artifacts a WHERE a.tenant_id = t.id AND a.name = $2 \
             AND NOT EXISTS (SELECT 1 FROM artifact_retirements r WHERE r.tenant_id = t.id AND r.name = $2 AND r.version >= a.version)))) \
         SELECT s.name || ': policy ' || p.name FROM policies p JOIN scope s ON s.id = p.tenant_id \
           JOIN policy_versions v ON v.policy_id = p.id AND v.version = p.active_version WHERE p.active AND v.yaml ~ $3 \
         UNION ALL SELECT s.name || ': delivery ' || d.name FROM deliveries d JOIN scope s ON s.id = d.tenant_id WHERE $2 = ANY(d.files) \
         ORDER BY 1 LIMIT 10",
    )
    .bind(tid)
    .bind(name)
    .bind(&pattern)
    .fetch_all(&mut **tx)
    .await?;
    if users.is_empty() {
        Ok(())
    } else {
        Err(ApiError(StatusCode::CONFLICT, format!("artifact '{name}' is still in use ({})", users.join(", "))))
    }
}

/// Retire the latest version of an artifact and audit it. Shared by the API and approved change
/// requests (`changes.rs`), which run the checks again.
pub(crate) async fn retire(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, tid: Option<sqlx::types::Uuid>, name: &str, actor: &str) -> ApiResult<()> {
    let lock = match tid {
        Some(t) => format!("{t}/{name}"),
        None => format!("global/{name}"),
    };
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))").bind(lock).execute(&mut **tx).await?;
    let version = visible(tx, tid, name).await?;
    unused(tx, tid, name).await?;
    sqlx::query("INSERT INTO artifact_retirements (tenant_id, name, version, retired_by) VALUES ($1, $2, $3, $4)")
        .bind(tid.unwrap_or(GLOBAL_TENANT))
        .bind(name)
        .bind(version)
        .bind(actor)
        .execute(&mut **tx)
        .await?;
    let action = if tid.is_some() { "artifact.delete" } else { "artifact.global.delete" };
    audit::append(tx, &NewEvent { tenant_id: tid, actor, action, target: Some(name), outcome: "ok", details: json!({ "version": version }) }).await?;
    Ok(())
}

#[utoipa::path(get, path = "/v1/globals/artifacts", tag = "artifacts", security(("bearer" = [])),
    responses((status = 200, description = "Latest version of each global artifact", body = Vec<ArtifactOut>)))]
pub async fn list_global_artifacts(State(st): State<AppState>, Authn(user): Authn) -> ApiResult<Json<Vec<ArtifactOut>>> {
    user.require_global("globals:read")?;
    Ok(Json(latest_global(&st).await?.into_iter().map(|(name, version, size, sha256)| ArtifactOut { name, version, size, sha256, origin: "global".into(), shadows_global: false }).collect()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Deserialize)]
pub struct ByHash {
    sha256: String,
}

/// Agent download: `Authorization: Delbert-Agent <base64 of the proof JSON>`.
#[utoipa::path(get, path = "/v1/agent/{tenant}/{agent}/artifacts/{name}", tag = "artifacts",
    params(("tenant" = String, Path), ("agent" = String, Path), ("name" = String, Path), ("sha256" = String, Query)),
    responses((status = 200, content_type = "application/octet-stream"), (status = 401), (status = 404)))]
pub async fn agent_download(
    State(st): State<AppState>,
    Path((tenant, agent, name)): Path<(String, String, String)>,
    Query(q): Query<ByHash>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let unauthorized = || ApiError(StatusCode::UNAUTHORIZED, "invalid agent proof".into());
    let proof: Proof = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Delbert-Agent "))
        .and_then(|v| B64.decode(v).ok())
        .and_then(|v| serde_json::from_slice(&v).ok())
        .ok_or_else(unauthorized)?;
    let body = Value::String(format!("{name}:{}", q.sha256));
    if !crate::bus::proven(&st, "artifact", &tenant, &agent, &body, Some(&proof)).await {
        return Err(unauthorized());
    }
    let _ = authn::MAX_SKEW_SECS; // documented window, enforced in `proven`
    let tid = tenant_id(&st.pool, &tenant).await?;
    content_response(&st, tid, &name, &q.sha256).await
}

pub(crate) fn blob_error(e: crate::blobs::BlobError) -> ApiError {
    tracing::error!("artifact store: {e}");
    ApiError(StatusCode::BAD_GATEWAY, "artifact store unavailable".into())
}

/// Whose content this is: the tenant's own artifact, or else the global one of that name and hash.
async fn owner_of(st: &AppState, tid: sqlx::types::Uuid, name: &str, sha256: &str) -> ApiResult<Option<sqlx::types::Uuid>> {
    let own: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM artifacts WHERE tenant_id = $1 AND name = $2 AND sha256 = decode($3, 'hex'))").bind(tid).bind(name).bind(sha256).fetch_one(&st.pool).await?;
    if own {
        return Ok(Some(tid));
    }
    let global: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM global_artifacts WHERE name = $1 AND sha256 = decode($2, 'hex'))").bind(name).bind(sha256).fetch_one(&st.pool).await?;
    Ok(global.then_some(GLOBAL_TENANT))
}

/// The bytes of a small artifact (a template to preview), checked against its hash.
pub(crate) async fn read_small(st: &AppState, tid: sqlx::types::Uuid, name: &str, sha256: &str, limit: usize) -> ApiResult<Vec<u8>> {
    let not_found = || ApiError(StatusCode::NOT_FOUND, "artifact not found".into());
    let owner = owner_of(st, tid, name, sha256).await?.ok_or_else(not_found)?;
    let mut stream = st.blobs.get(owner, sha256).await.map_err(blob_error)?.ok_or_else(not_found)?;
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk.map_err(blob_error)?);
        if out.len() > limit {
            return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "template too large to preview".into()));
        }
    }
    if hex(&Sha256::digest(&out)) != sha256 {
        return Err(ApiError(StatusCode::BAD_GATEWAY, "stored content does not match its hash".into()));
    }
    Ok(out)
}

/// Stream the version of `name` with this hash, if the tenant has it. The bytes are hashed on
/// the way out: a corrupted object aborts the response instead of being served as valid.
pub(crate) async fn content_response(st: &AppState, tid: sqlx::types::Uuid, name: &str, sha256: &str) -> ApiResult<Response> {
    let not_found = || ApiError(StatusCode::NOT_FOUND, "artifact not found".into());
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(not_found());
    }
    let sha256 = sha256.to_ascii_lowercase();
    let owner = owner_of(st, tid, name, &sha256).await?.ok_or_else(not_found)?;
    stream_blob(st, owner, sha256).await
}

/// Stream an object of the store (`owner`: a tenant id or `GLOBAL_TENANT`), hashed on the way out.
pub(crate) async fn stream_blob(st: &AppState, owner: sqlx::types::Uuid, sha256: String) -> ApiResult<Response> {
    let not_found = || ApiError(StatusCode::NOT_FOUND, "artifact not found".into());
    let stream = st.blobs.get(owner, &sha256).await.map_err(blob_error)?.ok_or_else(|| {
        tracing::error!("artifact {sha256} is registered but missing from the store");
        not_found()
    })?;
    let hasher = std::sync::Arc::new(std::sync::Mutex::new(Sha256::new()));
    let h = hasher.clone();
    let body = stream
        .map(move |chunk| {
            let chunk = chunk.map_err(std::io::Error::other)?;
            h.lock().expect("hasher lock").update(&chunk);
            Ok::<_, std::io::Error>(chunk)
        })
        .chain(futures::stream::once(async move {
            let got = hex(&hasher.lock().expect("hasher lock").clone().finalize());
            if got == sha256 { Ok(bytes::Bytes::new()) } else { Err(std::io::Error::other("stored content does not match its hash")) }
        }));
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], Body::from_stream(body)).into_response())
}
