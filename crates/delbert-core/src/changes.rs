//! Four-eyes approval for shared artifacts and variables (migration `0030`, docs/RBAC.md
//! "Change requests").
//!
//! When a tenant has `approval_required` (the same switch that gates policy versions), or the
//! platform has `globals_approval_required` for global artifacts and variables, a write through
//! the API does not take effect: it becomes a **change request** (`202 Accepted`). Someone else
//! approves it, and the change is applied in the same transaction, or rejects it (with a
//! comment); the requester may withdraw it. The requester can never approve their own request,
//! not even an administrator.
//!
//! An artifact's content goes to the object store at submission (content-addressed: harmless
//! until a version row points to it), so reviewers can download exactly what they approve.
//! Changes made by a content source (`content.rs`) are not gated here: the review happens in the
//! source (a merge request on the git repository).

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::types::Uuid;
use utoipa::ToSchema;

use crate::{
    api::{ApiError, ApiResult, AppState, SeqPage},
    approval::Comment,
    audit::{self, NewEvent},
    auth::{Authn, CurrentUser},
};

/// A change waiting for, or decided by, a second person.
#[derive(Serialize, ToSchema)]
pub struct ChangeRequestOut {
    pub id: i64,
    /// `artifact` or `variable`.
    pub kind: String,
    /// `put` or `delete` (artifacts: `put` only).
    pub op: String,
    pub name: String,
    /// Variables: `global`, `tenant`, `group` or `agent`; empty for artifacts.
    pub scope: String,
    /// Variables: the group or agent name; empty otherwise.
    pub target: String,
    /// Artifact: `{sha256, size}`. Variable put: `{value, locked}`. Delete: `{}`.
    pub payload: Value,
    /// `submitted`, `applied`, `rejected` or `withdrawn`.
    pub state: String,
    pub requested_by: String,
    /// Unix seconds.
    pub requested_at: i64,
    pub decided_by: Option<String>,
    pub decided_at: Option<i64>,
    pub comment: Option<String>,
}

type Row = (i64, String, String, String, String, String, Value, String, String, i64, Option<String>, Option<i64>, Option<String>);

const COLUMNS: &str = "id, kind, op, name, scope, target, payload, state, requested_by, (EXTRACT(EPOCH FROM requested_at))::bigint, \
                       decided_by, (EXTRACT(EPOCH FROM decided_at))::bigint, comment";

fn out(r: Row) -> ChangeRequestOut {
    ChangeRequestOut { id: r.0, kind: r.1, op: r.2, name: r.3, scope: r.4, target: r.5, payload: r.6, state: r.7, requested_by: r.8, requested_at: r.9, decided_by: r.10, decided_at: r.11, comment: r.12 }
}

/// Whether writes to the tenant's artifacts and variables need approval.
pub async fn tenant_approval(st: &AppState, tid: Uuid) -> ApiResult<bool> {
    Ok(sqlx::query_scalar("SELECT approval_required FROM tenants WHERE id = $1").bind(tid).fetch_one(&st.pool).await?)
}

/// Whether writes to global artifacts and variables need approval.
pub async fn globals_approval(st: &AppState) -> ApiResult<bool> {
    Ok(sqlx::query_scalar("SELECT globals_approval_required FROM platform_settings").fetch_one(&st.pool).await?)
}

/// Requests of a tenant (`Some`) or of the globals (`None`) still waiting for a decision.
pub(crate) async fn count_open(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, tid: Option<Uuid>) -> ApiResult<i64> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM change_requests WHERE tenant_id IS NOT DISTINCT FROM $1 AND state = 'submitted'").bind(tid).fetch_one(&mut **tx).await?)
}

/// File a change request (the caller has already checked permission and validity) and answer
/// `202 Accepted` with it.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn submit(st: &AppState, actor: &str, tid: Option<Uuid>, kind: &str, op: &str, name: &str, scope: &str, target: &str, payload: Value) -> ApiResult<Response> {
    let mut tx = st.pool.begin().await?;
    let row: Row = sqlx::query_as(&format!(
        "INSERT INTO change_requests (tenant_id, kind, op, name, scope, target, payload, requested_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {COLUMNS}"
    ))
    .bind(tid)
    .bind(kind)
    .bind(op)
    .bind(name)
    .bind(scope)
    .bind(target)
    .bind(&payload)
    .bind(actor)
    .fetch_one(&mut *tx)
    .await?;
    // The audit trail records hashes of variable values, never the values themselves.
    let details = json!({ "id": row.0, "kind": kind, "op": op, "scope": scope, "target": target, "sha256": payload.get("sha256") });
    audit::append(&mut tx, &NewEvent { tenant_id: tid, actor, action: "change.submit", target: Some(name), outcome: "ok", details }).await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(out(row))).into_response())
}

// --- platform settings -------------------------------------------------------------------

#[derive(Serialize, Deserialize, ToSchema)]
pub struct GlobalSettings {
    /// Changes to global artifacts and variables need approval by a second person (`globals:approve`).
    pub approval_required: bool,
}

#[utoipa::path(get, path = "/v1/globals/settings", tag = "globals", security(("bearer" = [])), responses((status = 200, body = GlobalSettings)))]
pub async fn get_global_settings(State(st): State<AppState>, Authn(user): Authn) -> ApiResult<Json<GlobalSettings>> {
    user.require_global("globals:read")?;
    Ok(Json(GlobalSettings { approval_required: globals_approval(&st).await? }))
}

#[utoipa::path(put, path = "/v1/globals/settings", tag = "globals", security(("bearer" = [])), request_body = GlobalSettings,
    description = "Switching approval on needs `globals:write`; switching it off needs `globals:approve` and no open request.",
    responses((status = 204), (status = 403), (status = 409, description = "Requests are waiting for a decision")))]
pub async fn put_global_settings(State(st): State<AppState>, Authn(user): Authn, Json(body): Json<GlobalSettings>) -> ApiResult<StatusCode> {
    user.require_global("globals:write")?;
    let mut tx = st.pool.begin().await?;
    let current: bool = sqlx::query_scalar("SELECT globals_approval_required FROM platform_settings FOR UPDATE").fetch_one(&mut *tx).await?;
    if current && !body.approval_required {
        user.require_global("globals:approve")?;
        let open = count_open(&mut tx, None).await?;
        if open > 0 {
            return Err(ApiError(StatusCode::CONFLICT, format!("{open} change request(s) are waiting: approve, reject or withdraw them first")));
        }
    }
    sqlx::query("UPDATE platform_settings SET globals_approval_required = $1").bind(body.approval_required).execute(&mut *tx).await?;
    audit::append(&mut tx, &NewEvent { tenant_id: None, actor: &user.username, action: "globals.settings", target: None, outcome: "ok", details: json!({ "approval_required": body.approval_required }) }).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- reading -----------------------------------------------------------------------------

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ChangeFilter {
    /// Only requests in this state (`submitted`, `applied`, `rejected`, `withdrawn`).
    pub state: Option<String>,
}

/// Whose requests: one tenant's or the platform's.
enum Owner {
    Tenant(Uuid, String),
    Global,
}

impl Owner {
    fn tid(&self) -> Option<Uuid> {
        match self {
            Owner::Tenant(t, _) => Some(*t),
            Owner::Global => None,
        }
    }

    /// Check `permission` and identify the owner. Tenant requests need the tenant permission,
    /// global ones the matching `globals:` one.
    async fn of(st: &AppState, user: &CurrentUser, tenant: Option<&str>, tenant_perm: &str, global_perm: &str) -> ApiResult<Owner> {
        match tenant {
            Some(t) => Ok(Owner::Tenant(user.tenant(&st.pool, t, tenant_perm).await?, t.to_owned())),
            None => {
                user.require_global(global_perm)?;
                Ok(Owner::Global)
            }
        }
    }
}

async fn list(st: &AppState, owner: Owner, filter: ChangeFilter, page: SeqPage) -> ApiResult<(HeaderMap, Json<Vec<ChangeRequestOut>>)> {
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM change_requests WHERE tenant_id IS NOT DISTINCT FROM $1 AND ($2::text IS NULL OR state = $2) AND id < $3 ORDER BY id DESC LIMIT $4"
    ))
    .bind(owner.tid())
    .bind(filter.state)
    .bind(page.below())
    .bind(page.limit() + 1)
    .fetch_all(&st.pool)
    .await?;
    let mut rows: Vec<ChangeRequestOut> = rows.into_iter().map(out).collect();
    let headers = page.cut(&mut rows, |c| c.id);
    Ok((headers, Json(rows)))
}

async fn one(st: &AppState, owner: &Owner, id: i64) -> ApiResult<ChangeRequestOut> {
    let row: Option<Row> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM change_requests WHERE id = $1 AND tenant_id IS NOT DISTINCT FROM $2"))
        .bind(id)
        .bind(owner.tid())
        .fetch_optional(&st.pool)
        .await?;
    row.map(out).ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "change request not found".into()))
}

#[utoipa::path(get, path = "/v1/tenants/{tenant}/changes", tag = "changes", security(("bearer" = [])),
    params(("tenant" = String, Path), ChangeFilter, SeqPage),
    responses((status = 200, description = "Newest first", body = Vec<ChangeRequestOut>, headers(("x-next-after" = i64, description = "Present when older requests exist"))), (status = 404)))]
pub async fn list_tenant_changes(State(st): State<AppState>, Authn(user): Authn, Path(tenant): Path<String>, Query(filter): Query<ChangeFilter>, Query(page): Query<SeqPage>) -> ApiResult<(HeaderMap, Json<Vec<ChangeRequestOut>>)> {
    let owner = Owner::of(&st, &user, Some(&tenant), "policies:read", "").await?;
    list(&st, owner, filter, page).await
}

#[utoipa::path(get, path = "/v1/globals/changes", tag = "changes", security(("bearer" = [])), params(ChangeFilter, SeqPage),
    responses((status = 200, description = "Newest first", body = Vec<ChangeRequestOut>, headers(("x-next-after" = i64, description = "Present when older requests exist")))))]
pub async fn list_global_changes(State(st): State<AppState>, Authn(user): Authn, Query(filter): Query<ChangeFilter>, Query(page): Query<SeqPage>) -> ApiResult<(HeaderMap, Json<Vec<ChangeRequestOut>>)> {
    let owner = Owner::of(&st, &user, None, "", "globals:read").await?;
    list(&st, owner, filter, page).await
}

#[utoipa::path(get, path = "/v1/tenants/{tenant}/changes/{id}", tag = "changes", security(("bearer" = [])),
    params(("tenant" = String, Path), ("id" = i64, Path)), responses((status = 200, body = ChangeRequestOut), (status = 404)))]
pub async fn get_tenant_change(State(st): State<AppState>, Authn(user): Authn, Path((tenant, id)): Path<(String, i64)>) -> ApiResult<Json<ChangeRequestOut>> {
    let owner = Owner::of(&st, &user, Some(&tenant), "policies:read", "").await?;
    Ok(Json(one(&st, &owner, id).await?))
}

#[utoipa::path(get, path = "/v1/globals/changes/{id}", tag = "changes", security(("bearer" = [])),
    params(("id" = i64, Path)), responses((status = 200, body = ChangeRequestOut), (status = 404)))]
pub async fn get_global_change(State(st): State<AppState>, Authn(user): Authn, Path(id): Path<i64>) -> ApiResult<Json<ChangeRequestOut>> {
    let owner = Owner::of(&st, &user, None, "", "globals:read").await?;
    Ok(Json(one(&st, &owner, id).await?))
}

/// The proposed content of an artifact request, for review.
async fn content(st: &AppState, owner: Owner, id: i64) -> ApiResult<Response> {
    let c = one(st, &owner, id).await?;
    let sha = c.payload.get("sha256").and_then(Value::as_str).filter(|_| c.kind == "artifact").ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not an artifact request".into()))?;
    crate::artifacts::stream_blob(st, owner.tid().unwrap_or(crate::artifacts::GLOBAL_TENANT), sha.to_owned()).await
}

#[utoipa::path(get, path = "/v1/tenants/{tenant}/changes/{id}/content", tag = "changes", security(("bearer" = [])),
    params(("tenant" = String, Path), ("id" = i64, Path)),
    responses((status = 200, description = "The proposed artifact content", content_type = "application/octet-stream", body = Vec<u8>), (status = 404)))]
pub async fn tenant_change_content(State(st): State<AppState>, Authn(user): Authn, Path((tenant, id)): Path<(String, i64)>) -> ApiResult<Response> {
    let owner = Owner::of(&st, &user, Some(&tenant), "artifacts:read", "").await?;
    content(&st, owner, id).await
}

#[utoipa::path(get, path = "/v1/globals/changes/{id}/content", tag = "changes", security(("bearer" = [])), params(("id" = i64, Path)),
    responses((status = 200, description = "The proposed artifact content", content_type = "application/octet-stream", body = Vec<u8>), (status = 404)))]
pub async fn global_change_content(State(st): State<AppState>, Authn(user): Authn, Path(id): Path<i64>) -> ApiResult<Response> {
    let owner = Owner::of(&st, &user, None, "", "globals:read").await?;
    content(&st, owner, id).await
}

// --- decisions ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Decision {
    Approve,
    Reject,
    Withdraw,
}

impl Decision {
    fn name(self) -> &'static str {
        match self {
            Decision::Approve => "approve",
            Decision::Reject => "reject",
            Decision::Withdraw => "withdraw",
        }
    }

    fn state(self) -> &'static str {
        match self {
            Decision::Approve => "applied",
            Decision::Reject => "rejected",
            Decision::Withdraw => "withdrawn",
        }
    }

    /// Permission needed: reviewers approve and reject, the requester withdraws.
    fn permissions(self) -> (&'static str, &'static str) {
        match self {
            Decision::Approve | Decision::Reject => ("policies:approve", "globals:approve"),
            Decision::Withdraw => ("policies:read", "globals:read"),
        }
    }
}

async fn decide(st: &AppState, user: &CurrentUser, tenant: Option<&str>, id: i64, decision: Decision, comment: Option<String>) -> ApiResult<StatusCode> {
    let (tenant_perm, global_perm) = decision.permissions();
    let owner = Owner::of(st, user, tenant, tenant_perm, global_perm).await?;
    let comment = comment.map(|c| c.trim().to_owned()).filter(|c| !c.is_empty());
    if decision == Decision::Reject && comment.is_none() {
        return Err(ApiError(StatusCode::UNPROCESSABLE_ENTITY, "a comment is required to reject".into()));
    }
    let mut tx = st.pool.begin().await?;
    let row: Option<Row> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM change_requests WHERE id = $1 AND tenant_id IS NOT DISTINCT FROM $2 FOR UPDATE"))
        .bind(id)
        .bind(owner.tid())
        .fetch_optional(&mut *tx)
        .await?;
    let c = row.map(out).ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "change request not found".into()))?;
    if c.state != "submitted" {
        return Err(ApiError(StatusCode::CONFLICT, format!("the request is already {}", c.state)));
    }
    match decision {
        // Four eyes: never the requester, no override.
        Decision::Approve | Decision::Reject if c.requested_by == user.username => {
            return Err(ApiError(StatusCode::FORBIDDEN, "the requester of a change cannot review it".into()));
        }
        Decision::Withdraw if c.requested_by != user.username => {
            return Err(ApiError(StatusCode::FORBIDDEN, "only the requester can withdraw a change".into()));
        }
        _ => {}
    }
    if decision == Decision::Approve {
        apply(st, &mut tx, &owner, &c).await?;
    }
    sqlx::query("UPDATE change_requests SET state = $2, decided_by = $3, decided_at = now(), comment = $4 WHERE id = $1")
        .bind(id)
        .bind(decision.state())
        .bind(&user.username)
        .bind(&comment)
        .execute(&mut *tx)
        .await?;
    audit::append(&mut tx, &NewEvent {
        tenant_id: owner.tid(), actor: &user.username, action: &format!("change.{}", decision.name()), target: Some(&c.name), outcome: "ok",
        details: json!({ "id": id, "kind": c.kind, "op": c.op, "requested_by": c.requested_by, "comment": comment }),
    })
    .await?;
    tx.commit().await?;
    if decision == Decision::Approve {
        match &owner {
            Owner::Tenant(tid, name) => crate::api::notify_tenant(st, name, *tid).await,
            Owner::Global => crate::api::notify_all(st).await,
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Carry out an approved request inside the decision's transaction. The checks of a direct write
/// run again: the state may have changed since submission.
async fn apply(st: &AppState, tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, owner: &Owner, c: &ChangeRequestOut) -> ApiResult<()> {
    let tid = owner.tid();
    let author = c.requested_by.as_str();
    let conflict = |e: ApiError| if e.0 == StatusCode::NOT_FOUND { ApiError(StatusCode::CONFLICT, format!("cannot apply: {}", e.1)) } else { e };
    if let Some(t) = tid {
        let key = if c.kind == "artifact" { c.name.clone() } else { crate::content::variable_key(&c.scope, &c.target, &c.name) };
        crate::content::ensure_unowned(&st.pool, t, &c.kind, &key).await?;
    }
    match (c.kind.as_str(), c.op.as_str()) {
        ("artifact", "put") => {
            let bad = || ApiError(StatusCode::INTERNAL_SERVER_ERROR, "malformed artifact request".into());
            let sha_hex = c.payload["sha256"].as_str().ok_or_else(bad)?;
            let sha: Vec<u8> = (0..sha_hex.len()).step_by(2).map(|i| u8::from_str_radix(&sha_hex[i..i + 2], 16)).collect::<Result<_, _>>().map_err(|_| bad())?;
            let size = c.payload["size"].as_i64().ok_or_else(bad)?;
            crate::artifacts::insert_version(tx, tid, &c.name, &sha, size, author).await?;
        }
        ("artifact", "delete") => {
            crate::artifacts::retire(tx, tid, &c.name, author).await.map_err(conflict)?;
        }
        ("variable", "put") => {
            let body = crate::variables::NewVariable { value: c.payload["value"].clone(), locked: c.payload["locked"].as_bool().unwrap_or(false) };
            crate::variables::store_tx(tx, author, tid, &c.scope, &c.target, &c.name, &body).await?;
        }
        ("variable", "delete") => {
            crate::variables::remove_tx(tx, author, tid, &c.scope, &c.target, &c.name).await.map_err(conflict)?;
        }
        _ => return Err(ApiError(StatusCode::INTERNAL_SERVER_ERROR, "unknown change request".into())),
    }
    Ok(())
}

macro_rules! decision_handlers {
    ($tenant_fn:ident, $global_fn:ident, $decision:expr, $verb:literal, $perm:literal) => {
        #[utoipa::path(post, path = concat!("/v1/tenants/{tenant}/changes/{id}/", $verb), tag = "changes", security(("bearer" = [])),
            request_body = Comment, params(("tenant" = String, Path), ("id" = i64, Path)), description = $perm,
            responses((status = 204), (status = 403), (status = 404), (status = 409, description = "Already decided, or the change cannot be applied any more")))]
        pub async fn $tenant_fn(State(st): State<AppState>, Authn(user): Authn, Path((tenant, id)): Path<(String, i64)>, body: Option<Json<Comment>>) -> ApiResult<StatusCode> {
            decide(&st, &user, Some(&tenant), id, $decision, body.and_then(|Json(b)| b.comment)).await
        }

        #[utoipa::path(post, path = concat!("/v1/globals/changes/{id}/", $verb), tag = "changes", security(("bearer" = [])),
            request_body = Comment, params(("id" = i64, Path)), description = $perm,
            responses((status = 204), (status = 403), (status = 404), (status = 409, description = "Already decided, or the change cannot be applied any more")))]
        pub async fn $global_fn(State(st): State<AppState>, Authn(user): Authn, Path(id): Path<i64>, body: Option<Json<Comment>>) -> ApiResult<StatusCode> {
            decide(&st, &user, None, id, $decision, body.and_then(|Json(b)| b.comment)).await
        }
    };
}

decision_handlers!(approve_tenant_change, approve_global_change, Decision::Approve, "approve", "Requires `policies:approve` (tenant) or `globals:approve`; not the requester. Applies the change.");
decision_handlers!(reject_tenant_change, reject_global_change, Decision::Reject, "reject", "Requires `policies:approve` (tenant) or `globals:approve`; not the requester. A comment is required.");
decision_handlers!(withdraw_tenant_change, withdraw_global_change, Decision::Withdraw, "withdraw", "Only the requester.");
