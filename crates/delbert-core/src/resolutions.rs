//! Resolution records (docs/POLICY.md "Conflicts"): an administrator's decision for one conflict.
//!
//! A record names the conflict as the compiler reports it (`what`, e.g. `path '/etc/motd'` or
//! `variable 'port'`), where it holds (one agent, the agents of a group, or the whole tenant), the
//! policy that keeps the key (`winner`), a reason and an optional expiry. It comes before every
//! strategy. When the tenant requires approval a new or changed record waits for a second person
//! (`policies:approve`, not its author); otherwise it is active at once. Every change is audited and
//! makes the tenant's agents pull again.

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, types::Uuid};
use utoipa::ToSchema;

use crate::{
    api::{ApiError, ApiResult, AppState, check_name, notify_tenant},
    audit::{self, NewEvent},
    auth::Authn,
    compile::Decision,
};

#[derive(Serialize, ToSchema)]
pub struct ResolutionOut {
    pub id: i64,
    /// The conflict, as `conflicts[].what` reports it.
    pub what: String,
    /// `agent`, `group` or `tenant`.
    pub scope: String,
    /// The agent or the group; empty for `tenant`.
    pub target: String,
    /// The policy that keeps the key.
    pub winner: String,
    pub reason: String,
    /// Unix seconds; absent: no expiry.
    pub expires_at: Option<i64>,
    pub created_by: String,
    pub created_at: i64,
    pub approved_by: Option<String>,
    /// `pending` (waits for approval), `active` or `expired`.
    pub state: String,
}

#[derive(Deserialize, ToSchema)]
pub struct NewResolution {
    pub what: String,
    pub scope: String,
    #[serde(default)]
    pub target: String,
    pub winner: String,
    pub reason: String,
    /// Unix seconds, in the future.
    #[serde(default)]
    pub expires_at: Option<i64>,
}

type Row = (i64, String, String, String, String, String, Option<i64>, String, i64, Option<String>, bool, bool);

const COLUMNS: &str = "id, what, scope, target, winner, reason, (EXTRACT(EPOCH FROM expires_at))::bigint, created_by, \
    (EXTRACT(EPOCH FROM created_at))::bigint, approved_by, approved_at IS NOT NULL, expires_at IS NOT NULL AND expires_at <= now()";

fn out(r: Row) -> ResolutionOut {
    let state = if r.11 { "expired" } else if r.10 { "active" } else { "pending" };
    ResolutionOut { id: r.0, what: r.1, scope: r.2, target: r.3, winner: r.4, reason: r.5, expires_at: r.6, created_by: r.7, created_at: r.8, approved_by: r.9, state: state.into() }
}

/// The active records of a tenant: (what, scope, target, winner, id).
pub(crate) async fn active(pool: &PgPool, tid: Uuid) -> Result<Vec<(String, String, String, String, i64)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT what, scope, target, winner, id FROM conflict_resolutions \
         WHERE tenant_id = $1 AND approved_at IS NOT NULL AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(tid)
    .fetch_all(pool)
    .await
}

/// The records that hold for one agent, by conflict: the most specific scope wins (agent, group,
/// tenant), then the newest record.
pub(crate) fn narrow(records: &[(String, String, String, String, i64)], agent: &str, groups: &[String]) -> BTreeMap<String, Decision> {
    let mut best: BTreeMap<String, (u8, i64, String)> = BTreeMap::new();
    for (what, scope, target, winner, id) in records {
        let rank = match scope.as_str() {
            "agent" if target == agent => 2,
            "group" if groups.contains(target) => 1,
            "tenant" => 0,
            _ => continue,
        };
        if best.get(what).is_none_or(|b| (rank, *id) > (b.0, b.1)) {
            best.insert(what.clone(), (rank, *id, winner.clone()));
        }
    }
    best.into_iter().map(|(what, (_, id, winner))| (what, Decision { id, winner })).collect()
}

async fn check(st: &AppState, tid: Uuid, body: &NewResolution) -> ApiResult<()> {
    let bad = |m: &str| Err(ApiError(StatusCode::UNPROCESSABLE_ENTITY, m.into()));
    if body.what.trim().is_empty() || body.what.len() > 512 {
        return bad("what: 1-512 characters, as the conflict reports it");
    }
    if body.reason.trim().is_empty() || body.reason.len() > 1024 {
        return bad("reason: 1-1024 characters");
    }
    if body.expires_at.is_some_and(|t| t <= chrono_now()) {
        return bad("expires_at must be in the future");
    }
    match body.scope.as_str() {
        "tenant" if body.target.is_empty() => {}
        "group" => check_name(&body.target, "group")?,
        "agent" => {
            let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE tenant_id = $1 AND name = $2)").bind(tid).bind(&body.target).fetch_one(&st.pool).await?;
            if !exists {
                return bad("target: no such agent");
            }
        }
        _ => return bad("scope: agent, group or tenant (target only for agent and group)"),
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM policies WHERE tenant_id = $1 AND name = $2)").bind(tid).bind(&body.winner).fetch_one(&st.pool).await?;
    if !exists {
        return bad("winner: no such policy");
    }
    Ok(())
}

fn chrono_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

async fn approval(st: &AppState, tid: Uuid) -> ApiResult<bool> {
    Ok(sqlx::query_scalar("SELECT approval_required FROM tenants WHERE id = $1").bind(tid).fetch_one(&st.pool).await?)
}

async fn one(st: &AppState, tid: Uuid, id: i64) -> ApiResult<ResolutionOut> {
    let row: Option<Row> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM conflict_resolutions WHERE tenant_id = $1 AND id = $2")).bind(tid).bind(id).fetch_optional(&st.pool).await?;
    row.map(out).ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "resolution record not found".into()))
}

#[utoipa::path(get, path = "/v1/tenants/{tenant}/resolutions", tag = "policies", security(("bearer" = [])), operation_id = "list_resolutions",
    params(("tenant" = String, Path)), description = "Requires `policies:read`.", responses((status = 200, body = Vec<ResolutionOut>), (status = 404)))]
pub async fn list(State(st): State<AppState>, Authn(user): Authn, Path(tenant): Path<String>) -> ApiResult<Json<Vec<ResolutionOut>>> {
    let tid = user.tenant(&st.pool, &tenant, "policies:read").await?;
    let rows: Vec<Row> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM conflict_resolutions WHERE tenant_id = $1 ORDER BY what, id")).bind(tid).fetch_all(&st.pool).await?;
    Ok(Json(rows.into_iter().map(out).collect()))
}

#[utoipa::path(post, path = "/v1/tenants/{tenant}/resolutions", tag = "policies", security(("bearer" = [])), operation_id = "create_resolution",
    params(("tenant" = String, Path)), request_body = NewResolution,
    description = "Requires `policies:write`. Pending when the tenant requires approval, active otherwise.",
    responses((status = 201, body = ResolutionOut), (status = 404), (status = 422)))]
pub async fn create(State(st): State<AppState>, Authn(user): Authn, Path(tenant): Path<String>, Json(body): Json<NewResolution>) -> ApiResult<(StatusCode, Json<ResolutionOut>)> {
    let tid = user.tenant(&st.pool, &tenant, "policies:write").await?;
    check(&st, tid, &body).await?;
    let live = !approval(&st, tid).await?;
    let mut tx = st.pool.begin().await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO conflict_resolutions (tenant_id, what, scope, target, winner, reason, expires_at, created_by, approved_by, approved_at) \
         VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7), $8, CASE WHEN $9 THEN $8 END, CASE WHEN $9 THEN now() END) RETURNING id",
    )
    .bind(tid)
    .bind(&body.what)
    .bind(&body.scope)
    .bind(&body.target)
    .bind(&body.winner)
    .bind(&body.reason)
    .bind(body.expires_at.map(|t| t as f64))
    .bind(&user.username)
    .bind(live)
    .fetch_one(&mut *tx)
    .await?;
    audit_change(&mut tx, tid, &user.username, "resolution.create", id, &body, live).await?;
    tx.commit().await?;
    if live {
        notify_tenant(&st, &tenant, tid).await;
    }
    Ok((StatusCode::CREATED, Json(one(&st, tid, id).await?)))
}

#[utoipa::path(put, path = "/v1/tenants/{tenant}/resolutions/{id}", tag = "policies", security(("bearer" = [])), operation_id = "update_resolution",
    params(("tenant" = String, Path), ("id" = i64, Path)), request_body = NewResolution,
    description = "Requires `policies:write`. A change waits for approval again when the tenant requires it.",
    responses((status = 200, body = ResolutionOut), (status = 404), (status = 422)))]
pub async fn update(State(st): State<AppState>, Authn(user): Authn, Path((tenant, id)): Path<(String, i64)>, Json(body): Json<NewResolution>) -> ApiResult<Json<ResolutionOut>> {
    let tid = user.tenant(&st.pool, &tenant, "policies:write").await?;
    check(&st, tid, &body).await?;
    let live = !approval(&st, tid).await?;
    let mut tx = st.pool.begin().await?;
    let n = sqlx::query(
        "UPDATE conflict_resolutions SET what = $3, scope = $4, target = $5, winner = $6, reason = $7, expires_at = to_timestamp($8), created_by = $9, \
         approved_by = CASE WHEN $10 THEN $9 END, approved_at = CASE WHEN $10 THEN now() END WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tid)
    .bind(id)
    .bind(&body.what)
    .bind(&body.scope)
    .bind(&body.target)
    .bind(&body.winner)
    .bind(&body.reason)
    .bind(body.expires_at.map(|t| t as f64))
    .bind(&user.username)
    .bind(live)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "resolution record not found".into()));
    }
    audit_change(&mut tx, tid, &user.username, "resolution.update", id, &body, live).await?;
    tx.commit().await?;
    // Even a pending change takes the old decision out of force.
    notify_tenant(&st, &tenant, tid).await;
    Ok(Json(one(&st, tid, id).await?))
}

#[utoipa::path(post, path = "/v1/tenants/{tenant}/resolutions/{id}/approve", tag = "policies", security(("bearer" = [])), operation_id = "approve_resolution",
    params(("tenant" = String, Path), ("id" = i64, Path)), description = "Requires `policies:approve`; not the author.",
    responses((status = 200, body = ResolutionOut), (status = 403), (status = 404), (status = 409, description = "Already active")))]
pub async fn approve(State(st): State<AppState>, Authn(user): Authn, Path((tenant, id)): Path<(String, i64)>) -> ApiResult<Json<ResolutionOut>> {
    let tid = user.tenant(&st.pool, &tenant, "policies:approve").await?;
    let mut tx = st.pool.begin().await?;
    let row: Option<(String, bool)> = sqlx::query_as("SELECT created_by, approved_at IS NOT NULL FROM conflict_resolutions WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tid)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    let (author, approved) = row.ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "resolution record not found".into()))?;
    if approved {
        return Err(ApiError(StatusCode::CONFLICT, "already active".into()));
    }
    if author == user.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "the author of a resolution record cannot approve it".into()));
    }
    sqlx::query("UPDATE conflict_resolutions SET approved_by = $3, approved_at = now() WHERE tenant_id = $1 AND id = $2").bind(tid).bind(id).bind(&user.username).execute(&mut *tx).await?;
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action: "resolution.approve", target: Some(&id.to_string()), outcome: "ok", details: json!({ "author": author }) }).await?;
    tx.commit().await?;
    notify_tenant(&st, &tenant, tid).await;
    Ok(Json(one(&st, tid, id).await?))
}

#[utoipa::path(delete, path = "/v1/tenants/{tenant}/resolutions/{id}", tag = "policies", security(("bearer" = [])), operation_id = "delete_resolution",
    params(("tenant" = String, Path), ("id" = i64, Path)), description = "Requires `policies:write`.", responses((status = 204), (status = 404)))]
pub async fn delete(State(st): State<AppState>, Authn(user): Authn, Path((tenant, id)): Path<(String, i64)>) -> ApiResult<StatusCode> {
    let tid = user.tenant(&st.pool, &tenant, "policies:write").await?;
    let mut tx = st.pool.begin().await?;
    let row: Option<(String, String, String)> = sqlx::query_as("DELETE FROM conflict_resolutions WHERE tenant_id = $1 AND id = $2 RETURNING what, winner, reason")
        .bind(tid)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    let (what, winner, reason) = row.ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "resolution record not found".into()))?;
    audit::append(&mut tx, &NewEvent { tenant_id: Some(tid), actor: &user.username, action: "resolution.delete", target: Some(&id.to_string()), outcome: "ok", details: json!({ "what": what, "winner": winner, "reason": reason }) }).await?;
    tx.commit().await?;
    notify_tenant(&st, &tenant, tid).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn audit_change(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, tid: Uuid, actor: &str, action: &str, id: i64, b: &NewResolution, live: bool) -> ApiResult<()> {
    audit::append(tx, &NewEvent {
        tenant_id: Some(tid),
        actor,
        action,
        target: Some(&id.to_string()),
        outcome: "ok",
        details: json!({ "what": b.what, "scope": b.scope, "target": b.target, "winner": b.winner, "reason": b.reason, "expires_at": b.expires_at, "live": live }),
    })
    .await?;
    Ok(())
}

/// Records waiting for approval (they block switching approval off, like other pending changes).
pub(crate) async fn count_pending(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, tid: Uuid) -> ApiResult<i64> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM conflict_resolutions WHERE tenant_id = $1 AND approved_at IS NULL").bind(tid).fetch_one(&mut **tx).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_most_specific_then_newest_record_holds() {
        let r = |what: &str, scope: &str, target: &str, winner: &str, id| (what.to_string(), scope.to_string(), target.to_string(), winner.to_string(), id);
        let records = [r("k", "tenant", "", "t", 1), r("k", "group", "web", "g", 2), r("k", "group", "web", "g2", 3), r("k", "agent", "other", "x", 4), r("j", "tenant", "", "t", 5)];
        let got = narrow(&records, "a1", &["web".into()]);
        assert_eq!((got["k"].id, got["k"].winner.as_str()), (3, "g2"));
        assert_eq!(got["j"].id, 5);
        let got = narrow(&records, "other", &[]);
        assert_eq!(got["k"].winner, "x");
    }
}
