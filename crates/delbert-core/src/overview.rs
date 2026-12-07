//! Fleet overview for the console's dashboard: totals and the agents that need a look, in one query
//! instead of one request per tenant (so it has no tenant limit). Limited to the tenants the caller
//! can reach.

use axum::{
    Json,
    extract::{Query, State},
};
use serde::{Deserialize, Serialize};
use sqlx::types::Uuid;
use utoipa::{IntoParams, ToSchema};

use crate::{
    api::{ApiResult, AppState},
    auth::Authn,
};

/// Agents listed under "needs attention".
const ATTENTION: i64 = 20;

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OverviewQuery {
    /// An agent whose last report is older than this many seconds counts as silent (default 600, at least 30).
    pub stale_secs: Option<i64>,
}

#[derive(Serialize, ToSchema)]
pub struct AttentionAgent {
    pub tenant: String,
    pub name: String,
    /// `inconsistent` (rolled back or stopped, see remediation), `drifted` (reported, not compliant) or `silent` (never reported, or not for a while).
    pub state: String,
    /// Unix seconds of the last report.
    pub reported_at: Option<i64>,
}

#[derive(Serialize, ToSchema)]
pub struct Overview {
    pub tenants: i64,
    pub agents: i64,
    pub compliant: i64,
    pub drifted: i64,
    pub silent: i64,
    /// Of the drifted: agents that rolled back or stopped after a failed update and wait for a person.
    pub inconsistent: i64,
    /// Inconsistent and drifted agents first, then the silent ones (longest silent first); at most 20.
    pub attention: Vec<AttentionAgent>,
    /// The certificate inventory (`tls_watch`) of the same tenants.
    pub certificates: crate::certinv::CertificateSummary,
}

#[utoipa::path(get, path = "/v1/overview", tag = "agents", security(("bearer" = [])), params(OverviewQuery), responses((status = 200, body = Overview)))]
pub async fn overview(State(st): State<AppState>, Authn(user): Authn, Query(q): Query<OverviewQuery>) -> ApiResult<Json<Overview>> {
    let stale = q.stale_secs.unwrap_or(600).max(30) as f64;
    // `None`: every tenant (global grant).
    let scope: Option<Vec<Uuid>> = user.tenants_with("agents:read");
    let tenants: i64 = sqlx::query_scalar("SELECT count(*) FROM tenants WHERE archived_at IS NULL AND ($1::uuid[] IS NULL OR id = ANY($1))").bind(&scope).fetch_one(&st.pool).await?;
    let (agents, compliant, drifted, silent, inconsistent): (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), \
                count(*) FILTER (WHERE r.received_at > now() - make_interval(secs => $2) AND r.compliant), \
                count(*) FILTER (WHERE r.received_at > now() - make_interval(secs => $2) AND NOT r.compliant), \
                count(*) FILTER (WHERE r.received_at IS NULL OR r.received_at <= now() - make_interval(secs => $2)), \
                count(*) FILTER (WHERE r.received_at > now() - make_interval(secs => $2) AND jsonb_typeof(r.report->'remediation') = 'object') \
         FROM agents a JOIN tenants t ON t.id = a.tenant_id LEFT JOIN agent_reports r ON r.agent_id = a.id \
         WHERE t.archived_at IS NULL AND ($1::uuid[] IS NULL OR a.tenant_id = ANY($1))",
    )
    .bind(&scope)
    .bind(stale)
    .fetch_one(&st.pool)
    .await?;
    let rows: Vec<(String, String, Option<bool>, Option<i64>, Option<bool>)> = sqlx::query_as(
        "SELECT t.name, a.name, (r.received_at > now() - make_interval(secs => $2)) AS reported, (EXTRACT(EPOCH FROM r.received_at))::bigint, \
                (jsonb_typeof(r.report->'remediation') = 'object') \
         FROM agents a JOIN tenants t ON t.id = a.tenant_id LEFT JOIN agent_reports r ON r.agent_id = a.id \
         WHERE t.archived_at IS NULL AND ($1::uuid[] IS NULL OR a.tenant_id = ANY($1)) \
           AND (r.received_at IS NULL OR r.received_at <= now() - make_interval(secs => $2) OR NOT r.compliant) \
         ORDER BY COALESCE(jsonb_typeof(r.report->'remediation') = 'object', false) DESC, COALESCE(r.received_at > now() - make_interval(secs => $2), false) DESC, r.received_at NULLS FIRST, t.name, a.name LIMIT $3",
    )
    .bind(&scope)
    .bind(stale)
    .bind(ATTENTION)
    .fetch_all(&st.pool)
    .await?;
    let attention = rows
        .into_iter()
        .map(|(tenant, name, reported, reported_at, inconsistent)| {
            let state = if inconsistent == Some(true) { "inconsistent" } else if reported == Some(true) { "drifted" } else { "silent" };
            AttentionAgent { tenant, name, state: state.into(), reported_at }
        })
        .collect();
    let certificates = crate::certinv::summary(&st.pool, &scope, st.cert_alert_days.iter().copied().max().unwrap_or(30)).await?;
    Ok(Json(Overview { tenants, agents, compliant, drifted, silent, inconsistent, attention, certificates }))
}
