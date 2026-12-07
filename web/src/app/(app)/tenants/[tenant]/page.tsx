import type { Metadata } from "next";
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { ArtifactUpload } from "@/components/artifact-upload";
import { ChangeRequests } from "@/components/change-requests";
import { EnrollmentKeys } from "@/components/enrollment-keys";
import { SecretsPanel } from "@/components/secrets-panel";
import { AcmeIssuersPanel } from "@/components/acme-issuers-panel";
import { DeliveriesPanel } from "@/components/deliveries-panel";
import { DeleteButton } from "@/components/delete-button";
import { ConflictsPanel } from "@/components/conflicts-panel";
import { VariablesPanel } from "@/components/variables-panel";
import { AgentAdmin } from "@/components/agent-admin";
import { TenantAccess } from "@/components/tenant-access";
import { TenantArchive } from "@/components/tenant-archive";
import { AgentsTable } from "@/components/agents-table";
import { Badge, Card, Cell, Notice, PageHeader, Row, Table } from "@/components/ui";
import { core } from "@/lib/core";
import { PAGE, stamp, unwrap, unwrapAll } from "@/lib/data";
import { requireMe } from "@/lib/me";
import { can, canGlobal } from "@/lib/perm";

type Props = { params: Promise<{ tenant: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  return { title: decodeURIComponent((await params).tenant) };
}

export default async function Tenant({ params }: Props) {
  const tenant = decodeURIComponent((await params).tenant);
  const { me, token } = await requireMe();
  const t = await getTranslations("tenants");
  const tAccess = await getTranslations("access");
  const tAgents = await getTranslations("agentAdmin");
  const api = core(token);
  const p = { params: { path: { tenant } } };
  const [agents, policies, artifacts, secrets, keys, assignments, settings, roles, variables, changes, issuers, deliveries, resolutions] = await Promise.all([
    unwrapAll((after) => api.GET("/v1/tenants/{tenant}/agents", { params: { path: { tenant }, query: { limit: PAGE, after } } })),
    unwrapAll((after) => api.GET("/v1/tenants/{tenant}/policies", { params: { path: { tenant }, query: { limit: PAGE, after } } })),
    api.GET("/v1/tenants/{tenant}/artifacts", p),
    api.GET("/v1/tenants/{tenant}/secrets", p),
    api.GET("/v1/tenants/{tenant}/enrollment-keys", p),
    api.GET("/v1/tenants/{tenant}/assignments", p),
    api.GET("/v1/tenants/{tenant}/settings", p),
    api.GET("/v1/roles"),
    api.GET("/v1/tenants/{tenant}/variables", p),
    api.GET("/v1/tenants/{tenant}/changes", { params: { path: { tenant }, query: { limit: 50 } } }),
    api.GET("/v1/tenants/{tenant}/acme-issuers", p),
    api.GET("/v1/tenants/{tenant}/deliveries", p),
    api.GET("/v1/tenants/{tenant}/resolutions", p),
  ]);
  const res = unwrap(resolutions);
  const dlv = unwrap(deliveries);
  const [a, pol, art, sec, ek] = [agents, policies, unwrap(artifacts), unwrap(secrets), unwrap(keys)];
  const [asg, cfg, rl, vars, chg] = [unwrap(assignments), unwrap(settings), unwrap(roles), unwrap(variables), unwrap(changes)];
  const now = Math.floor(Date.now() / 1000);
  const denied = <Notice>{t("denied")}</Notice>;

  return (
    <div className="space-y-6">
      <PageHeader title={tenant} back={{ href: "/tenants", label: t("title") }} />
      <Card id="agents" title={t("agents")}>
        {a ? <AgentsTable agents={a.map((x) => ({ ...x, tenant }))} /> : denied}
        {a && can(me, "agents:write", tenant) && (
          <details className="mt-4">
            <summary className="cursor-pointer text-sm font-medium text-accent">{tAgents("manage")}</summary>
            <div className="mt-3">
              <AgentAdmin tenant={tenant} agents={a.map((x) => ({ name: x.name, groups: x.groups }))} />
            </div>
          </details>
        )}
      </Card>
      {ek && (
        <Card id="keys" title={t("keys")}>
          <EnrollmentKeys tenant={tenant} canWrite={can(me, "agents:enroll", tenant)} keys={ek.map((k) => ({ ...k, expired: k.expires_at < now, expiresLabel: stamp(k.expires_at) }))} />
        </Card>
      )}
      <Card id="policies" title={t("policies")}>
        {can(me, "policies:write", tenant) && (
          <Link href={`/tenants/${encodeURIComponent(tenant)}/policies/new`} className="mb-3 inline-block rounded-md bg-action px-3 py-1.5 text-sm font-medium text-action-fg">
            {t("newPolicy")}
          </Link>
        )}
        {pol ? (
          <Table caption={t("policies")} head={[t("name"), t("activeVersion"), t("latestVersion")]} empty={t("noPolicies")}>
            {pol.map((x) => (
              <Row key={x.name}>
                <Cell>
                  <Link href={`/tenants/${encodeURIComponent(tenant)}/policies/${encodeURIComponent(x.name)}`} className="font-medium text-accent hover:underline">
                    {x.name}
                  </Link>
                </Cell>
                <Cell>{x.active_version ?? <Badge>{t("inactive")}</Badge>}</Cell>
                <Cell>{x.latest_version ?? "—"}</Cell>
              </Row>
            ))}
          </Table>
        ) : (
          denied
        )}
      </Card>
      {res && cfg && (
        <Card id="conflicts" title={t("conflicts")}>
          <ConflictsPanel
            tenant={tenant}
            approvalRequired={cfg.approval_required}
            chain={cfg.conflict_strategy ?? null}
            coreChain={cfg.default_conflict_strategy ?? []}
            records={res.map((r) => ({ ...r, expiresLabel: r.expires_at ? stamp(r.expires_at) : null }))}
            policies={(pol ?? []).filter((x) => x.active).map((x) => x.name)}
            canSettings={can(me, "tenants:settings", tenant)}
            canWrite={can(me, "policies:write", tenant)}
            canApprove={can(me, "policies:approve", tenant)}
            me={me.username}
          />
        </Card>
      )}
      {asg && (
        <Card id="access" title={tAccess("title")}>
          <TenantAccess
            tenant={tenant}
            assignments={asg}
            roles={(rl ?? []).filter((r) => r.scope !== "global").map((r) => r.name)}
            approvalRequired={cfg ? cfg.approval_required : null}
            canAssign={can(me, "roles:assign", tenant)}
            canSettings={can(me, "tenants:settings", tenant)}
          />
        </Card>
      )}
      <div className="grid gap-6 md:grid-cols-2">
        <Card id="artifacts" title={t("artifacts")}>
          {art ? (
            <>
              {can(me, "artifacts:write", tenant) && <ArtifactUpload tenant={tenant} />}
              <Table caption={t("artifacts")} head={[t("name"), t("version"), t("size"), "SHA-256", t("origin"), ""]} empty={t("noArtifacts")}>
                {art.map((x) => (
                  <Row key={x.name}>
                    <Cell>{x.name}</Cell>
                    <Cell>{x.version}</Cell>
                    <Cell>{x.size}</Cell>
                    <Cell mono>{x.sha256.slice(0, 12)}…</Cell>
                    <Cell>
                      {x.origin === "global" ? <Badge>{t("inherited")}</Badge> : x.shadows_global ? <Badge tone="ok">{t("overrides")}</Badge> : t("own")}
                    </Cell>
                    <Cell>{x.origin === "tenant" && can(me, "artifacts:write", tenant) && <DeleteButton path={`/v1/tenants/${encodeURIComponent(tenant)}/artifacts/${encodeURIComponent(x.name)}`} name={x.name} />}</Cell>
                  </Row>
                ))}
              </Table>
            </>
          ) : (
            denied
          )}
        </Card>
        <Card id="secrets" title={t("secrets")}>
          {sec ? <SecretsPanel tenant={tenant} canWrite={can(me, "secrets:write", tenant)} secrets={sec.map((x) => ({ ...x, updatedLabel: stamp(x.updated_at), expiresLabel: x.expires_at ? stamp(x.expires_at) : null, expiringSoon: !!x.expires_at && x.expires_at - now < 30 * 86400 }))} /> : denied}
        </Card>
      </div>
      {dlv && (
        <Card id="deliveries" title={t("deliveries")}>
          <DeliveriesPanel tenant={tenant} canWrite={can(me, "policies:write", tenant)} agents={(a ?? []).map((x) => x.name)} deliveries={dlv.map((d) => ({ ...d, updatedLabel: stamp(d.updated_at) }))} />
        </Card>
      )}
      {unwrap(issuers) && (
        <Card id="acme-issuers" title={t("acmeIssuers")}>
          <AcmeIssuersPanel tenant={tenant} issuers={unwrap(issuers) ?? []} canWrite={can(me, "secrets:write", tenant)} />
        </Card>
      )}
      {vars && (
        <Card id="variables" title={t("variables")}>
          <VariablesPanel tenant={tenant} variables={vars} canWrite={can(me, "policies:write", tenant)} />
        </Card>
      )}
      {chg && (cfg?.approval_required || chg.length > 0) && (
        <Card id="changes" title={t("changes")}>
          <ChangeRequests base={`/v1/tenants/${encodeURIComponent(tenant)}/changes`} changes={chg} me={me.username} canApprove={can(me, "policies:approve", tenant)} />
        </Card>
      )}
      {canGlobal(me, "tenants:delete") && (
        <Card id="danger" title={t("dangerZone")}>
          <TenantArchive tenant={tenant} />
        </Card>
      )}
    </div>
  );
}
