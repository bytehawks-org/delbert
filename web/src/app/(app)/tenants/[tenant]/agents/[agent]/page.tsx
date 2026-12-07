import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import Link from "next/link";
import { AgentRemediation } from "@/components/agent-remediation";
import { Badge, Card, Cell, Notice, PageHeader, Row, Table } from "@/components/ui";
import { core } from "@/lib/core";
import { PAGE, stamp, unwrap, unwrapAll } from "@/lib/data";
import { requireMe } from "@/lib/me";
import { can } from "@/lib/perm";
import { notFound } from "next/navigation";

type Props = { params: Promise<{ tenant: string; agent: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  return { title: decodeURIComponent((await params).agent) };
}

export default async function Agent({ params }: Props) {
  const raw = await params;
  const tenant = decodeURIComponent(raw.tenant);
  const name = decodeURIComponent(raw.agent);
  const { me, token } = await requireMe();
  const t = await getTranslations("agents");
  const list = (await unwrapAll((after) => core(token).GET("/v1/tenants/{tenant}/agents", { params: { path: { tenant }, query: { limit: PAGE, after } } }))) ?? [];
  const agent = list.find((a) => a.name === name);
  if (!agent) notFound();
  const tVars = await getTranslations("variables");
  const p = { params: { path: { tenant, agent: name } } };
  const resolved = unwrap(await core(token).GET("/v1/tenants/{tenant}/agents/{agent}/variables", p));
  const preview = unwrap(await core(token).GET("/v1/tenants/{tenant}/agents/{agent}/render", p));
  const tPage = await getTranslations("agentPage");
  // What the agent did (its own events, actor `agent:<tenant>/<name>`); needs `audit:read`.
  const actor = `agent:${tenant}/${name}`;
  const events = unwrap(await core(token).GET("/v1/audit", { params: { query: { tenant, actor, limit: 25 } } }));
  const facts = Object.entries((agent.facts ?? {}) as Record<string, unknown>);
  const rem = (agent.remediation ?? null) as { state?: string; failed_version?: number; running_version?: number; resource?: string; reason?: string; at?: number } | null;

  return (
    <div className="space-y-6">
      <PageHeader title={name} back={{ href: `/tenants/${encodeURIComponent(tenant)}`, label: tenant }} />
      <Card id="detail" title={t("detail")}>
        <dl className="grid gap-4 text-sm sm:grid-cols-2">
          <div>
            <dt className="text-muted">{t("state")}</dt>
            <dd>{agent.compliant == null ? <Badge>{t("unknown")}</Badge> : agent.compliant ? <Badge tone="ok">{t("compliant")}</Badge> : <Badge tone="bad">{t("drifted")}</Badge>}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("tenant")}</dt>
            <dd>{tenant}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("groups")}</dt>
            <dd>{agent.groups.join(", ") || "—"}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("proxy")}</dt>
            <dd>{agent.proxy ?? t("direct")}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("effectiveVersion")}</dt>
            <dd>{agent.effective_version}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("reportedVersion")}</dt>
            <dd>{agent.reported_version ?? "—"}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("reportedAt")}</dt>
            <dd>{stamp(agent.reported_at)}</dd>
          </div>
        </dl>
      </Card>
      {(rem || agent.force_pending) && (
        <Card id="remediation" title={tPage("remediation")}>
          <Notice>{tPage("remediationNote")}</Notice>
          {rem && (
            <dl className="my-3 grid gap-4 text-sm sm:grid-cols-3">
              <div>
                <dt className="text-muted">{tPage("remState")}</dt>
                <dd>{rem.state ?? "—"}</dd>
              </div>
              <div>
                <dt className="text-muted">{tPage("failedVersion")}</dt>
                <dd>{rem.failed_version ?? "—"}</dd>
              </div>
              <div>
                <dt className="text-muted">{tPage("runningVersion")}</dt>
                <dd>{rem.running_version ?? "—"}</dd>
              </div>
              <div className="sm:col-span-3">
                <dt className="text-muted">{tPage("reason")}</dt>
                <dd>
                  {rem.resource && <span className="font-mono">{rem.resource}: </span>}
                  {rem.reason ?? "—"} {rem.at ? `(${stamp(rem.at)})` : ""}
                </dd>
              </div>
            </dl>
          )}
          {agent.force_pending && <p className="mb-2 text-sm">{tPage("forcePending")}</p>}
          {can(me, "agents:remediate", tenant) && <AgentRemediation tenant={tenant} agent={name} failedVersion={rem?.failed_version ?? null} forcePending={agent.force_pending} />}
        </Card>
      )}
      <Card id="facts" title={tPage("facts")}>
        {facts.length === 0 ? (
          <Notice>{tPage("noFacts")}</Notice>
        ) : (
          <>
            <p className="mb-3 text-xs text-muted">{tPage("factsNote", { date: stamp(agent.facts_at) })}</p>
            <dl className="grid gap-4 text-sm sm:grid-cols-3">
              {facts.map(([k, v]) => (
                <div key={k}>
                  <dt className="text-muted">{k}</dt>
                  <dd className="font-mono text-xs break-all">{typeof v === "string" ? v : JSON.stringify(v)}</dd>
                </div>
              ))}
            </dl>
          </>
        )}
      </Card>
      {events && (
        <Card id="events" title={tPage("events")}>
          <Table caption={tPage("events")} head={[tPage("when"), tPage("action"), tPage("target"), tPage("outcome")]} empty={tPage("noEvents")}>
            {events.events.map((e) => (
              <Row key={e.seq}>
                <Cell mono>{stamp(e.occurred_at_micros, "us")}</Cell>
                <Cell mono>{e.action}</Cell>
                <Cell mono>{e.target ?? "—"}</Cell>
                <Cell>{e.outcome === "ok" ? e.outcome : <Badge tone="bad">{e.outcome}</Badge>}</Cell>
              </Row>
            ))}
          </Table>
          <p className="mt-2 text-xs">
            <Link href={`/audit?tenant=${encodeURIComponent(tenant)}&actor=${encodeURIComponent(actor)}`} className="text-accent hover:underline">
              {tPage("allEvents")}
            </Link>
          </p>
        </Card>
      )}
      {resolved && (
        <Card id="resolved" title={tVars("resolvedTitle")}>
          <p className="mb-3 text-xs text-muted">{tVars("resolvedNote")}</p>
          <Table caption={tVars("resolvedTitle")} head={[tVars("name"), tVars("value"), tVars("source"), tVars("hides")]} empty={tVars("none")}>
            {resolved.variables.map((v) => (
              <Row key={v.name}>
                <Cell mono>{v.name}</Cell>
                <Cell mono>{typeof v.value === "string" ? v.value : JSON.stringify(v.value)}</Cell>
                <Cell>
                  {v.source} {v.locked && <Badge tone="ok">{tVars("constant")}</Badge>}
                </Cell>
                <Cell>{[...v.overrides, ...v.ignored.map((i) => `${i} (${tVars("ignored")})`)].join(", ") || "—"}</Cell>
              </Row>
            ))}
          </Table>
          {resolved.conflicts.length > 0 && (
            <ul className="mt-3 list-disc pl-5 text-sm text-danger">
              {resolved.conflicts.map((c, i) => (
                <li key={i}>
                  {c.what}: {c.resolution}
                </li>
              ))}
            </ul>
          )}
        </Card>
      )}
      {preview && (
        <Card id="render" title={tVars("renderTitle")}>
          <p className="mb-3 text-xs text-muted">{tVars("renderNote")}</p>
          {preview.templates.length === 0 ? (
            <Notice>{tVars("noTemplates")}</Notice>
          ) : (
            <div className="space-y-4">
              {preview.templates.map((r) => (
                <div key={r.resource}>
                  <h3 className="mb-1 text-sm font-medium">
                    {r.resource} → <span className="font-mono">{r.dest}</span>
                  </h3>
                  {r.error ? (
                    <p role="alert" className="rounded-md border border-danger p-3 font-mono text-xs text-danger">
                      {r.error}
                    </p>
                  ) : (
                    <pre className="max-h-96 overflow-auto rounded-md border border-border bg-bg p-3 font-mono text-xs">{r.output}</pre>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>
      )}
    </div>
  );
}
