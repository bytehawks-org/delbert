import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { getTranslations } from "next-intl/server";
import { SecretRollback } from "@/components/secret-rollback";
import { SecretAcme, SecretImport } from "@/components/secret-tls";
import { Badge, Card, Cell, PageHeader, Row, Table } from "@/components/ui";
import { core } from "@/lib/core";
import { stamp, unwrap } from "@/lib/data";
import { requireMe } from "@/lib/me";
import { can } from "@/lib/perm";

type Props = { params: Promise<{ tenant: string; name: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  return { title: decodeURIComponent((await params).name) };
}

/** One secret (docs/CERTIFICATES.md part 1): metadata, kept versions with rollback, usage. Never the value. */
export default async function Secret({ params }: Props) {
  const raw = await params;
  const tenant = decodeURIComponent(raw.tenant);
  const name = decodeURIComponent(raw.name);
  const { me, token } = await requireMe();
  const t = await getTranslations("secrets");
  const p = { params: { path: { tenant, name } } };
  const api = core(token);
  const [detail, usage, acme, issuers] = await Promise.all([
    api.GET("/v1/tenants/{tenant}/secrets/{name}", p).then(unwrap),
    api.GET("/v1/tenants/{tenant}/secrets/{name}/usage", p).then(unwrap),
    api.GET("/v1/tenants/{tenant}/secrets/{name}/acme", p).then(unwrap),
    api.GET("/v1/tenants/{tenant}/acme-issuers", { params: { path: { tenant } } }).then(unwrap),
  ]);
  // Central issuance: the settings exist before the first certificate made the secret.
  if (!detail && !acme) notFound();
  const canRollback = can(me, "secrets:rollback", tenant);
  const canWrite = can(me, "secrets:write", tenant);
  const tls = !detail || detail.kind === "tls";
  const acmeCard = tls && (acme || canWrite) && (
    <Card id="acme" title={t("acme")}>
      <SecretAcme
        tenant={tenant}
        name={name}
        canWrite={canWrite}
        issuers={(issuers ?? []).filter((i) => i.dns).map((i) => i.name)}
        settings={acme ? { ...acme, nextLabel: stamp(acme.next_attempt), issuedLabel: acme.last_issued_at ? stamp(acme.last_issued_at) : null } : null}
      />
    </Card>
  );
  if (!detail) {
    return (
      <div className="space-y-6">
        <PageHeader title={name} back={{ href: `/tenants/${encodeURIComponent(tenant)}#secrets`, label: tenant }} />
        {acmeCard}
      </div>
    );
  }
  const meta = (m: unknown) => {
    const x = (m ?? {}) as { subject?: string; sans?: string[]; not_after?: number };
    return x.not_after ? `${x.sans?.join(", ") || x.subject} · ${t("validUntil", { date: stamp(x.not_after) })}` : "—";
  };
  return (
    <div className="space-y-6">
      <PageHeader title={name} subtitle={detail.description || undefined} back={{ href: `/tenants/${encodeURIComponent(tenant)}#secrets`, label: tenant }} />
      <Card id="detail" title={t("detail")}>
        <dl className="grid gap-4 text-sm sm:grid-cols-3">
          <div>
            <dt className="text-muted">{t("kind")}</dt>
            <dd>{t(`kinds.${detail.kind}`)}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("version")}</dt>
            <dd>{detail.current_version}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("expires")}</dt>
            <dd>{detail.expires_at ? stamp(detail.expires_at) : "—"}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("rotateEvery")}</dt>
            <dd>
              {detail.rotate_every_days ?? "—"} {detail.rotation_due && <Badge tone="bad">{t("rotationDue")}</Badge>}
            </dd>
          </div>
          <div>
            <dt className="text-muted">{t("labels")}</dt>
            <dd>{Object.entries(detail.labels).map(([k, v]) => `${k}=${v}`).join(", ") || "—"}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("updatedAt")}</dt>
            <dd>
              {stamp(detail.updated_at)} · {detail.updated_by}
            </dd>
          </div>
        </dl>
      </Card>
      <Card id="versions" title={t("versions")}>
        <Table caption={t("versions")} head={[t("version"), t("certificate"), t("createdBy"), t("createdAt"), ""]} empty={t("none")}>
          {detail.history.map((v) => (
            <Row key={v.version}>
              <Cell>{v.current ? <Badge tone="ok">{t("currentVersion", { version: v.version })}</Badge> : v.version}</Cell>
              <Cell>{meta(v.meta)}</Cell>
              <Cell>{v.created_by}</Cell>
              <Cell>{stamp(v.created_at)}</Cell>
              <Cell>{canRollback && !v.current && <SecretRollback tenant={tenant} name={name} version={v.version} />}</Cell>
            </Row>
          ))}
        </Table>
      </Card>
      {acmeCard}
      {tls && canWrite && !acme && (
        <Card id="import" title={t("import")}>
          <SecretImport tenant={tenant} name={name} />
        </Card>
      )}
      {usage && (
        <Card id="usage" title={t("usage")}>
          <p className="mb-2 text-sm">
            <span className="text-muted">{t("policies")}: </span>
            {usage.policies.length
              ? usage.policies.map((n, i) => (
                  <span key={n}>
                    {i > 0 && ", "}
                    <Link href={`/tenants/${encodeURIComponent(tenant)}/policies/${encodeURIComponent(n)}`} className="text-accent hover:underline">
                      {n}
                    </Link>
                  </span>
                ))
              : "—"}
          </p>
          <p className="mb-3 text-sm">
            <span className="text-muted">{t("issuers")}: </span>
            {usage.acme_issuers.join(", ") || "—"}
          </p>
          <Table caption={t("agents")} head={[t("agent"), t("version"), t("issuedAt")]} empty={t("notDelivered")}>
            {usage.agents.map((a) => (
              <Row key={a.agent}>
                <Cell>
                  <Link href={`/tenants/${encodeURIComponent(tenant)}/agents/${encodeURIComponent(a.agent)}`} className="text-accent hover:underline">
                    {a.agent}
                  </Link>
                </Cell>
                <Cell>{a.version === detail.current_version ? a.version : <Badge tone="neutral">{a.version}</Badge>}</Cell>
                <Cell>{stamp(a.issued_at)}</Cell>
              </Row>
            ))}
          </Table>
        </Card>
      )}
    </div>
  );
}
