import type { Metadata } from "next";
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { CertificateForget } from "@/components/certificate-forget";
import { Badge, Cell, Notice, PageHeader, Row, Table } from "@/components/ui";
import { core } from "@/lib/core";
import { PAGE, stamp, unwrap, unwrapAll } from "@/lib/data";
import { requireMe } from "@/lib/me";
import { can } from "@/lib/perm";

type Props = { searchParams: Promise<{ status?: string }> };

const STATUSES = ["expired", "expiring", "error", "stale", "ok"] as const;
type Status = (typeof STATUSES)[number];

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("certificates"))("title") };
}

/** The certificate inventory of every tenant the user can read (docs/CERTIFICATES.md): soonest expiry first. */
export default async function Certificates({ searchParams }: Props) {
  const { status } = await searchParams;
  const filter = STATUSES.includes(status as Status) ? (status as Status) : undefined;
  const { me, token } = await requireMe();
  const t = await getTranslations("certificates");
  const api = core(token);
  const tenants = unwrap(await api.GET("/v1/tenants")) ?? [];
  const all = (
    await Promise.all(
      tenants.map(async (x) =>
        ((await unwrapAll((after) =>
          api.GET("/v1/tenants/{tenant}/certificates", { params: { path: { tenant: x.name }, query: { limit: PAGE, after: after ? Number(after) : undefined, status: filter } } }),
        )) ?? []).map((c) => ({ ...c, tenant: x.name })),
      ),
    )
  )
    .flat()
    .sort((a, b) => (a.not_after ?? 0) - (b.not_after ?? 0));
  const tone = (s: string) => (s === "ok" ? "ok" : s === "stale" ? "neutral" : "bad");
  return (
    <>
      <PageHeader title={t("title")} subtitle={t("subtitle", { count: all.length })} />
      <nav aria-label={t("filters")} className="mb-4 flex flex-wrap gap-3 text-sm">
        {(["", ...STATUSES] as const).map((value) => (
          <Link key={value} href={value ? `/certificates?status=${value}` : "/certificates"} aria-current={(filter ?? "") === value ? "true" : undefined} className={(filter ?? "") === value ? "font-medium text-accent" : "text-muted hover:text-fg"}>
            {value ? t(`status.${value}`) : t("all")}
          </Link>
        ))}
      </nav>
      {all.length === 0 && !filter ? (
        <Notice>{t("empty")}</Notice>
      ) : (
        <Table caption={t("title")} head={[t("host"), t("path"), t("names"), t("issuer"), t("expires"), t("state"), ""]} empty={t("none")}>
          {all.map((c) => (
            <Row key={`${c.tenant}/${c.id}`}>
              <Cell>
                <Link href={`/tenants/${encodeURIComponent(c.tenant)}/agents/${encodeURIComponent(c.agent)}`} className="font-medium text-accent hover:underline">
                  {c.tenant}/{c.agent}
                </Link>
              </Cell>
              <Cell mono>{c.path}</Cell>
              <Cell>{c.sans.length ? c.sans.join(", ") : (c.subject ?? "—")}</Cell>
              <Cell>{c.issuer ?? "—"}</Cell>
              <Cell>
                {stamp(c.not_after)}
                {c.days_left != null && <span className="text-muted"> · {t("daysLeft", { days: c.days_left })}</span>}
              </Cell>
              <Cell>
                <Badge tone={tone(c.status)}>{t(`status.${c.status as Status}`)}</Badge>
                {c.error && <p className="mt-1 text-xs text-danger">{c.error}</p>}
              </Cell>
              <Cell>{can(me, "agents:write", c.tenant) && <CertificateForget tenant={c.tenant} id={c.id} />}</Cell>
            </Row>
          ))}
        </Table>
      )}
      <p className="mt-4 text-xs text-muted">{t("note")}</p>
    </>
  );
}
