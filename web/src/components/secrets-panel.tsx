"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useRef, useState } from "react";
import { Badge, Cell, Row, Table } from "@/components/ui";
import { callCore } from "@/lib/mutate";

export type SecretRow = {
  name: string;
  kind: string;
  description: string;
  current_version: number;
  versions: number;
  expiresLabel: string | null;
  /** Expired or within 30 days. */
  expiringSoon: boolean;
  rotation_due: boolean;
  acme_issuer?: string | null;
  updated_by: string;
  updatedLabel: string;
};

const KINDS = ["opaque", "password", "tls", "ssh_key"] as const;

/**
 * Secrets are write-only: a value goes to the Core and is never shown again; every value is a new
 * version (docs/CERTIFICATES.md part 1). The name opens the versions, rollback and usage page.
 */
export function SecretsPanel({ tenant, secrets, canWrite }: { tenant: string; secrets: SecretRow[]; canWrite: boolean }) {
  const t = useTranslations("secrets");
  const router = useRouter();
  const form = useRef<HTMLFormElement>(null);
  const gen = useRef<HTMLFormElement>(null);
  const [error, setError] = useState<string | null>(null);
  const [kind, setKind] = useState<string>("opaque");
  const base = `/v1/tenants/${encodeURIComponent(tenant)}/secrets`;

  async function save(data: FormData) {
    setError(null);
    const value = String(data.get("value") ?? "");
    const expires = String(data.get("expires") ?? "");
    const rotate = String(data.get("rotate") ?? "");
    const body = {
      kind,
      value: value || undefined,
      description: String(data.get("description") ?? "") || undefined,
      expires_at: expires && kind !== "tls" ? Math.floor(new Date(`${expires}T00:00:00Z`).getTime() / 1000) : undefined,
      rotate_every_days: rotate ? Number(rotate) : undefined,
    };
    const path = `${base}/${encodeURIComponent(String(data.get("name")))}`;
    // A TLS value goes through import: any key format and certificate order, stored normalized.
    let r = kind === "tls" && value ? await callCore("POST", `${path}/import`, { pem: value, description: body.description }) : await callCore("PUT", path, body);
    if (r.ok && kind === "tls" && value && body.rotate_every_days !== undefined) r = await callCore("PUT", path, { rotate_every_days: body.rotate_every_days });
    if (r.ok) {
      form.current?.reset();
      router.refresh();
    } else setError(r.error ?? "?");
  }

  async function generate(data: FormData) {
    setError(null);
    const r = await callCore("POST", `${base}/${encodeURIComponent(String(data.get("name")))}/generate`, { length: Number(data.get("length") || 32), alphabet: String(data.get("alphabet")) });
    if (r.ok) {
      gen.current?.reset();
      router.refresh();
    } else setError(r.error ?? "?");
  }

  async function remove(name: string) {
    if (!confirm(t("confirmDelete", { name }))) return;
    const r = await callCore("DELETE", `${base}/${encodeURIComponent(name)}`);
    if (r.ok) router.refresh();
    else setError(r.error ?? "?");
  }

  const input = "rounded-md border border-border bg-surface px-2 py-1.5";
  return (
    <div className="space-y-3">
      <p className="text-xs text-muted">{t("note")}</p>
      <Table caption={t("title")} head={[t("name"), t("kind"), t("version"), t("expires"), t("updatedAt"), ""]} empty={t("none")}>
        {secrets.map((s) => (
          <Row key={s.name}>
            <Cell>
              <Link href={`/tenants/${encodeURIComponent(tenant)}/secrets/${encodeURIComponent(s.name)}`} className="font-medium text-accent hover:underline">
                {s.name}
              </Link>
              {s.description && <p className="text-xs text-muted">{s.description}</p>}
            </Cell>
            <Cell>
              {t(`kinds.${s.kind as (typeof KINDS)[number]}`)}
              {s.acme_issuer && (
                <span className="ml-2">
                  <Badge tone="neutral">ACME · {s.acme_issuer}</Badge>
                </span>
              )}
            </Cell>
            <Cell>
              {s.current_version} <span className="text-muted">/ {s.versions}</span>
            </Cell>
            <Cell>
              {s.expiresLabel ? <Badge tone={s.expiringSoon ? "bad" : "neutral"}>{s.expiresLabel}</Badge> : "—"}
              {s.rotation_due && (
                <span className="ml-2">
                  <Badge tone="bad">{t("rotationDue")}</Badge>
                </span>
              )}
            </Cell>
            <Cell>
              {s.updatedLabel} <span className="text-muted">· {s.updated_by}</span>
            </Cell>
            <Cell>
              {canWrite && (
                <button type="button" onClick={() => remove(s.name)} className="text-danger hover:underline">
                  {t("delete")}
                </button>
              )}
            </Cell>
          </Row>
        ))}
      </Table>
      {canWrite && (
        <>
          <form ref={form} action={save} className="grid gap-3 text-sm sm:grid-cols-3">
            <label className="flex flex-col gap-1">
              <span className="text-muted">{t("name")}</span>
              <input name="name" required pattern="[A-Za-z0-9._-]+" className={input} />
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-muted">{t("kind")}</span>
              <select value={kind} onChange={(e) => setKind(e.target.value)} className={input}>
                {KINDS.map((k) => (
                  <option key={k} value={k}>
                    {t(`kinds.${k}`)}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-muted">{t("description")}</span>
              <input name="description" className={input} />
            </label>
            <label className="flex flex-col gap-1 sm:col-span-3">
              <span className="text-muted">{t(kind === "tls" ? "valueTls" : "value")}</span>
              {kind === "tls" || kind === "ssh_key" ? (
                <textarea name="value" rows={4} autoComplete="off" spellCheck={false} className={`${input} font-mono text-xs`} />
              ) : (
                <input name="value" type="password" autoComplete="off" className={input} />
              )}
            </label>
            {kind !== "tls" && (
              <label className="flex flex-col gap-1">
                <span className="text-muted">{t("expires")}</span>
                <input name="expires" type="date" className={input} />
              </label>
            )}
            <label className="flex flex-col gap-1">
              <span className="text-muted">{t("rotateEvery")}</span>
              <input name="rotate" type="number" min={0} max={3650} className={input} />
            </label>
            <div className="flex items-end">
              <button type="submit" className="rounded-md bg-action px-3 py-1.5 font-medium text-action-fg">
                {t("save")}
              </button>
            </div>
          </form>
          <p className="text-xs text-muted">{t("metadataOnly")}</p>
          <form action={(data) => router.push(`/tenants/${encodeURIComponent(tenant)}/secrets/${encodeURIComponent(String(data.get("name")))}#acme`)} className="flex flex-wrap items-end gap-3 text-sm">
            <label className="flex flex-col gap-1">
              <span className="text-muted">{t("name")}</span>
              <input name="name" required pattern="[A-Za-z0-9._-]+" className={`${input} w-40`} />
            </label>
            <button type="submit" className="rounded-md border border-border px-3 py-1.5 font-medium">
              {t("acmeNew")}
            </button>
          </form>
          <form ref={gen} action={generate} className="flex flex-wrap items-end gap-3 text-sm">
            <label className="flex flex-col gap-1">
              <span className="text-muted">{t("name")}</span>
              <input name="name" required pattern="[A-Za-z0-9._-]+" className={`${input} w-40`} />
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-muted">{t("length")}</span>
              <input name="length" type="number" min={8} max={256} defaultValue={32} className={`${input} w-24`} />
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-muted">{t("alphabet")}</span>
              <select name="alphabet" className={input}>
                <option value="alnum">a-z A-Z 0-9</option>
                <option value="base64url">base64url</option>
                <option value="hex">hex</option>
                <option value="printable">ASCII</option>
              </select>
            </label>
            <button type="submit" className="rounded-md border border-border px-3 py-1.5 font-medium">
              {t("generate")}
            </button>
          </form>
        </>
      )}
      {error && (
        <p role="alert" className="text-sm text-danger">
          {error}
        </p>
      )}
    </div>
  );
}
