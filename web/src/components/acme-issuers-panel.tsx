"use client";

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useRef, useState } from "react";
import { Cell, Row, Table } from "@/components/ui";
import type { components } from "@/lib/api/schema";
import { callCore } from "@/lib/mutate";

type Issuer = components["schemas"]["AcmeIssuerOut"];

/** A list typed as text: commas, spaces or new lines separate the entries. */
const list = (v: FormDataEntryValue | null) =>
  String(v ?? "")
    .split(/[\s,]+/)
    .filter(Boolean);
const opt = (v: FormDataEntryValue | null) => String(v ?? "").trim() || null;

/**
 * ACME issuers of a tenant (docs/CERTIFICATES.md): the CA an agent orders certificates from and
 * the names it may request (`allowed_domains`, the delegation boundary). Saving an existing name
 * replaces it; "Edit" fills the form with the stored values.
 */
export function AcmeIssuersPanel({ tenant, issuers, canWrite }: { tenant: string; issuers: Issuer[]; canWrite: boolean }) {
  const t = useTranslations("acmeIssuers");
  const router = useRouter();
  const form = useRef<HTMLFormElement>(null);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<Issuer | null>(null);
  const base = `/v1/tenants/${encodeURIComponent(tenant)}/acme-issuers`;

  async function save(data: FormData) {
    setError(null);
    const body = {
      directory: String(data.get("directory")).trim(),
      contact: list(data.get("contact")),
      allowed_domains: list(data.get("allowed_domains")),
      eab_kid: opt(data.get("eab_kid")),
      eab_secret: opt(data.get("eab_secret")),
      ca_pem: opt(data.get("ca_pem")),
    };
    const r = await callCore("PUT", `${base}/${encodeURIComponent(String(data.get("name")))}`, body);
    if (r.ok) {
      form.current?.reset();
      setEditing(null);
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
      <Table caption={t("title")} head={[t("name"), t("directory"), t("allowedDomains"), t("eab"), t("updatedBy"), ""]} empty={t("none")}>
        {issuers.map((i) => (
          <Row key={i.name}>
            <Cell>{i.name}</Cell>
            <Cell mono>{i.directory}</Cell>
            <Cell>{i.allowed_domains.join(", ")}</Cell>
            <Cell>{i.eab_kid ? `${i.eab_kid} · ${i.eab_secret}` : "—"}</Cell>
            <Cell>{i.updated_by}</Cell>
            <Cell>
              {canWrite && (
                <span className="flex gap-3">
                  <button type="button" onClick={() => setEditing(i)} className="text-accent hover:underline">
                    {t("edit")}
                  </button>
                  <button type="button" onClick={() => remove(i.name)} className="text-danger hover:underline">
                    {t("delete")}
                  </button>
                </span>
              )}
            </Cell>
          </Row>
        ))}
      </Table>
      {canWrite && (
        <form key={editing?.name ?? "new"} ref={form} action={save} className="grid gap-3 text-sm sm:grid-cols-2">
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("name")}</span>
            <input name="name" required pattern="[A-Za-z0-9._-]{1,64}" defaultValue={editing?.name} readOnly={!!editing} className={input} />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("directory")}</span>
            <input name="directory" type="url" required pattern="https://.+" placeholder="https://acme-staging-v02.api.letsencrypt.org/directory" defaultValue={editing?.directory} className={input} />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("allowedDomains")}</span>
            <input name="allowed_domains" required placeholder="example.com, *.example.com" defaultValue={editing?.allowed_domains.join(", ")} className={input} />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("contact")}</span>
            <input name="contact" placeholder="mailto:pki@example.com" defaultValue={(editing?.contact ?? []).join(", ")} className={input} />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("eabKid")}</span>
            <input name="eab_kid" autoComplete="off" defaultValue={editing?.eab_kid ?? ""} className={input} />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("eabSecret")}</span>
            <input name="eab_secret" pattern="[A-Za-z0-9._-]+" defaultValue={editing?.eab_secret ?? ""} className={input} />
          </label>
          <label className="flex flex-col gap-1 sm:col-span-2">
            <span className="text-muted">{t("caPem")}</span>
            <textarea name="ca_pem" rows={3} defaultValue={editing?.ca_pem ?? ""} className={`${input} font-mono text-xs`} />
          </label>
          <div className="flex gap-3 sm:col-span-2">
            <button type="submit" className="rounded-md bg-action px-3 py-1.5 font-medium text-action-fg">
              {t("save")}
            </button>
            {editing && (
              <button type="button" onClick={() => setEditing(null)} className="text-muted hover:text-fg">
                {t("cancel")}
              </button>
            )}
          </div>
        </form>
      )}
      {error && (
        <p role="alert" className="text-sm text-danger">
          {error}
        </p>
      )}
    </div>
  );
}
