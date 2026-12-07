"use client";

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useState } from "react";
import { Badge } from "@/components/ui";
import { callCore } from "@/lib/mutate";

export type AcmeSettings = {
  issuer: string;
  domains: string[];
  key_type: string;
  renew_before_days: number;
  pending: boolean;
  failures: number;
  last_error?: string | null;
  nextLabel: string;
  issuedLabel: string | null;
};

const input = "rounded-md border border-border bg-surface px-2 py-1.5";

/**
 * Central issuance of a `tls` secret (docs/CERTIFICATES.md part 4): the Core orders the
 * certificate from an ACME issuer with DNS-01 and renews it. Shows the state, edits the settings.
 */
export function SecretAcme({ tenant, name, settings, issuers, canWrite }: { tenant: string; name: string; settings: AcmeSettings | null; issuers: string[]; canWrite: boolean }) {
  const t = useTranslations("secrets");
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const base = `/v1/tenants/${encodeURIComponent(tenant)}/secrets/${encodeURIComponent(name)}/acme`;

  async function call(method: "POST" | "PUT" | "DELETE", path: string, body?: unknown) {
    setError(null);
    setBusy(true);
    const r = await callCore(method, path, body);
    setBusy(false);
    if (r.ok) router.refresh();
    else setError(r.error ?? "?");
  }

  function save(data: FormData) {
    const domains = String(data.get("domains") ?? "")
      .split(/[\s,]+/)
      .filter(Boolean);
    void call("PUT", base, { issuer: String(data.get("issuer")), domains, key_type: String(data.get("key_type")), renew_before_days: Number(data.get("renew") || 30) });
  }

  return (
    <div className="space-y-3 text-sm">
      <p className="text-xs text-muted">{t("acmeNote")}</p>
      {settings && (
        <dl className="grid gap-4 sm:grid-cols-3">
          <div>
            <dt className="text-muted">{t("issuers")}</dt>
            <dd>{settings.issuer}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("domains")}</dt>
            <dd>{settings.domains.join(", ")}</dd>
          </div>
          <div>
            <dt className="text-muted">{t("lastIssued")}</dt>
            <dd>{settings.issuedLabel ?? "—"}</dd>
          </div>
          <div className="sm:col-span-3">
            <dt className="text-muted">{t("acmeState")}</dt>
            <dd>
              {settings.failures > 0 ? (
                <>
                  <Badge tone="bad">{t("acmeFailures", { count: settings.failures })}</Badge> <span className="text-xs">{settings.last_error}</span>
                  <p className="text-xs text-muted">{t("nextAttempt", { date: settings.nextLabel })}</p>
                </>
              ) : settings.pending ? (
                <Badge tone="neutral">{t("acmePending")}</Badge>
              ) : (
                <Badge tone="ok">{t("acmeOk", { days: settings.renew_before_days })}</Badge>
              )}
            </dd>
          </div>
        </dl>
      )}
      {canWrite && (
        <>
          {settings && (
            <div className="flex gap-3">
              <button type="button" disabled={busy} onClick={() => call("POST", `${base}/renew`)} className="rounded-md border border-border px-3 py-1.5 font-medium">
                {t("renewNow")}
              </button>
              <button type="button" disabled={busy} onClick={() => confirm(t("confirmAcmeDelete", { name })) && call("DELETE", base)} className="text-danger hover:underline">
                {t("acmeDelete")}
              </button>
            </div>
          )}
          {issuers.length === 0 ? (
            <p className="text-xs text-muted">{t("noIssuers")}</p>
          ) : (
            <form action={save} className="grid gap-3 sm:grid-cols-4">
              <label className="flex flex-col gap-1">
                <span className="text-muted">{t("issuers")}</span>
                <select name="issuer" defaultValue={settings?.issuer} className={input}>
                  {issuers.map((i) => (
                    <option key={i}>{i}</option>
                  ))}
                </select>
              </label>
              <label className="flex flex-col gap-1 sm:col-span-3">
                <span className="text-muted">{t("domains")}</span>
                <input name="domains" required defaultValue={settings?.domains.join(", ")} placeholder="www.example.com, *.example.com" className={input} />
              </label>
              <label className="flex flex-col gap-1">
                <span className="text-muted">{t("keyType")}</span>
                <select name="key_type" defaultValue={settings?.key_type ?? "ecdsa-p256"} className={input}>
                  <option value="ecdsa-p256">ECDSA P-256</option>
                  <option value="ecdsa-p384">ECDSA P-384</option>
                </select>
              </label>
              <label className="flex flex-col gap-1">
                <span className="text-muted">{t("renewBefore")}</span>
                <input name="renew" type="number" min={1} max={180} defaultValue={settings?.renew_before_days ?? 30} className={input} />
              </label>
              <div className="flex items-end">
                <button type="submit" disabled={busy} className="rounded-md bg-action px-3 py-1.5 font-medium text-action-fg">
                  {settings ? t("acmeSave") : t("acmeIssue")}
                </button>
              </div>
            </form>
          )}
        </>
      )}
      {error && (
        <p role="alert" className="text-danger">
          {error}
        </p>
      )}
    </div>
  );
}

/** Import a certificate bought elsewhere: PEM (any key format, any order) or PKCS#12. */
export function SecretImport({ tenant, name }: { tenant: string; name: string }) {
  const t = useTranslations("secrets");
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);

  async function submit(data: FormData) {
    setError(null);
    const file = data.get("file");
    let body: Record<string, string>;
    if (file instanceof File && file.size > 0) {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const text = new TextDecoder().decode(bytes);
      body = text.includes("-----BEGIN") ? { pem: text } : { pkcs12: btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join("")), password: String(data.get("password") ?? "") };
    } else {
      body = { pem: String(data.get("pem") ?? "") };
    }
    const r = await callCore("POST", `/v1/tenants/${encodeURIComponent(tenant)}/secrets/${encodeURIComponent(name)}/import`, body);
    if (r.ok) router.refresh();
    else setError(r.error ?? "?");
  }

  return (
    <form action={submit} className="grid gap-3 text-sm sm:grid-cols-2">
      <p className="text-xs text-muted sm:col-span-2">{t("importNote")}</p>
      <label className="flex flex-col gap-1 sm:col-span-2">
        <span className="text-muted">PEM</span>
        <textarea name="pem" rows={4} autoComplete="off" spellCheck={false} className={`${input} font-mono text-xs`} />
      </label>
      <label className="flex flex-col gap-1">
        <span className="text-muted">{t("importFile")}</span>
        <input name="file" type="file" accept=".p12,.pfx,.pem,.crt,.key" className={input} />
      </label>
      <label className="flex flex-col gap-1">
        <span className="text-muted">{t("importPassword")}</span>
        <input name="password" type="password" autoComplete="off" className={input} />
      </label>
      <div>
        <button type="submit" className="rounded-md bg-action px-3 py-1.5 font-medium text-action-fg">
          {t("import")}
        </button>
      </div>
      {error && (
        <p role="alert" className="text-danger sm:col-span-2">
          {error}
        </p>
      )}
    </form>
  );
}
