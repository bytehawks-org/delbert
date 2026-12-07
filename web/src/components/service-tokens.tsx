"use client";

import { useTranslations } from "next-intl";
import { useEffect, useState } from "react";
import { callCore } from "@/lib/mutate";

type Token = { id: string; name: string; tenant?: string | null; permissions: string[]; expires_at: number; last_used?: number | null };

const field = "rounded-md border border-border bg-surface px-2 py-1.5";
const button = "rounded-md border border-border px-2 py-1 text-xs hover:bg-surface";

/**
 * API tokens of a service account: an administrator issues them (each permission must be held by
 * the account through its roles), sees them and revokes them. A new token is shown once.
 */
export function ServiceTokens({ username, tenants }: { username: string; tenants: string[] }) {
  const t = useTranslations("users");
  const [tokens, setTokens] = useState<Token[] | null>(null);
  const [created, setCreated] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const base = `/v1/users/${encodeURIComponent(username)}/tokens`;

  async function load() {
    const res = await fetch(`/api/core${base}`).catch(() => null);
    setTokens(res?.ok ? ((await res.json()) as Token[]) : []);
  }

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [username]);

  async function create(form: FormData) {
    setError(null);
    const permissions = String(form.get("permissions") ?? "")
      .split(/[\s,]+/)
      .filter(Boolean);
    const tenant = String(form.get("tenant") ?? "") || null;
    const r = await callCore<{ token: string }>("POST", base, { name: String(form.get("name") ?? "").trim(), permissions, tenant, expires_in_days: Number(form.get("days") ?? 90) });
    if (r.ok && r.data) {
      setCreated(r.data.token);
      void load();
    } else setError(r.error ?? "?");
  }

  async function revoke(id: string) {
    setError(null);
    const r = await callCore("DELETE", `${base}/${encodeURIComponent(id)}`);
    if (r.ok) void load();
    else setError(r.error ?? "?");
  }

  return (
    <div className="mt-2 space-y-2 rounded-md border border-border p-2 text-xs">
      <form action={create} className="flex flex-wrap items-end gap-2">
        <label className="flex flex-col gap-1">
          <span className="text-muted">{t("tokenName")}</span>
          <input name="name" required pattern="[A-Za-z0-9._-]+" className={`w-28 ${field}`} />
        </label>
        <label className="flex flex-col gap-1">
          <span className="text-muted">{t("tokenPermissions")}</span>
          <input name="permissions" required placeholder="policies:read, policies:write" className={`w-56 ${field}`} />
        </label>
        <label className="flex flex-col gap-1">
          <span className="text-muted">{t("scope")}</span>
          <select name="tenant" className={field}>
            <option value="">{t("global")}</option>
            {tenants.map((x) => (
              <option key={x} value={x}>
                {x}
              </option>
            ))}
          </select>
        </label>
        <label className="flex flex-col gap-1">
          <span className="text-muted">{t("tokenDays")}</span>
          <input name="days" type="number" min={1} max={365} defaultValue={90} className={`w-20 ${field}`} />
        </label>
        <button type="submit" className={button}>
          {t("issueToken")}
        </button>
      </form>
      {created && (
        <p role="status" className="break-all">
          {t("tokenOnce")} <code className="font-mono">{created}</code>
        </p>
      )}
      {error && (
        <p role="alert" className="text-danger">
          {error}
        </p>
      )}
      {tokens === null ? null : tokens.length === 0 ? (
        <p className="text-muted">{t("noTokens")}</p>
      ) : (
        <ul className="space-y-1">
          {tokens.map((k) => (
            <li key={k.id} className="flex flex-wrap items-center gap-2">
              <span className="font-mono">{k.name}</span>
              <span className="text-muted">
                {k.tenant ?? t("global")} · {k.permissions.join(", ")} · {new Date(k.expires_at * 1000).toISOString().slice(0, 10)}
              </span>
              <button type="button" className={`${button} text-danger`} onClick={() => revoke(k.id)}>
                {t("revokeToken")}
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
