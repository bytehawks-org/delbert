"use client";

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useState } from "react";
import { callCore } from "@/lib/mutate";

/**
 * An inconsistent agent (docs/REMEDIATION.md): a failed update was rolled back and its version is
 * quarantined. After fixing the host, release that version (`agents:remediate`), or withdraw the release.
 */
export function AgentRemediation({ tenant, agent, failedVersion, forcePending }: { tenant: string; agent: string; failedVersion: number | null; forcePending: boolean }) {
  const t = useTranslations("agentPage");
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const path = `/v1/tenants/${encodeURIComponent(tenant)}/agents/${encodeURIComponent(agent)}/remediation/force`;

  async function run(method: "POST" | "DELETE", body?: unknown) {
    setError(null);
    const r = await callCore(method, path, body);
    if (r.ok) router.refresh();
    else setError(r.error ?? "?");
  }

  return (
    <div className="space-y-2 text-sm">
      {forcePending ? (
        <button type="button" onClick={() => run("DELETE")} className="rounded-md border border-border px-3 py-1.5 font-medium">
          {t("withdrawForce")}
        </button>
      ) : (
        failedVersion != null && (
          <form action={(data) => run("POST", { version: failedVersion, note: String(data.get("note") ?? "") || undefined })} className="flex flex-wrap items-end gap-3">
            <label className="flex flex-col gap-1">
              <span className="text-muted">{t("forceNote")}</span>
              <input name="note" required className="w-80 rounded-md border border-border bg-surface px-2 py-1.5" />
            </label>
            <button type="submit" className="rounded-md bg-action px-3 py-1.5 font-medium text-action-fg">
              {t("force", { version: failedVersion })}
            </button>
          </form>
        )
      )}
      {error && (
        <p role="alert" className="text-danger">
          {error}
        </p>
      )}
    </div>
  );
}
