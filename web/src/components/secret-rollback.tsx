"use client";

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useState } from "react";
import { callCore } from "@/lib/mutate";

/** Make a kept version the current one again (`secrets:rollback`). */
export function SecretRollback({ tenant, name, version }: { tenant: string; name: string; version: number }) {
  const t = useTranslations("secrets");
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  async function rollback() {
    if (!confirm(t("confirmRollback", { name, version }))) return;
    const r = await callCore("POST", `/v1/tenants/${encodeURIComponent(tenant)}/secrets/${encodeURIComponent(name)}/rollback`, { version });
    if (r.ok) router.refresh();
    else setError(r.error ?? "?");
  }
  return (
    <>
      <button type="button" onClick={rollback} className="text-accent hover:underline">
        {t("rollback")}
      </button>
      {error && <span className="ml-2 text-xs text-danger">{error}</span>}
    </>
  );
}
