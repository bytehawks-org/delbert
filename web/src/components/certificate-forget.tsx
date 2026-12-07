"use client";

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useState } from "react";
import { callCore } from "@/lib/mutate";

/** Removes one inventory entry (a host gone for good); it comes back if an agent still reports it. */
export function CertificateForget({ tenant, id }: { tenant: string; id: number }) {
  const t = useTranslations("certificates");
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  async function forget() {
    if (!window.confirm(t("forgetConfirm"))) return;
    const r = await callCore("DELETE", `/v1/tenants/${encodeURIComponent(tenant)}/certificates/${id}`);
    if (r.ok) router.refresh();
    else setError(r.error ?? "?");
  }
  return (
    <>
      <button type="button" onClick={forget} className="rounded-md border border-border px-2 py-1 text-xs hover:bg-surface">
        {t("forget")}
      </button>
      {error && <span role="alert" className="ml-2 text-xs text-danger">{error}</span>}
    </>
  );
}
