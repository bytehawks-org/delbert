"use client";

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useState } from "react";
import { callCore } from "@/lib/mutate";

/** One administrative action on the keys page (re-seal every secret, sign an audit anchor now). */
export function KeyAction({ path, label, confirmText }: { path: string; label: string; confirmText?: string }) {
  const t = useTranslations("pki");
  const router = useRouter();
  const [state, setState] = useState<string | null>(null);
  async function run() {
    if (confirmText && !confirm(confirmText)) return;
    setState(null);
    const r = await callCore("POST", path);
    setState(r.ok ? t("done") : (r.error ?? "?"));
    if (r.ok) router.refresh();
  }
  return (
    <span className="inline-flex items-center gap-2">
      <button type="button" onClick={run} className="rounded-md border border-border px-3 py-1.5 text-sm font-medium">
        {label}
      </button>
      {state && (
        <span role="status" className="text-xs text-muted">
          {state}
        </span>
      )}
    </span>
  );
}
