"use client";

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useState } from "react";
import { callCore } from "@/lib/mutate";

/**
 * Delete one element through the Core (`DELETE path`) after a confirmation. A `202` (the change
 * waits for approval) refreshes like a `204`: the request then shows among the change requests.
 * `next` moves to another page after the delete (the element's own page is gone).
 */
export function DeleteButton({
  path,
  name,
  label,
  next,
}: {
  path: string;
  name: string;
  label?: string;
  next?: string;
}) {
  const t = useTranslations("common");
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);

  async function run() {
    if (!confirm(t("confirmDelete", { name }))) return;
    setError(null);
    const r = await callCore("DELETE", path);
    if (!r.ok) return setError(r.error ?? "?");
    if (next) router.push(next);
    router.refresh();
  }

  return (
    <span className="inline-flex flex-col">
      <button
        type="button"
        onClick={run}
        className="text-sm text-danger hover:underline"
      >
        {label ?? t("delete")}
      </button>
      {error && (
        <span role="alert" className="text-xs text-danger">
          {error}
        </span>
      )}
    </span>
  );
}
