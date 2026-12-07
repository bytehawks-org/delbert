"use client";

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useState } from "react";
import { Cell, Row, Table } from "@/components/ui";
import { callCore } from "@/lib/mutate";

export type DeliveryRow = { name: string; agent: string; secrets: string[]; files: string[]; updated_by: string; updatedLabel: string };

const input = "rounded-md border border-border bg-surface px-2 py-1.5";
const list = (text: FormDataEntryValue | null) =>
  String(text ?? "")
    .split(/[\s,]+/)
    .filter(Boolean);

/**
 * Configuration deliveries (docs/OPERATOR.md): the bundle an enrolled identity (the Operator)
 * fetches for one environment: the variables of the group of that name, the listed secrets
 * (sealed to it) and artifacts as files.
 */
export function DeliveriesPanel({ tenant, deliveries, agents, canWrite }: { tenant: string; deliveries: DeliveryRow[]; agents: string[]; canWrite: boolean }) {
  const t = useTranslations("deliveries");
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<DeliveryRow | null>(null);
  const base = `/v1/tenants/${encodeURIComponent(tenant)}/deliveries`;

  async function save(data: FormData) {
    setError(null);
    const r = await callCore("PUT", `${base}/${encodeURIComponent(String(data.get("name")))}`, { agent: String(data.get("agent")), secrets: list(data.get("secrets")), files: list(data.get("files")) });
    if (r.ok) {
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

  return (
    <div className="space-y-3 text-sm">
      <p className="text-xs text-muted">{t("note")}</p>
      <Table caption={t("title")} head={[t("name"), t("agent"), t("secrets"), t("files"), t("updated"), ""]} empty={t("none")}>
        {deliveries.map((d) => (
          <Row key={d.name}>
            <Cell mono>{d.name}</Cell>
            <Cell>{d.agent}</Cell>
            <Cell mono>{d.secrets.join(", ") || "—"}</Cell>
            <Cell mono>{d.files.join(", ") || "—"}</Cell>
            <Cell>
              {d.updatedLabel} <span className="text-muted">· {d.updated_by}</span>
            </Cell>
            <Cell>
              {canWrite && (
                <div className="flex gap-3">
                  <button type="button" onClick={() => setEditing(d)} className="text-accent hover:underline">
                    {t("edit")}
                  </button>
                  <button type="button" onClick={() => remove(d.name)} className="text-danger hover:underline">
                    {t("delete")}
                  </button>
                </div>
              )}
            </Cell>
          </Row>
        ))}
      </Table>
      {canWrite && (
        <form key={editing?.name ?? "new"} action={save} className="grid gap-3 sm:grid-cols-4">
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("name")}</span>
            <input name="name" required pattern="[A-Za-z0-9._-]+" defaultValue={editing?.name} readOnly={!!editing} className={input} />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("agent")}</span>
            <select name="agent" required defaultValue={editing?.agent} className={input}>
              {agents.map((a) => (
                <option key={a}>{a}</option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("secrets")}</span>
            <input name="secrets" defaultValue={editing?.secrets.join(", ")} placeholder="db-password, api-key" className={input} />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("files")}</span>
            <input name="files" defaultValue={editing?.files.join(", ")} placeholder="app.conf" className={input} />
          </label>
          <div className="flex gap-3 sm:col-span-4">
            <button type="submit" className="rounded-md bg-action px-3 py-1.5 font-medium text-action-fg">
              {editing ? t("save") : t("add")}
            </button>
            {editing && (
              <button type="button" onClick={() => setEditing(null)} className="rounded-md border border-border px-3 py-1.5">
                {t("cancel")}
              </button>
            )}
          </div>
        </form>
      )}
      {error && (
        <p role="alert" className="text-danger">
          {error}
        </p>
      )}
    </div>
  );
}
