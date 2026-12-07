"use client";

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useState } from "react";
import { Badge, Cell, Row, Table } from "@/components/ui";
import { callCore } from "@/lib/mutate";

export type ResolutionRow = {
  id: number;
  what: string;
  scope: string;
  target: string;
  winner: string;
  reason: string;
  created_by: string;
  approved_by?: string | null;
  state: string;
  expiresLabel: string | null;
};

const input = "rounded-md border border-border bg-surface px-2 py-1.5";
/** The chains worth offering; `error` is always the implicit last resort. */
const CHAINS = ["error", "specificity,error", "priority,error", "specificity,priority,error", "priority,specificity,error"];

/**
 * Conflict resolution of a tenant (docs/POLICY.md "Conflicts"): the default strategy chain and the
 * resolution records, an administrator's decision for one conflict that comes before any strategy.
 */
export function ConflictsPanel({
  tenant,
  approvalRequired,
  chain,
  coreChain,
  records,
  policies,
  canSettings,
  canWrite,
  canApprove,
  me,
}: {
  tenant: string;
  approvalRequired: boolean;
  chain: string[] | null;
  coreChain: string[];
  records: ResolutionRow[];
  policies: string[];
  canSettings: boolean;
  canWrite: boolean;
  canApprove: boolean;
  me: string;
}) {
  const t = useTranslations("conflicts");
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<ResolutionRow | null>(null);
  const base = `/v1/tenants/${encodeURIComponent(tenant)}`;

  async function call(method: "POST" | "PUT" | "DELETE", path: string, body?: unknown) {
    setError(null);
    const r = await callCore(method, path, body);
    if (r.ok) {
      setEditing(null);
      router.refresh();
    } else setError(r.error ?? "?");
  }

  function save(data: FormData) {
    const expires = String(data.get("expires") ?? "");
    const body = {
      what: String(data.get("what")),
      scope: String(data.get("scope")),
      target: String(data.get("scope")) === "tenant" ? "" : String(data.get("target") ?? ""),
      winner: String(data.get("winner")),
      reason: String(data.get("reason")),
      expires_at: expires ? Math.floor(new Date(`${expires}T00:00:00Z`).getTime() / 1000) : undefined,
    };
    void (editing ? call("PUT", `${base}/resolutions/${editing.id}`, body) : call("POST", `${base}/resolutions`, body));
  }

  return (
    <div className="space-y-4 text-sm">
      <label className="flex flex-wrap items-center gap-2">
        <span className="text-muted">{t("chain")}</span>
        <select
          value={chain ? chain.join(",") : ""}
          disabled={!canSettings}
          onChange={(e) => call("PUT", `${base}/settings`, { approval_required: approvalRequired, conflict_strategy: e.target.value ? e.target.value.split(",") : [] })}
          className={input}
        >
          <option value="">{t("coreDefault", { chain: coreChain.join(" → ") })}</option>
          {CHAINS.map((c) => (
            <option key={c} value={c}>
              {c.split(",").join(" → ")}
            </option>
          ))}
        </select>
      </label>
      <p className="text-xs text-muted">{t("note")}</p>
      <Table caption={t("records")} head={[t("what"), t("scope"), t("winner"), t("reason"), t("state"), ""]} empty={t("none")}>
        {records.map((r) => (
          <Row key={r.id}>
            <Cell mono>
              #{r.id} {r.what}
            </Cell>
            <Cell>{r.scope === "tenant" ? t("scopeTenant") : `${r.scope}: ${r.target}`}</Cell>
            <Cell mono>{r.winner}</Cell>
            <Cell>
              {r.reason}
              <span className="block text-xs text-muted">
                {r.created_by}
                {r.approved_by && r.approved_by !== r.created_by ? ` · ${t("approvedBy", { user: r.approved_by })}` : ""}
                {r.expiresLabel ? ` · ${t("expires", { date: r.expiresLabel })}` : ""}
              </span>
            </Cell>
            <Cell>
              <Badge tone={r.state === "active" ? "ok" : r.state === "expired" ? "bad" : "neutral"}>{t(`states.${r.state}`)}</Badge>
            </Cell>
            <Cell>
              <div className="flex gap-3">
                {canApprove && r.state === "pending" && r.created_by !== me && (
                  <button type="button" onClick={() => call("POST", `${base}/resolutions/${r.id}/approve`)} className="text-accent hover:underline">
                    {t("approve")}
                  </button>
                )}
                {canWrite && (
                  <>
                    <button type="button" onClick={() => setEditing(r)} className="text-accent hover:underline">
                      {t("edit")}
                    </button>
                    <button type="button" onClick={() => confirm(t("confirmDelete", { id: r.id })) && call("DELETE", `${base}/resolutions/${r.id}`)} className="text-danger hover:underline">
                      {t("delete")}
                    </button>
                  </>
                )}
              </div>
            </Cell>
          </Row>
        ))}
      </Table>
      {canWrite && (
        <form key={editing?.id ?? "new"} action={save} className="grid gap-3 sm:grid-cols-6">
          <label className="flex flex-col gap-1 sm:col-span-3">
            <span className="text-muted">{t("what")}</span>
            <input name="what" required defaultValue={editing?.what} placeholder="path '/etc/motd'" className={`${input} font-mono`} />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("scope")}</span>
            <select name="scope" defaultValue={editing?.scope ?? "tenant"} className={input}>
              <option value="tenant">{t("scopeTenant")}</option>
              <option value="group">{t("scopeGroup")}</option>
              <option value="agent">{t("scopeAgent")}</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("target")}</span>
            <input name="target" defaultValue={editing?.target} className={input} />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("winner")}</span>
            <select name="winner" required defaultValue={editing?.winner} className={input}>
              {policies.map((p) => (
                <option key={p}>{p}</option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 sm:col-span-4">
            <span className="text-muted">{t("reason")}</span>
            <input name="reason" required defaultValue={editing?.reason} className={input} />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-muted">{t("expiresAt")}</span>
            <input name="expires" type="date" className={input} />
          </label>
          <div className="flex items-end gap-3">
            <button type="submit" className="rounded-md bg-action px-3 py-1.5 font-medium text-action-fg">
              {editing ? t("save") : t("add")}
            </button>
            {editing && (
              <button type="button" onClick={() => setEditing(null)} className="rounded-md border border-border px-3 py-1.5">
                {t("cancel")}
              </button>
            )}
          </div>
          {approvalRequired && <p className="text-xs text-muted sm:col-span-6">{t("approvalNote")}</p>}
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
