"use client";

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useState } from "react";
import { Badge, Cell, Row, Table } from "@/components/ui";
import { callCore } from "@/lib/mutate";

export type ChangeRow = {
  id: number;
  kind: string;
  op: string;
  name: string;
  scope: string;
  target: string;
  payload: unknown;
  state: string;
  requested_by: string;
  decided_by?: string | null;
  comment?: string | null;
};

type Decision = "approve" | "reject" | "withdraw";

/** What a request proposes, in one line (a variable's new value, an artifact's hash). */
function proposal(c: ChangeRow): string {
  const p = (c.payload ?? {}) as { value?: unknown; locked?: boolean; sha256?: string; size?: number };
  if (c.kind === "artifact") return `${p.sha256?.slice(0, 12) ?? "?"}… (${p.size ?? "?"} B)`;
  if (c.op === "delete") return "—";
  return `${JSON.stringify(p.value)}${p.locked ? " 🔒" : ""}`;
}

/**
 * Change requests on artifacts and variables (four eyes). `base` is the Core path of the list
 * (`/v1/tenants/{t}/changes` or `/v1/globals/changes`). The Core enforces who may decide; the UI
 * only hides what cannot work: reviewers never see buttons on their own requests.
 */
export function ChangeRequests({ base, changes, me, canApprove }: { base: string; changes: ChangeRow[]; me: string; canApprove: boolean }) {
  const t = useTranslations("changes");
  const router = useRouter();
  const [comment, setComment] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function decide(id: number, d: Decision) {
    setBusy(true);
    setError(null);
    const r = await callCore("POST", `${base}/${id}/${d}`, comment.trim() ? { comment: comment.trim() } : {});
    setBusy(false);
    if (r.ok) {
      setComment("");
      router.refresh();
    } else setError(r.error ?? "?");
  }

  const tone = (state: string) => (state === "applied" ? "ok" : state === "rejected" ? "bad" : "neutral");
  const open = changes.some((c) => c.state === "submitted");

  return (
    <div className="space-y-3">
      <p className="text-xs text-muted">{t("note")}</p>
      {open && (
        <label className="block text-sm">
          <span className="text-muted">{t("comment")}</span>
          <input value={comment} onChange={(e) => setComment(e.target.value)} className="mt-1 w-full rounded-md border border-border bg-surface px-2 py-1.5" />
        </label>
      )}
      {error && (
        <p role="alert" className="text-sm text-danger">
          {error}
        </p>
      )}
      <Table caption={t("title")} head={["#", t("what"), t("proposal"), t("requestedBy"), t("state"), ""]} empty={t("none")}>
        {changes.map((c) => {
          const mine = c.requested_by === me;
          const steps: Decision[] = c.state !== "submitted" ? [] : mine ? ["withdraw"] : canApprove ? ["approve", "reject"] : [];
          return (
            <Row key={c.id}>
              <Cell>{c.id}</Cell>
              <Cell>
                {t(`ops.${c.kind}.${c.op}`)} <span className="font-mono">{c.name}</span>
                {c.scope && c.scope !== "global" && c.scope !== "tenant" ? ` (${c.scope}: ${c.target})` : ""}
              </Cell>
              <Cell mono>
                {c.kind === "artifact" ? (
                  <a className="underline" href={`/api/core${base}/${c.id}/content`} download={c.name}>
                    {proposal(c)}
                  </a>
                ) : (
                  proposal(c)
                )}
              </Cell>
              <Cell>{c.requested_by}</Cell>
              <Cell>
                <Badge tone={tone(c.state)}>{t(`states.${c.state}`)}</Badge>
                {c.decided_by && <span className="ml-1 text-xs text-muted">{c.decided_by}</span>}
                {c.comment && <span className="block text-xs text-muted">“{c.comment}”</span>}
              </Cell>
              <Cell>
                <div className="flex flex-wrap gap-2">
                  {steps.map((s) => (
                    <button key={s} type="button" disabled={busy} onClick={() => decide(c.id, s)} className={`rounded-md border px-2 py-1 text-xs disabled:opacity-50 ${s === "reject" ? "border-danger text-danger" : "border-border"}`}>
                      {t(s)}
                    </button>
                  ))}
                </div>
              </Cell>
            </Row>
          );
        })}
      </Table>
    </div>
  );
}

/** The platform switch: changes to shared artifacts and variables need a second person. */
export function GlobalApproval({ value, canChange }: { value: boolean; canChange: boolean }) {
  const t = useTranslations("changes");
  const router = useRouter();
  const [on, setOn] = useState(value);
  const [error, setError] = useState<string | null>(null);

  async function set(v: boolean) {
    setError(null);
    setOn(v); // optimistic; rolled back if the Core refuses
    const r = await callCore("PUT", "/v1/globals/settings", { approval_required: v });
    if (!r.ok) {
      setOn(!v);
      setError(r.error ?? "?");
    } else router.refresh();
  }

  return (
    <div className="space-y-1 text-sm">
      <label className="flex items-center gap-2">
        <input type="checkbox" checked={on} disabled={!canChange} onChange={(e) => set(e.target.checked)} />
        {t("globalApproval")}
      </label>
      {error && (
        <p role="alert" className="text-danger">
          {error}
        </p>
      )}
    </div>
  );
}
