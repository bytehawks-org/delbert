"use client";

import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { useEffect, useMemo, useRef, useState } from "react";
import { diffLines } from "@/lib/diff";
import { callCore } from "@/lib/mutate";
import { SNIPPETS } from "@/lib/snippets";

type Conflict = { what: string; resources: string[]; resolution: string };
type Impact = { agent: string; added: Conflict[]; removed: Conflict[] };
type Check = { state: "idle" | "checking" } | { state: "ok"; name: string; next: number; approval: boolean; warnings: string[]; impact: Impact[]; truncated: boolean } | { state: "bad"; error: string };

/** YAML editor: every pause in typing asks the Core to validate (nothing is stored), and the change is shown against `base`. */
export function PolicyEditor({ tenant, initial, base, baseLabel }: { tenant: string; initial: string; base: string | null; baseLabel: string }) {
  const t = useTranslations("editor");
  const router = useRouter();
  const [yaml, setYaml] = useState(initial);
  const [check, setCheck] = useState<Check>({ state: "idle" });
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const area = useRef<HTMLTextAreaElement>(null);

  /** Insert an example resource at the start of the line after the cursor (or at the end). */
  function insert(verb: string) {
    const snippet = SNIPPETS[verb];
    if (!snippet) return;
    const at = area.current?.selectionStart ?? yaml.length;
    const lineEnd = yaml.indexOf("\n", at);
    const pos = lineEnd < 0 ? yaml.length : lineEnd + 1;
    const before = yaml.slice(0, pos);
    setYaml(`${before}${before.endsWith("\n") || !before ? "" : "\n"}${snippet}${yaml.slice(pos)}`);
  }

  useEffect(() => {
    if (!yaml.trim()) return setCheck({ state: "bad", error: t("empty") });
    setCheck({ state: "checking" });
    const handle = setTimeout(async () => {
      const r = await callCore<{ name: string; next_version: number; approval_required: boolean; warnings?: string[]; impact?: Impact[]; impact_truncated?: boolean }>("POST", `/v1/tenants/${encodeURIComponent(tenant)}/policies/validate`, { yaml });
      setCheck(r.ok && r.data ? { state: "ok", name: r.data.name, next: r.data.next_version, approval: r.data.approval_required, warnings: r.data.warnings ?? [], impact: r.data.impact ?? [], truncated: !!r.data.impact_truncated } : { state: "bad", error: r.error ?? "?" });
    }, 500);
    return () => clearTimeout(handle);
  }, [yaml, tenant, t]);

  const changes = useMemo(() => (base === null ? null : diffLines(base, yaml)), [base, yaml]);
  const changed = changes ? changes.some((l) => l.kind !== "same") : true;

  async function save() {
    setSaving(true);
    setSaveError(null);
    const r = await callCore<{ name: string }>("POST", `/v1/tenants/${encodeURIComponent(tenant)}/policies`, { yaml });
    if (r.ok && r.data) router.push(`/tenants/${encodeURIComponent(tenant)}/policies/${encodeURIComponent(r.data.name)}`);
    else {
      setSaveError(r.error ?? "?");
      setSaving(false);
    }
  }

  return (
    <div className="space-y-4">
      <label className="flex flex-wrap items-center gap-2 text-sm">
        <span className="text-muted">{t("insert")}</span>
        <select
          value=""
          onChange={(e) => {
            insert(e.target.value);
            e.target.value = "";
          }}
          className="rounded-md border border-border bg-surface px-2 py-1.5"
        >
          <option value="">{t("insertPick")}</option>
          {Object.keys(SNIPPETS).map((k) => (
            <option key={k} value={k}>
              {k}
            </option>
          ))}
        </select>
        <span className="text-xs text-muted">{t("insertNote")}</span>
      </label>
      <label className="block">
        <span className="mb-1 block text-sm text-muted">{t("source")}</span>
        <textarea
          ref={area}
          value={yaml}
          onChange={(e) => setYaml(e.target.value)}
          spellCheck={false}
          rows={22}
          data-testid="policy-input"
          className="w-full rounded-md border border-border bg-surface p-3 font-mono text-xs leading-relaxed"
        />
      </label>
      <div aria-live="polite" className="min-h-6 text-sm" data-testid="policy-check">
        {check.state === "checking" && <span className="text-muted">{t("checking")}</span>}
        {check.state === "ok" && (
          <span className="text-ok">
            ✓ {t("valid", { name: check.name, version: check.next })} {check.approval ? t("draftNote") : t("liveNote")}
          </span>
        )}
        {check.state === "bad" && (
          <span role="alert" className="text-danger">
            ✗ {check.error}
          </span>
        )}
        {/* Advisory: the policy can be saved, but these variables are missing for some agent. */}
        {check.state === "ok" && check.warnings.length > 0 && (
          <div className="mt-2 text-muted" data-testid="policy-warnings">
            <p className="font-medium">{t("warnings")}</p>
            <ul className="list-disc pl-5">
              {check.warnings.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          </div>
        )}
        {/* Impact preview: the agents whose conflicts this version would add or remove. */}
        {check.state === "ok" && check.impact.length > 0 && (
          <div className="mt-2" data-testid="policy-impact">
            <p className="font-medium">{t("impact", { count: check.impact.length })}</p>
            <ul className="space-y-1 pl-1 text-xs">
              {check.impact.map((i) => (
                <li key={i.agent}>
                  <span className="font-mono">{i.agent}</span>
                  {i.added.map((c) => (
                    <span key={`+${c.what}${c.resources.join()}`} className="block text-danger">
                      + {c.what}: {c.resolution}
                    </span>
                  ))}
                  {i.removed.map((c) => (
                    <span key={`-${c.what}${c.resources.join()}`} className="block text-ok">
                      − {c.what}: {c.resolution}
                    </span>
                  ))}
                </li>
              ))}
            </ul>
            {check.truncated && <p className="text-xs text-muted">{t("impactTruncated")}</p>}
          </div>
        )}
      </div>
      {saveError && (
        <p role="alert" className="text-sm text-danger">
          {saveError}
        </p>
      )}
      <button
        type="button"
        onClick={save}
        disabled={check.state !== "ok" || saving || !changed}
        className="rounded-md bg-action px-4 py-2 text-sm font-medium text-action-fg disabled:opacity-50"
      >
        {saving ? t("saving") : t("save")}
      </button>
      {changes && (
        <section aria-label={t("changes", { base: baseLabel })}>
          <h2 className="mb-2 text-lg font-medium">{t("changes", { base: baseLabel })}</h2>
          {!changed ? (
            <p className="text-sm text-muted">{t("noChanges")}</p>
          ) : (
            <pre className="max-h-96 overflow-auto rounded-md border border-border bg-bg p-3 font-mono text-xs leading-relaxed" data-testid="policy-diff">
              {changes.map((l, i) => (
                <div key={i} className={l.kind === "add" ? "text-ok" : l.kind === "del" ? "text-danger" : "text-muted"}>
                  {l.kind === "add" ? "+ " : l.kind === "del" ? "- " : "  "}
                  {l.text}
                </div>
              ))}
            </pre>
          )}
        </section>
      )}
    </div>
  );
}
