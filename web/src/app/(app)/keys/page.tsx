import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import { KeyAction } from "@/components/key-actions";
import { Badge, Card, Cell, Notice, PageHeader, Row, Table } from "@/components/ui";
import { core } from "@/lib/core";
import { stamp, unwrap } from "@/lib/data";
import { requireMe } from "@/lib/me";
import { canGlobal } from "@/lib/perm";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await getTranslations("pki"))("title") };
}

/**
 * The platform's keys (docs/ROTATION.md): policy-signing keys and their roll-out to the agents,
 * the internal CA, the secrets key with re-sealing, and the signed audit anchors. Rotation itself
 * happens in the configuration (new key files), never from the browser.
 */
export default async function Keys() {
  const { me, token } = await requireMe();
  const t = await getTranslations("pki");
  const api = core(token);
  const [signing, ca, sealed, anchors] = await Promise.all([api.GET("/v1/signing/keys"), api.GET("/v1/pki/ca"), api.GET("/v1/secrets/key"), api.GET("/v1/audit/anchors")]);
  const [sg, c, sk, an] = [unwrap(signing), unwrap(ca), unwrap(sealed), unwrap(anchors)];
  if (!sg && !c && !sk && !an) return <Notice>{t("denied")}</Notice>;
  const canWrite = canGlobal(me, "keys:write");
  const missing = (list: string[]) => (list.length ? list.join(", ") : "—");
  return (
    <div className="space-y-6">
      <PageHeader title={t("title")} subtitle={t("subtitle")} />
      {sg && (
        <Card id="signing" title={t("signing")}>
          <p className="mb-3 text-sm">
            <span className="text-muted">{t("active")}: </span>
            <span className="font-mono">{sg.active?.kid ?? "—"}</span>
            <span className="ml-4 text-muted">{t("reporting", { n: sg.agents_reporting, total: sg.agents_total })}</span>
          </p>
          <Table caption={t("signing")} head={[t("kid"), t("knownBy"), t("missing")]} empty={t("none")}>
            {sg.readiness.map((k) => (
              <Row key={k.kid}>
                <Cell mono>
                  {k.kid} {sg.retiring.includes(k.kid) && <Badge>{t("retiring")}</Badge>}
                </Cell>
                <Cell>{k.known_by}</Cell>
                <Cell mono>{missing(k.missing)}</Cell>
              </Row>
            ))}
          </Table>
        </Card>
      )}
      {c && (
        <Card id="ca" title={t("ca")}>
          <p className="mb-3 text-sm">
            <span className="text-muted">{t("active")}: </span>
            <span className="font-mono text-xs">{c.active ?? "—"}</span>
            {c.renew_issued_before && <span className="ml-4 text-muted">{t("renewBefore", { date: stamp(c.renew_issued_before) })}</span>}
          </p>
          <Table caption={t("ca")} head={[t("fingerprint"), t("trustedBy"), t("issued"), t("missing")]} empty={t("none")}>
            {c.readiness.map((r) => (
              <Row key={r.fingerprint}>
                <Cell mono>
                  {r.fingerprint.slice(0, 23)}… {c.retiring.includes(r.fingerprint) && <Badge>{t("retiring")}</Badge>}
                </Cell>
                <Cell>{r.trusted_by}</Cell>
                <Cell>{r.issued_certificates}</Cell>
                <Cell mono>{missing(r.missing)}</Cell>
              </Row>
            ))}
          </Table>
        </Card>
      )}
      {sk && (
        <Card id="secrets-key" title={t("secretsKey")}>
          <p className="mb-3 text-sm">
            <span className="text-muted">{t("recipient")}: </span>
            <span className="font-mono text-xs break-all">{sk.current_recipient}</span>
            <span className="ml-4 text-muted">{t("oldKeys", { n: sk.old_keys })}</span>
          </p>
          <Table caption={t("secretsKey")} head={[t("kind"), t("total"), t("onOldKey")]} empty={t("none")}>
            {sk.items.map((i) => (
              <Row key={i.kind}>
                <Cell mono>{i.kind}</Cell>
                <Cell>{i.total}</Cell>
                <Cell>{i.on_old_key ? <Badge tone="bad">{i.on_old_key}</Badge> : 0}</Cell>
              </Row>
            ))}
          </Table>
          {canWrite && (
            <div className="mt-3">
              <KeyAction path="/v1/secrets/reseal" label={t("reseal")} confirmText={t("confirmReseal")} />
            </div>
          )}
        </Card>
      )}
      {an && (
        <Card id="anchors" title={t("anchors")}>
          <p className="mb-3 text-xs text-muted">{t("anchorsNote")}</p>
          <Table caption={t("anchors")} head={[t("when"), t("seq"), t("events"), t("kid"), t("hash")]} empty={t("none")}>
            {an.map((a) => (
              <Row key={a.id}>
                <Cell mono>{stamp(a.at_micros, "us")}</Cell>
                <Cell>{a.seq}</Cell>
                <Cell>{a.events}</Cell>
                <Cell mono>{a.kid}</Cell>
                <Cell mono>{a.hash.slice(0, 16)}…</Cell>
              </Row>
            ))}
          </Table>
          <div className="mt-3">
            <KeyAction path="/v1/audit/anchors" label={t("anchorNow")} />
          </div>
        </Card>
      )}
    </div>
  );
}
