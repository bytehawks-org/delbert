import { NextResponse, type NextRequest } from "next/server";
import { CORE_URL } from "@/lib/core";
import { forbidden, sameOrigin } from "@/lib/http";
import { getSession } from "@/lib/session";

/**
 * The browser's only way to change anything: a narrow pass-through to the Core with the session
 * attached on the server. Only the calls the UI makes are allowed (everything else is a 404 here,
 * whatever the user may do against the Core), and the request must come from this site.
 */
const SEG = "[A-Za-z0-9._~%-]+";
const T = `/v1/tenants/${SEG}`;
const ALLOWED: Record<string, RegExp[]> = {
  // Reading a repository for the editor: the file list and one file at a time.
  GET: [
    new RegExp(`^/v1/content/sources/${SEG}/(files|file)$`),
    // Reviewing a change request: the proposed artifact. Tokens of a service account.
    new RegExp(`^(${T}|/v1/globals)/changes/\\d+/content$`),
    new RegExp(`^/v1/users/${SEG}/tokens$`),
  ],
  POST: [
    new RegExp(`^${T}/policies(/validate)?$`),
    new RegExp(`^${T}/policies/${SEG}/versions/\\d+/(submit|approve|reject|activate|rollback)$`),
    new RegExp(`^${T}/enrollment-keys$`),
    new RegExp(`^${T}/secrets/${SEG}/(generate|rollback|import|acme/renew)$`),
    new RegExp(`^/v1/(users|roles|sso/providers|tenants|proxies)$`),
    new RegExp(`^${T}/agents$`),
    new RegExp(`^${T}/agents/${SEG}/remediation/force$`),
    new RegExp(`^/v1/me/(mfa/(enroll|confirm|disable)|tokens)$`),
    new RegExp(`^/v1/sso/providers/${SEG}/test$`),
    new RegExp(`^/v1/content/sources(/${SEG}/sync)?$`),
    new RegExp(`^/v1/content/sources/${SEG}/(validate|commits)$`),
    new RegExp(`^(${T}|/v1/globals)/changes/\\d+/(approve|reject|withdraw)$`),
    new RegExp(`^/v1/users/${SEG}/tokens$`),
    new RegExp(`^/v1/(secrets/reseal|audit/anchors)$`),
    new RegExp(`^${T}/resolutions(/\\d+/approve)?$`),
  ],
  PUT: [new RegExp(`^${T}/resolutions/\\d+$`), new RegExp(`^${T}/(settings|assignments/${SEG})$`), new RegExp(`^${T}/(secrets|acme-issuers|deliveries)/${SEG}$`), new RegExp(`^${T}/secrets/${SEG}/acme$`), new RegExp(`^${T}/(artifacts|variables)/${SEG}$`), new RegExp(`^/v1/globals/(artifacts|variables)/${SEG}$`), new RegExp(`^/v1/globals/settings$`), new RegExp(`^/v1/(users|roles|sso/providers|content/sources)/${SEG}$`), new RegExp(`^${T}/agents/${SEG}$`)],
  DELETE: [
    new RegExp(`^${T}/enrollment-keys/${SEG}$`),
    new RegExp(`^${T}/(secrets|variables|acme-issuers|deliveries|artifacts|policies)/${SEG}$`),
    new RegExp(`^${T}/secrets/${SEG}/acme$`),
    new RegExp(`^/v1/globals/(artifacts|variables)/${SEG}$`),
    new RegExp(`^/v1/(users|roles|sso/providers|content/sources|tenants|proxies)/${SEG}$`),
    new RegExp(`^${T}/agents/${SEG}$`),
    new RegExp(`^${T}/agents/${SEG}/remediation/force$`),
    new RegExp(`^${T}/certificates/[0-9]+$`),
    new RegExp(`^${T}/resolutions/\\d+$`),
    new RegExp(`^/v1/users/${SEG}/(mfa|sessions)$`),
    new RegExp(`^/v1/me/(tokens|sessions)/${SEG}$`),
    new RegExp(`^/v1/users/${SEG}/tokens/${SEG}$`),
  ],
};

async function forward(request: NextRequest, { params }: { params: Promise<{ path: string[] }> }) {
  // A read carries no Origin on a same-site navigation; the cookie is SameSite=Strict, so a cross-site page cannot make it.
  if (request.method !== "GET" && !sameOrigin(request)) return forbidden();
  const path = "/" + (await params).path.join("/");
  if (!ALLOWED[request.method]?.some((re) => re.test(path))) return NextResponse.json({ error: "not available through the UI" }, { status: 404 });
  // Only the variable layer selectors and the editor's file selectors may travel in the query string.
  const query = request.nextUrl.searchParams;
  if ([...query.keys()].some((k) => !["scope", "target", "path", "refresh"].includes(k))) return NextResponse.json({ error: "not available through the UI" }, { status: 404 });
  const session = await getSession();
  if (!session || session.mfaPending) return NextResponse.json({ error: "not signed in" }, { status: 401 });

  const body = request.method === "DELETE" || request.method === "GET" ? undefined : await request.arrayBuffer();
  const res = await fetch(`${CORE_URL}${path}${query.size ? `?${query}` : ""}`, {
    method: request.method,
    headers: { authorization: `Bearer ${session.token}`, ...(request.headers.get("content-type") ? { "content-type": request.headers.get("content-type")! } : {}) },
    body,
    cache: "no-store",
  }).catch(() => null);
  if (!res) return NextResponse.json({ error: "the Core is not reachable" }, { status: 502 });
  return new NextResponse(res.status === 204 ? null : await res.arrayBuffer(), { status: res.status, headers: { "content-type": res.headers.get("content-type") ?? "application/json" } });
}

export { forward as GET, forward as POST, forward as PUT, forward as DELETE };
