import { NextResponse, type NextRequest } from "next/server";
import { core } from "@/lib/core";
import { forbidden, sameOrigin } from "@/lib/http";
import { COOKIE, cookieOptions, seal } from "@/lib/session";

export async function POST(request: NextRequest) {
  if (!sameOrigin(request)) return forbidden();
  const body = (await request.json().catch(() => null)) as { username?: unknown; password?: unknown; provider?: unknown } | null;
  if (typeof body?.username !== "string" || typeof body.password !== "string") {
    return NextResponse.json({ error: "generic" }, { status: 400 });
  }
  // `provider`: a directory (LDAP / Active Directory) checks the password instead of the Core.
  const provider = typeof body.provider === "string" && body.provider !== "" ? body.provider : null;
  if (provider !== null && !/^[A-Za-z0-9_-]{1,128}$/.test(provider)) return NextResponse.json({ error: "generic" }, { status: 400 });
  const credentials = { username: body.username, password: body.password };
  let result;
  try {
    result = provider
      ? await core().POST("/v1/auth/ldap/{provider}/login", { params: { path: { provider } }, body: credentials })
      : await core().POST("/v1/auth/login", { body: credentials });
  } catch {
    return NextResponse.json({ error: "unavailable" }, { status: 502 });
  }
  const { data, response } = result;
  if (response.status === 429) return NextResponse.json({ error: "throttled" }, { status: 429 });
  // A directory user whose groups map to no role.
  if (response.status === 403) return NextResponse.json({ error: "noRole" }, { status: 403 });
  if (provider && response.status === 502) return NextResponse.json({ error: "directory" }, { status: 502 });
  if (!data) return NextResponse.json({ error: response.status === 401 ? "invalid" : "generic" }, { status: response.status === 401 ? 401 : 502 });

  const res = NextResponse.json({ mfaRequired: data.mfa_required });
  res.cookies.set(COOKIE, await seal({ token: data.token, mfaPending: data.mfa_required }), cookieOptions(data.mfa_required));
  return res;
}
