import "server-only";
import { notFound } from "next/navigation";

type Result<T> = { data?: T; error?: unknown; response: Response };

/**
 * Unwraps a Core response for a read-only view. A 403 means the role does not cover this part of
 * the platform (`null`, the page shows a notice); a 404 is a 404; anything else is a real failure.
 */
export function unwrap<T>({ data, response }: Result<T>): T | null {
  if (data !== undefined) return data;
  if (response.status === 403) return null;
  if (response.status === 404) notFound();
  throw new Error(`Core answered ${response.status}`);
}

/** Rows per request when the console follows a paged list to its end. */
export const PAGE = 1000;

/**
 * Follows `X-Next-After` until the last page of a keyset-paged list (agents, policies): the Core
 * never returns an unbounded list, so a view that shows the whole list asks page by page.
 * `null` as in [`unwrap`] when the role does not cover the list.
 */
export async function unwrapAll<T>(page: (after: string | undefined) => Promise<Result<T[]>>): Promise<T[] | null> {
  const out: T[] = [];
  let after: string | undefined;
  for (;;) {
    const result = await page(after);
    const rows = unwrap(result);
    if (rows === null) return null;
    out.push(...rows);
    const next = result.response.headers.get("x-next-after");
    if (!next || next === after) return out;
    after = next;
  }
}

/** Epoch seconds (or microseconds) to a short local-neutral timestamp, server side, in UTC. */
export function stamp(value: number | null | undefined, unit: "s" | "us" = "s"): string {
  if (value == null) return "—";
  const ms = unit === "s" ? value * 1000 : Math.floor(value / 1000);
  return new Date(ms).toISOString().replace("T", " ").slice(0, 19) + "Z";
}
