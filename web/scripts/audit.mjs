// npm audit with reviewed exceptions, the counterpart of .cargo/audit.toml: any other advisory fails.
import { spawnSync } from "node:child_process";

// Every exception is a decision with a reason. Revisit it when the package named there is updated;
// one that npm no longer reports fails too, so the list cannot go stale.
const REVIEWED = {
  // dompurify, inside the bundle that monaco-editor ships (an override in package.json would only
  // silence npm). Both need the option SAFE_FOR_TEMPLATES, which Monaco does not use.
  // Fix: a monaco-editor release with dompurify >= 3.4.19.
  "GHSA-qm7q-q8h9-jg8q": "monaco-editor: SAFE_FOR_TEMPLATES not used",
  "GHSA-hrxw-jjj6-2g2j": "monaco-editor: SAFE_FOR_TEMPLATES not used",
};

const run = spawnSync("npm", ["audit", "--json"], { encoding: "utf8" });
const report = JSON.parse(run.stdout || "{}");
if (!report.vulnerabilities) {
  console.error("npm audit gave no report:", run.stderr || run.stdout);
  process.exit(2);
}
const found = new Map();
for (const { via } of Object.values(report.vulnerabilities))
  for (const v of via) if (typeof v === "object") found.set(v.url.split("/").pop(), `${v.severity}: ${v.name} ${v.range}: ${v.title}`);

let failed = false;
for (const [id, text] of found) {
  if (REVIEWED[id]) console.log(`reviewed  ${id}  ${REVIEWED[id]}`);
  else {
    failed = true;
    console.error(`OPEN      ${id}  ${text}`);
  }
}
for (const id of Object.keys(REVIEWED))
  if (!found.has(id)) {
    failed = true;
    console.error(`STALE     ${id}  no longer reported: remove it from scripts/audit.mjs`);
  }
process.exit(failed ? 1 : 0);
