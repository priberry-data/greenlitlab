// The second check: Rolelock's released code on the same files. Can a signed-in user raise their own role, and does a
// server function with the secret key trust an id it was sent?
import { disk, ROOT } from "./shims/disk.mjs";
import { unwrap, wanted } from "./files.mjs";
import { scanDir } from "./rolelock-src/io/index.mjs";
import { NC_TEXT, hintFor, TOUCH_TEXT, dispositionText } from "./rolelock-src/io/output.mjs";
import { isBlocking } from "./rolelock-src/core/verdict.mjs";
import { deepStrip } from "./rolelock-src/core/util.mjs";

// Rolelock 0.1.6 says to rewrite the statement. In most projects the statement is fine and the table is what's missing.
const OUTSIDE = "No file here creates this table before this line. It may have been made in the Supabase dashboard, and then its rules can't be read from the code.";
const at = (n) => (n.file ? `${n.file}${n.line ? `:${n.line}` : ""}` : "");
// Rolelock gives one finding for each request value; the command shows the ones at one place together, and so does this.
function places(findings) {
  const groups = new Map();
  for (const f of findings) {
    const key = f.check === "c" && f.where ? JSON.stringify([f.shape, f.where, f.title, f.severity, f.confidence]) : f.id;
    if (!groups.has(key)) groups.set(key, f);
  }
  return [...groups.values()];
}
export async function roles(list, options = {}) {
  const files = unwrap(list.filter((f) => wanted(f.path)));
  // Rolelock reads Supabase projects only. The folder name counts in any letter case, as it does for Rolelock.
  if (!files.some((f) => /(^|\/)supabase\//i.test(f.path))) return null;
  disk.set(files);
  try {
    const r = deepStrip(await scanDir(ROOT, { displayDir: ".", ...options }));
    return forPage(r);
  } finally {
    disk.set([]);
  }
}
// Rolelock's result in the shape the page shows. Which findings block is Rolelock's own rule.
export function forPage(r) {
  return {
    version: r.version, verdict: r.verdict,
    stopped: r.notChecked.some((n) => n.cause === "parser-unavailable"), // an old browser that can't run the parser
    // A supabase folder with only settings in it: nothing to read, which is not the same as nothing wrong.
    empty: r.notChecked.length > 0 && r.notChecked.every((n) => n.cause === "no-project"),
    findings: places(r.findings).map((f) => ({ title: f.title, severity: f.severity, confidence: f.confidence, where: f.where ?? "", why: f.why, prompt: f.prompt, blocks: isBlocking(f), gaps: [...(f.gaps ?? []), ...(f.assumptions ?? [])] })),
    notChecked: r.notChecked.map((n) => ({ what: `${NC_TEXT[n.cause] ?? n.cause}${n.name ? ` (${n.name})` : ""}`, where: at(n), how: /unknown-relation/.test(n.detail ?? "") ? OUTSIDE : hintFor(n) ?? "" })),
    places: (r.touchPoints ?? []).map((t) => ({ what: `${TOUCH_TEXT[t.kind] ?? t.kind}${t.detail ? ` (${t.detail})` : ""}`, where: t.location ?? "", how: dispositionText(t) })),
    ignored: r.ignored.map((f) => ({ title: f.title, reason: f.reason })),
    // What no file can show; the lines about the page's own checks are left out.
    unseen: (r.notVisible ?? []).filter((t) => /dashboard|are applied/.test(t)),
  };
}
