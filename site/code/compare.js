// What changed between two checks of the same project. No page parts in here, so the tests can run it.
// "No longer found" is said only when the same file was read again by the same checks. Anything else is "couldn't tell".
const base = (f) => `${f.title}|${String(f.where ?? "").replace(/:\d+.*$/, "")}`; // a line number moves when code is added above it
const tally = (list) => list.reduce((m, f) => m.set(base(f), (m.get(base(f)) ?? 0) + 1), new Map());
// "app (2).zip" and "app-main.zip" are the same project downloaded again.
export const projectName = (n) => n.replace(/\.zip$/i, "").replace(/\s*\(\d+\)$/, "").replace(/-(main|master)$/, "").trim().toLowerCase();
// Safari and the Finder call a second copy "app-2" or "app 2". That counts only next to a plain "app": "client-1" and
// "client-2" may be two projects.
const plain = (n) => n.replace(/[ -]\d+$/, "");
export const sameProject = (a, b) => a === b || plain(a) === b || plain(b) === a;
const fileOf = (where, paths) => paths.find((p) => where === p || (where.startsWith(p) && /[\s:,(]/.test(where[p.length])));
export function compare(before, now) {
  if (!before || !sameProject(before.name, now.name) || before.r.status === "NOT CHECKED" || now.r.status === "NOT CHECKED") return null;
  const roles = (c) => c.roles?.findings ?? [], had = before.r.paths ?? [], has = new Set(now.r.paths ?? []);
  // The second check has to have read everything both times, or its findings are left out.
  const both = [before, now].every((c) => c.roles === null || (c.roles && c.roles.verdict !== "NOT CHECKED" && !c.roles.notChecked?.length)) && (before.roles === null) === (now.roles === null);
  const list = (c) => [...c.r.blocking, ...(both ? roles(c) : [])], x = tally(list(before)), y = tally(list(now));
  const known = new Set((before.r.notChecked ?? []).map((n) => n.what)), fewer = (now.r.notChecked ?? []).some((n) => !known.has(n.what));
  // Put on the ignore list, or no longer blocking: not in the list, but still there.
  const quiet = [...(now.r.other ?? []), ...(now.r.ignored ?? []), ...(now.roles?.ignored ?? [])];
  let gone = 0, still = 0, added = 0, unsure = 0;
  for (const k of new Set([...x.keys(), ...y.keys()])) {
    const p = x.get(k) ?? 0, q = y.get(k) ?? 0, less = Math.max(0, p - q), [title, where] = [k.slice(0, k.lastIndexOf("|")), k.slice(k.lastIndexOf("|") + 1)];
    still += Math.min(p, q); added += Math.max(0, q - p);
    if (!less) continue;
    const file = fileOf(where, had);
    if (quiet.some((f) => base(f) === k || (f.title === title && !f.where))) still += less;
    else if (fewer || !file || !has.has(file)) unsure += less;
    else gone += less;
  }
  return x.size || y.size ? { gone, still, added, unsure, partly: !both, since: before.label } : null;
}
export function changeLine(c) {
  const parts = [`${c.gone} no longer found`, `${c.still} still there`, `${c.added} new`];
  return [`Since your check of ${c.since}: ${parts.join(", ")}.`,
    c.unsure ? `${c.unsure} couldn't be compared, because the file isn't in this upload or a check didn't run this time.` : "",
    c.partly ? "This leaves out who can give themselves more rights, because that part wasn't fully read both times." : ""].filter(Boolean).join(" ");
}
