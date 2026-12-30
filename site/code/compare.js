// What changed between two checks of the same project. No page parts in here, so the tests can run it.
const base = (f) => `${f.title}|${String(f.where ?? "").replace(/:\d+.*$/, "")}`; // a line number moves when code is added above it
const tally = (list) => list.reduce((m, f) => m.set(base(f), (m.get(base(f)) ?? 0) + 1), new Map());
// "app (2).zip" and "app-main.zip" are the same project downloaded again.
export const projectName = (n) => n.replace(/\.zip$/i, "").replace(/\s*\(\d+\)$/, "").replace(/-(main|master)$/, "").trim().toLowerCase();
const all = (c) => ({ first: c.r.blocking, second: c.roles?.findings ?? [] });
export function compare(before, now) {
  if (!before || before.name !== now.name || before.r.status === "NOT CHECKED" || now.r.status === "NOT CHECKED") return null;
  const a = all(before), b = all(now);
  // The second check has to have read everything both times. Otherwise its findings could be missing for that reason alone.
  const both = [before, now].every((c) => c.roles === null || c.roles?.verdict !== "NOT CHECKED") && (before.roles === null) === (now.roles === null);
  const x = tally([...a.first, ...(both ? a.second : [])]), y = tally([...b.first, ...(both ? b.second : [])]);
  let gone = 0, still = 0, added = 0;
  for (const k of new Set([...x.keys(), ...y.keys()])) {
    const p = x.get(k) ?? 0, q = y.get(k) ?? 0;
    still += Math.min(p, q); gone += Math.max(0, p - q); added += Math.max(0, q - p);
  }
  return x.size || y.size ? { gone, still, added, partly: !both } : null;
}
export function changeLine(c) {
  const parts = [`${c.gone} no longer found`, `${c.still} still there`, `${c.added} new`];
  return `Since your last check: ${parts.join(", ")}.${c.partly ? " This leaves out who can give themselves more rights, because that part wasn't fully read both times." : ""}`;
}
