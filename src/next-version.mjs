// Which Next.js version a live app runs, and whether it has the critical hole of 3 December 2025 (CVE-2025-55182,
// "React2Shell", GHSA-9qr9-h5gf-34mp). Every Next.js app that uses the App Router puts its version in a script each
// visitor downloads (window.next = { version, appDir: true }), so this only reads: it sends the app nothing.
// The version list is the same as launch-blockers' src/next-hole.mjs; change both together.
// No Node-only imports: this runs in the web check too.

const RANGES = [
  ["14.3.0-canary.77", "15.0.5"],
  ["15.1.0-canary.0", "15.1.9"],
  ["15.2.0-canary.0", "15.2.6"],
  ["15.3.0-canary.0", "15.3.6"],
  ["15.4.0-canary.0", "15.4.8"],
  ["15.5.0-canary.0", "15.5.7"],
  ["15.6.0-canary.0", "15.6.0-canary.58"],
  ["16.0.0-canary.0", "16.0.7"],
  ["16.1.0-canary.0", "16.1.0-canary.12"],
];

const VERSION = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;
const parse = (v) => {
  const m = VERSION.exec(String(v).trim());
  return m && { n: [+m[1], +m[2], +m[3]], pre: m[4] ? m[4].split(".") : null };
};
// Semantic versioning order: a pre-release comes before its release, numbers compare as numbers.
function compare(a, b) {
  for (let i = 0; i < 3; i++) if (a.n[i] !== b.n[i]) return a.n[i] - b.n[i];
  if (!a.pre || !b.pre) return a.pre ? -1 : b.pre ? 1 : 0;
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const [x, y] = [a.pre[i], b.pre[i]];
    if (x === undefined || y === undefined) return x === undefined ? -1 : 1;
    if (x === y) continue;
    const [nx, ny] = [/^\d+$/.test(x), /^\d+$/.test(y)];
    if (nx && ny) return +x - +y;
    if (nx !== ny) return nx ? -1 : 1;
    return x < y ? -1 : 1;
  }
  return 0;
}
const within = (ranges) => (version) => {
  const v = parse(version);
  return !!v && ranges.some(([from, to]) => compare(v, parse(from)) >= 0 && compare(v, parse(to)) < 0);
};
export const isAffected = within(RANGES);
// Three later critical holes, in resizing images and on Windows servers. From outside nobody can tell whether they
// reach this app, so grade.mjs keeps them small. Sources: the comment above NEWER in launch-blockers' next-hole.mjs.
export const hasNewerHole = within([["10.0.0", "15.5.28"], ["16.0.0", "16.4.1"]]);

const RUNTIME = /window\.next\s*=\s*\{\s*version\s*:\s*["'`](\d+\.\d+\.\d+[0-9A-Za-z.-]*)["'`]\s*,\s*appDir\s*:\s*(?:!0|true)\b/;
// The App Router's version, from one script's text. Apps on the older Pages Router don't match: they aren't affected.
export const appRouterVersion = (text) => RUNTIME.exec(text)?.[1] ?? null;

// Whether a Next.js server answered, or only plain files (a static export has no server to attack).
export function hasNextServer(headers) {
  if (!headers) return false;
  if (/next\.js/i.test(headers.get("x-powered-by") || "") || /(^|,)\s*rsc\s*(,|$)/i.test(headers.get("vary") || "")) return true;
  return ["x-nextjs-cache", "x-nextjs-prerender", "x-nextjs-stale-time", "x-nextjs-postponed"].some((h) => headers.get(h) != null);
}
