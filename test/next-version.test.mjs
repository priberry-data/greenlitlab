// The Next.js check on a live app: the version it states, and what counts as a server.
import test from "node:test";
import assert from "node:assert";
import { siteScan } from "../src/grade.mjs";
import { appRouterVersion, isAffected, hasNewerHole, hasNextServer } from "../src/next-version.mjs";

const RSC = { vary: "RSC, Next-Router-State-Tree, Next-Router-Prefetch, Accept-Encoding" };
const app = async (script, headers = RSC, body = "") => {
  const res = (url, body, type, extra = {}) => ({ status: 200, url, headers: new Headers({ "content-type": type, ...extra }), text: async () => body });
  const asked = [];
  const r = await siteScan("app.example", {
    fetcher: async (url, o = {}) => {
      asked.push(o.method || "GET");
      return new URL(url).pathname === "/_next/static/chunks/main-app.js" ? res(url, script, "application/javascript") : res(url, '<script src="/_next/static/chunks/main-app.js"></script>' + body, "text/html", headers);
    },
  });
  return { r, asked, f: r.findings.find((f) => f.id === "next:critical-hole") };
};
// As Next.js 15.2.4 and 16.0.3 really ship it, webpack and Turbopack alike.
const code = (v, appDir = "!0") => `get:function(){return r}}),window.next={version:"${v}",appDir:${appDir}},("function"==typeof t.default)`;

test("an affected version with a Next.js server is critical, and an F", async () => {
  for (const v of ["15.2.4", "16.0.3", "15.0.0"]) {
    const { r, f } = await app(code(v));
    assert.strictEqual(f.severity, "critical", v);
    assert.strictEqual(r.grade, "F");
    assert.match(f.prompt, new RegExp(`next@${v.split(".")[0]}\\b`));
  }
});

test("the exact version is never repeated in the result", async () => {
  assert.ok(!JSON.stringify((await app(code("15.2.4"))).r).includes("15.2.4"));
});

test("a fixed version, the Pages Router and code that only mentions a version are left alone", async () => {
  for (const s of [code("15.5.31"), code("16.5.3"), code("16.0.10"), code("14.2.35"), 'window.next={version:"15.2.4",get router(){return r}}', 'const docs="next@15.2.4";', code("15.2.4", "!1")]) assert.strictEqual((await app(s)).f, undefined, s);
});

test("without a sign of a server it doesn't fail the app", async () => {
  const { r, f } = await app(code("15.2.4"), {});
  assert.strictEqual(f.severity, "medium");
  assert.notStrictEqual(r.grade, "F");
});

test("a version behind the later fixes is a small finding, only with a server and a resized image, and never beside the critical one", async () => {
  const newer = (r) => r.findings.filter((f) => f.id === "next:newer-holes");
  assert.deepStrictEqual(newer((await app(code("16.0.10"))).r), [], "no resized image on the page");
  const img = '<img src="/_next/image?url=%2Fa.png&amp;w=640&amp;q=75">';
  for (const [v, to] of [["15.5.7", "15"], ["15.5.27", "15"], ["16.0.10", "16"], ["16.4.0", "16"]]) {
    const { r } = await app(code(v), RSC, img);
    assert.deepStrictEqual(newer(r).map((f) => f.severity), ["low"], v);
    assert.match(newer(r)[0].prompt, new RegExp(`next@${to}\\b`));
    assert.ok(!JSON.stringify(r).includes(`"${v}"`) && !newer(r)[0].title.includes(v));
    assert.notStrictEqual(r.grade, "F");
  }
  assert.match(newer((await app(code("14.2.35"), RSC, img)).r)[0].fix, /Move to Next\.js 15/);
  for (const v of ["15.5.28", "16.4.1", "16.5.3"]) assert.deepStrictEqual(newer((await app(code(v), RSC, img)).r), [], v);
  assert.deepStrictEqual(newer((await app(code("16.0.10"), {}, img)).r), []);
  assert.deepStrictEqual(newer((await app(code("15.2.4"), RSC, img)).r), []);
  for (const v of ["10.0.0", "15.5.27", "16.4.0"]) assert.ok(hasNewerHole(v), v);
  assert.ok(!hasNewerHole(null));
});

test("it only reads: no request but GET and HEAD goes to the app", async () => {
  assert.ok((await app(code("15.2.4"))).asked.every((m) => ["GET", "HEAD"].includes(m)));
});

test("the server signs, and the ends of the version ranges", () => {
  assert.ok(hasNextServer(new Headers({ "x-powered-by": "Next.js" })));
  assert.ok(hasNextServer(new Headers({ "x-nextjs-prerender": "1" })));
  assert.ok(!hasNextServer(new Headers({ vary: "Accept-Encoding, x-rsc-like" })));
  assert.strictEqual(appRouterVersion(code("15.6.0-canary.57")), "15.6.0-canary.57");
  for (const v of ["14.3.0-canary.77", "15.0.4", "15.1.8", "15.2.5", "15.3.5", "15.4.7", "15.5.6", "15.6.0-canary.57", "16.0.6"]) assert.ok(isAffected(v), v);
  for (const v of ["14.3.0-canary.76", "15.0.5", "15.1.9", "15.2.6", "15.3.6", "15.4.8", "15.5.7", "15.6.0-canary.58", "16.0.7", "16.1.0", null]) assert.ok(!isAffected(v), String(v));
});
