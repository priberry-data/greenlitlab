// Every `greenlitlab@x.y.z` pin people copy (README, smithery.yaml, server.json) should name package.json's version.
// Run: node scripts/check-pins.mjs. Exits 1 and lists each stale pin. CI runs it as a reminder to bump the pins
// once a new version is on npm; until then a pin one version behind is expected.
import fs from "node:fs";

const root = new URL("../", import.meta.url);
const { name, version } = JSON.parse(fs.readFileSync(new URL("package.json", root), "utf8"));
const files = ["README.md", "smithery.yaml", "server.json"];
const pin = new RegExp(`\\b${name}@(\\d+\\.\\d+\\.\\d+[\\w.-]*)`, "g");

const stale = [];
let seen = 0;
for (const f of files) {
  const lines = fs.readFileSync(new URL(f, root), "utf8").split(/\r?\n/);
  lines.forEach((line, i) => {
    for (const m of line.matchAll(pin)) {
      seen++;
      if (m[1] !== version) stale.push(`${f}:${i + 1}: ${m[0]} (package.json is ${version})`);
    }
  });
}

if (stale.length) {
  for (const s of stale) console.log(process.env.GITHUB_ACTIONS ? `::warning::${s}` : s);
  console.log(`${stale.length} of ${seen} pins don't match ${name}@${version}. Bump them once ${version} is on npm.`);
  process.exit(1);
}
console.log(`All ${seen} pins say ${name}@${version}.`);
