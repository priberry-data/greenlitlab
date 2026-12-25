// The web page and the CLI each build the "Copy all fixes" prompt. Same findings in, same words out,
// ending with the step that sends the person back to check again.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { allPrompts } from "../src/grade.mjs";

const app = fs.readFileSync(new URL("../site/app.js", import.meta.url), "utf8");
// Pull one `const name = (...) => ...;` arrow function out of site/app.js: a block body ends at `  };`,
// an expression body at the first line ending in `;`.
const pick = (name) => {
  const start = app.indexOf(`  const ${name} = (`);
  assert.ok(start >= 0, `site/app.js defines ${name}`);
  const line = app.slice(start, app.indexOf("\n", start));
  const end = line.endsWith("=> {") ? app.indexOf("\n  };\n", start) + 5 : app.indexOf(";\n", start) + 1;
  return new Function(`${app.slice(start, end)} return ${name};`)();
};

const findings = [
  { id: "a", severity: "critical", title: "A key anyone can copy", prompt: "Move the key to the server." },
  { id: "b", severity: "info", title: "Database wasn't checked" },
  { id: "c", severity: "low", title: "No Content-Security-Policy", prompt: "Add a CSP header." },
];

test("Copy all fixes: the web and the CLI give the same prompt, ending with a re-check at the real host", () => {
  const cli = allPrompts({ url: "https://myapp.lovable.app", findings });
  const web = pick("allPrompts")(findings.filter((f) => f.prompt), "myapp.lovable.app");
  assert.equal(web, cli);
  assert.ok(cli.endsWith("\n\nWhen every fix is live, check again at https://greenlit.priberry.com/?url=myapp.lovable.app and tell me the new grade."));
  assert.match(cli, /^My app has 2 problems to fix\./);
  assert.equal(allPrompts({ url: "https://myapp.lovable.app", findings: [findings[1]] }), "", "nothing to fix, no prompt");
});

test("study line: only a study link with an app address shows it, and it never says the app is fine", () => {
  const line = pick("studyLine");
  assert.equal(line("?from=study-lovable-leaks&url=myapp.lovable.app"), "From the study: 1 in 5 public Lovable apps leaked. Here's what this check found on yours.");
  assert.equal(line("?url=myapp.lovable.app"), null, "?url= alone is unchanged");
  assert.equal(line(""), null, "bare / is unchanged");
  assert.equal(line("?from=study-v0-leaks&url=a.app"), "You came from a Priberry study. Here's what this check found on your app.", "one study's number is never shown for another");
  assert.equal(line("?from=study-lovable-leaks"), null, "no address, no line");
  assert.equal(line("?from=newsletter&url=myapp.lovable.app"), null, "only study links");
  assert.equal(line("?from=study-<b>x</b>&url=a.app"), null, "odd names are ignored");
  assert.doesNotMatch(line("?from=study-x&url=a.app"), /safe|secure|clean|passed|fine/i);
});
