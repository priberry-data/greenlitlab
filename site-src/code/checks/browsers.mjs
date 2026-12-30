// node checks/browsers.mjs [address]: opens the page in Chrome's, Firefox's and Safari's engines and uses it the way a
// visitor does. Needs playwright and its browsers (.github/workflows/page.yml installs them; nothing here does).
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as playwright from "playwright";
import { app, wrapped, zip } from "./sample.mjs";

const PAGE = process.argv[2] ?? "https://greenlit.priberry.com/code/", origin = new URL(PAGE).origin;
const only = process.env.BROWSERS?.split(",") ?? ["chromium", "firefox", "webkit"];
const github = Buffer.from(zip(wrapped(app), { comment: "a".repeat(40) }));
const dir = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "code-page-")), "my-app");
for (const [p, t] of Object.entries(app)) {
  fs.mkdirSync(path.dirname(path.join(dir, p)), { recursive: true });
  fs.writeFileSync(path.join(dir, p), t);
}

const verdict = async (page) => {
  await page.waitForFunction(() => !document.getElementById("report").hidden || document.getElementById("status").classList.contains("bad"), null, { timeout: 20000 });
  // The second check answers a moment after the first.
  await page.waitForFunction(() => document.getElementById("report").hidden || document.querySelector("#report .pass-on"), null, { timeout: 20000 });
  return page.evaluate(() => ({ title: document.querySelector("#report .verdict")?.textContent, bad: document.getElementById("status").classList.contains("bad") ? document.getElementById("status").textContent : "", titles: [...document.querySelectorAll("#report .fix h3")].map((h) => h.textContent), images: document.querySelectorAll("#report img").length, roles: document.querySelector("#report .roles")?.textContent ?? "" }));
};
const steps = {
  async "a ZIP, with the internet off"(page, context, sent) {
    await context.setOffline(true);
    const before = sent.length;
    await page.setInputFiles("#zip", { name: "my-app-main.zip", mimeType: "application/zip", buffer: github });
    const r = await verdict(page);
    assert.match(r.title ?? r.bad, /^\d+ things to fix before you launch$/);
    assert.ok(r.titles.some((t) => /VITE_OPENAI_API_KEY/.test(t)) && r.titles.some((t) => /"patients"/.test(t)) && r.titles.some((t) => /\.env/.test(t)), r.titles.join(" | "));
    assert.ok(r.titles.some((t) => /raise their own role/.test(t)), `the second check said: ${r.roles.slice(0, 200)}`);
    assert.equal(r.images, 0, "a table's name was treated as HTML");
    assert.equal(sent.length, before, `asked for ${sent.slice(before)}`);
    await context.setOffline(false);
  },
  async "a folder chosen with the button"(page) {
    await page.setInputFiles("#folder", dir);
    const r = await verdict(page);
    assert.match(r.title ?? r.bad, /^\d+ things? to fix/);
  },
  async "a ZIP dropped on the page"(page) {
    await page.evaluate((b64) => {
      const d = new DataTransfer();
      d.items.add(new File([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))], "my-app-main.zip", { type: "application/zip" }));
      document.getElementById("drop").dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: d }));
    }, github.toString("base64"));
    const r = await verdict(page);
    assert.match(r.title ?? r.bad, /^\d+ things to fix/);
  },
  async "a file that isn't a project"(page) {
    await page.setInputFiles("#zip", { name: "broken.zip", mimeType: "application/zip", buffer: Buffer.from("not a zip") });
    assert.match((await verdict(page)).bad, /ZIP/);
  },
  async "nothing can be sent out"(page) {
    assert.deepEqual(await page.evaluate(async () => [await fetch("/code/app.js").then(() => "sent", () => "blocked"), await new Promise((ok) => { const i = new Image(); i.onload = () => ok("sent"); i.onerror = () => ok("blocked"); i.src = "/og.png"; })]), ["blocked", "blocked"]);
  },
  async "no sideways scroll on a phone"(page) {
    await page.setViewportSize({ width: 360, height: 740 });
    await page.setInputFiles("#zip", { name: "my-app-main.zip", mimeType: "application/zip", buffer: github });
    await verdict(page);
    // The window itself grows with content that is too wide, so it has to be the size that was set, too.
    assert.ok(await page.evaluate(() => innerWidth) <= 360);
    assert.equal(await page.evaluate(() => (document.querySelectorAll("details").forEach((d) => (d.open = true)), document.documentElement.scrollWidth - document.documentElement.clientWidth)), 0);
  },
};

let failed = 0;
await Promise.all(only.map(async (name) => {
  const browser = await playwright[name].launch();
  for (const [step, run] of Object.entries(steps)) {
    const context = await browser.newContext(), page = await context.newPage(), sent = [], broke = [];
    page.on("request", (r) => /^(data|blob):/.test(r.url()) || sent.push(r.url())); // those two never leave the browser
    page.on("pageerror", (e) => broke.push(String(e)));
    try {
      await page.goto(PAGE, { waitUntil: "networkidle" });
      await run(page, context, sent);
      assert.deepEqual(broke, []);
      assert.deepEqual(sent.filter((u) => !u.startsWith(origin)), [], "asked another site");
      console.log(`ok    ${name} ${browser.version()}: ${step}`);
    } catch (e) {
      failed++;
      console.log(`FAIL  ${name} ${browser.version()}: ${step}\n      ${String(e.message).split("\n").slice(0, 6).join("\n      ")}`);
    }
    await context.close();
  }
  await browser.close();
}));
fs.rmSync(path.dirname(dir), { recursive: true, force: true });
process.exit(failed ? 1 : 0);
