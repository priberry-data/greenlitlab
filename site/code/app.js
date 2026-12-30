// The page: takes the ZIP or folder, hands it to the worker, shows the report. Everything from the project is put on
// the page as text, never as HTML.
import { changeLine, compare, projectName } from "/code/compare.js?v=9fa4129948";
const $ = (id) => document.getElementById(id);
const drop = $("drop"), status = $("status"), report = $("report"), buttons = [$("pick-zip"), $("pick-folder")];
const SKIP = new Set(["node_modules", ".git", "__MACOSX"]), MAX_FILES = 60000;
let busy = false;

function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) k === "class" ? (e.className = v) : (e[k] = v);
  e.append(...kids.filter((k) => k != null));
  return e;
}
function say(text, bad = false) {
  status.textContent = text;
  status.classList.toggle("bad", bad);
}
function setBusy(on) {
  busy = on;
  for (const b of buttons) b.disabled = on;
}

const tooMany = () => new Error("That folder holds too many files to read here. Choose the project's own folder.");
// A dropped folder, without opening the folders that only hold installed packages or git's own store.
async function fromEntry(entry) {
  const out = [], stack = [entry];
  while (stack.length) {
    const e = stack.pop();
    if (e.isFile) {
      const file = await new Promise((ok) => e.file(ok, () => ok(null)));
      if (file) out.push({ path: e.fullPath.replace(/^\//, ""), file });
      if (out.length > MAX_FILES) throw tooMany();
    } else if (e.isDirectory && !SKIP.has(e.name)) {
      const r = e.createReader();
      for (;;) {
        const some = await new Promise((ok) => r.readEntries(ok, () => ok([])));
        if (!some.length) break;
        stack.push(...some);
      }
    }
  }
  return out;
}
async function fromHandle(handle) {
  const out = [], stack = [[handle, handle.name]];
  while (stack.length) {
    const [dir, at] = stack.pop();
    for await (const e of dir.values()) {
      if (e.kind === "directory") SKIP.has(e.name) || stack.push([e, `${at}/${e.name}`]);
      else {
        try { out.push({ path: `${at}/${e.name}`, file: await e.getFile() }); } catch {}
        if (out.length > MAX_FILES) throw tooMany();
      }
    }
  }
  return out;
}

// Two checks, each in its own worker: Launch Blockers, then Rolelock (roles.js), which is larger and slower. Both load
// with the page, so everything works with the internet off. The first report never waits for the second.
let worker = start(), helper = startRoles(), job = 0, timer = 0;
function start() {
  const w = new Worker("/code/worker.js?v=73edecf26a", { type: "module" });
  w.onmessage = ({ data }) => data.id === job && finish(data);
  w.onerror = () => {
    w.terminate();
    worker = null;
    if (busy) finish({ error: "The check stopped unexpectedly. You can run it on your computer instead: npx launch-blockers check" });
  };
  return w;
}
function startRoles() {
  const w = new Worker("/code/roles.js?v=85ba23062d", { type: "module" });
  w.onmessage = ({ data }) => data.id === job && showRoles(data.roles);
  w.onerror = stopRoles;
  return w;
}
// Whatever goes wrong with the second check, it says "not checked", never "fine".
const STOPPED = { verdict: "NOT CHECKED", stopped: true, findings: [], notChecked: [], places: [], ignored: [] };
function stopRoles() {
  helper?.terminate();
  helper = null;
  showRoles(STOPPED);
}
function finish({ error, report: r }) {
  setBusy(false);
  say(error ?? "", Boolean(error));
  if (r) show(r);
}
function check(what, name) {
  say(`Checking ${name}…`);
  report.hidden = true;
  report.replaceChildren();
  if (current?.ready) before = current;
  current = null;
  checking = name;
  early = undefined;
  clearTimeout(timer);
  job++;
  worker ??= start();
  worker.postMessage({ id: job, ...what });
  helper ??= startRoles();
  helper.postMessage({ id: job, ...what });
  timer = setTimeout(stopRoles, 90000);
}
async function take(name, get) {
  if (busy) return;
  setBusy(true);
  say(`Reading ${name}…`);
  try {
    const what = await get();
    if (what.files && !what.files.length) throw new Error("No files were found in there.");
    check(what, name);
  } catch (e) {
    setBusy(false);
    say(e.message, true);
  }
}
const isZip = (f) => /\.zip$/i.test(f.name) || f.type === "application/zip";
function takeZip(f) {
  if (!isZip(f)) return say("That's a single file. Drop the project's ZIP or its folder.", true);
  take(f.name, async () => ({ zip: f }));
}

function copyButton(text, label) {
  const b = el("button", { type: "button", textContent: label });
  b.onclick = async () => {
    try {
      await navigator.clipboard.writeText(text);
      b.textContent = "Copied";
    } catch {
      b.textContent = "Couldn't copy: select the text above";
      b.previousElementSibling?.querySelector?.("details")?.setAttribute("open", "");
    }
    setTimeout(() => (b.textContent = label), 2500);
  };
  return b;
}
// The browser's own print window saves a PDF; Ctrl+P gives the same page. The fix prompts stay out: they are for the
// builder, not the client.
const today = () => new Date().toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });
let printed = null;
addEventListener("beforeprint", () => {
  if (!current?.ready || printed) return;
  const name = report.querySelector(".pdf input")?.value.trim() || "Security check", shut = [...report.querySelectorAll(".rest details, .roles > details")].filter((d) => !d.open);
  printed = { shut, title: document.title };
  report.querySelector(".print-top h1").textContent = name;
  document.title = `${name}, ${today()}`;
  for (const d of shut) d.open = true;
});
addEventListener("afterprint", () => {
  if (!printed) return;
  for (const d of printed.shut) d.open = false;
  document.title = printed.title;
  printed = null;
});
const ranWith = (roles) => `Launch Blockers${roles && !roles.stopped ? " and Rolelock" : ""}`;
const printTop = (roles) => [el("h1"), el("p", { textContent: `Checked on ${today()} with ${ranWith(roles)}, at greenlit.priberry.com/code. It read the code, not the live app.` })];
function pdfButton() {
  const b = el("button", { type: "button", textContent: "Save as PDF" });
  b.onclick = () => print();
  return el("div", { class: "pdf" }, el("label", {}, "Name on the PDF (optional)", el("input", { type: "text", maxLength: 80, placeholder: "Acme booking app", autocomplete: "off" })), b);
}
const LEVEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const DONE = (roles) => roles && roles.verdict !== "NOT CHECKED";
// What the second check says, in one sentence. undefined: still running. null: no Supabase folder, nothing to check.
function rolesLine(roles) {
  const n = roles.findings.length;
  if (roles.stopped) return "This part didn't finish here. Run it on your computer: npx rolelock";
  if (roles.empty) return "Not known: the supabase folder holds no migrations or functions, so there was nothing to read. Your live database may still have this hole.";
  if (roles.verdict === "BLOCKED") return `Yes, as far as the code shows. ${plural(roles.findings.filter((f) => f.blocks).length, "way")} to do it ${roles.findings.filter((f) => f.blocks).length === 1 ? "is" : "are"} in the list above.`;
  if (roles.verdict === "FINDINGS") return `It looks like it, in ${plural(n, "place")}. Files alone can't prove it, so check ${n === 1 ? "it" : "each one"}.`;
  if (roles.verdict === "NOTHING FOUND") return `No hole found in the ${plural(roles.places.length, "place")} that could have one. That isn't proof there is none, so look them over.`;
  if (roles.verdict === "CLEAR") return "Nothing in the files read gives anyone extra rights, so there was nothing to find.";
  return `Not known: ${plural(roles.notChecked.length, "part")} of the project couldn't be read.${n ? ` In the rest, ${plural(n, "place")} to check.` : ""}`;
}
const blockers = (r, roles) => [...r.blocking, ...(roles?.findings ?? []).filter((f) => f.blocks)];
function titleOf(r, roles) {
  const n = blockers(r, roles).length;
  if (n) return `${plural(n, "thing")} to fix before you launch`;
  const look = roles?.findings?.length ?? 0;
  if (look && r.status === "CLEAR") return `${plural(look, "thing")} to check before you launch`;
  return r.status === "NOT CHECKED" ? "This project couldn't be checked" : roles === undefined ? "Nothing found so far" : roles?.verdict === "NOT CHECKED" ? (roles.stopped ? "Nothing found, but one check didn't finish" : roles.empty ? "Nothing found, but your database isn't in these files" : "Nothing found, but some of it couldn't be read") : "Nothing here blocks a launch";
}
const leftOut = (r, roles) => r.notChecked.filter((x) => !(DONE(roles) && x.pattern === "raise-own-role"));
// The result as plain text, to hand to a teammate or a client.
function asText(r, roles, change) {
  const out = [titleOf(r, roles), `Checked ${today()} with ${ranWith(roles)} (greenlit.priberry.com/code), ${r.files.toLocaleString("en")} files read.`, ...(change ? [changeLine(change)] : [])];
  blockers(r, roles).forEach((f, i) => out.push("", `${i + 1}. ${f.title}`, `   ${LEVEL[f.severity] ?? ""} · ${f.where}`, ...(f.first ? [`   Do this first: ${f.first}`] : []), `   ${f.why}`, `   Fix prompt: ${f.prompt}`));
  if (r.other.length) out.push("", "Worth a look, doesn't block:", ...r.other.map((f) => `- ${f.title}${f.where ? ` (${f.where})` : ""}`));
  if (roles) {
    out.push("", `Can users give themselves more rights? ${rolesLine(roles)}`);
    const look = roles.findings.filter((f) => !f.blocks);
    if (look.length) out.push(...look.map((f) => `- ${f.title}${f.where ? ` (${f.where})` : ""}. Fix prompt: ${f.prompt}`));
  }
  const ignored = [...(r.ignored ?? []), ...(roles?.ignored ?? [])];
  if (ignored.length) out.push("", "Ignored in the project's .launch-blockers-ignore file:", ...ignored.map((f) => `- ${f.title}: ${f.reason}`));
  const rest = leftOut(r, roles).map((x) => `- ${x.what}: ${x.how}`).concat((roles?.unseen ?? []).map((t) => `- ${t}`)).concat((roles?.notChecked ?? []).map((x) => `- ${x.what}${x.where ? ` (${x.where})` : ""}${x.how ? `: ${x.how}` : ""}`));
  if (rest.length) out.push("", "What wasn't checked:", ...rest);
  return out.join("\n");
}
function card(f) {
  const more = el("details", {}, el("summary", { textContent: "See the prompt" }), el("pre", { textContent: f.prompt }));
  return el("div", { class: "fix" },
    el("h3", { textContent: f.title }),
    el("p", { class: "where", textContent: `${LEVEL[f.severity] ?? ""} · ${f.where}` }),
    f.first ? el("p", {}, el("b", { textContent: "Do this first: " }), f.first) : null,
    el("p", { textContent: f.why }),
    ...(f.gaps ?? []).map((g) => el("p", { class: "gap", textContent: g })), more, copyButton(f.prompt, "Copy the fix prompt"),
    f.replay && /^https:\/\/greenlit\.priberry\.com\//.test(f.replay) ? el("a", { href: f.replay, target: "_blank", rel: "noopener", textContent: "Watch how this leak happens" }) : null);
}
const list = (name, items) => (items.length ? el("details", {}, el("summary", { textContent: `${name} (${items.length})` }), el("ul", {}, ...items)) : null);
const line = (what, where, how) => el("li", {}, el("b", { textContent: what }), ` ${[where, how].filter(Boolean).join(". ")}`);

// The report on screen, and the second check's answer if it came first.
let current = null, before = null, checking = "", early;
const verdictClass = (r, roles) => `verdict ${blockers(r, roles).length ? "BLOCKED" : (roles === undefined || roles?.verdict === "NOT CHECKED" || roles?.findings?.length) && r.status === "CLEAR" ? "NOT" : r.status.split(" ")[0]}`;
function show(r) {
  const rank = { critical: 0, high: 1 };
  r.blocking.sort((a, b) => (rank[a.severity] ?? 2) - (rank[b.severity] ?? 2));
  const ran = r.status !== "NOT CHECKED";
  const parts = { top: el("div", { class: "print-top" }), head: el("div"), cards: el("div", {}, ...r.blocking.map(card)), roles: el("div", { class: "roles" }), rest: el("div", { class: "rest" }), pass: el("div") };
  current = { r, parts, roles: ran ? early : null, name: projectName(checking), label: `${checking} at ${new Date().toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}` };
  parts.roles.setAttribute("role", "status");
  fill();
  report.replaceChildren(...Object.values(parts), ...(ran ? [el("div", { class: "cta" }, el("h2", { textContent: "Your code changes every day" }), el("p", { textContent: "Your builder can bring a hole back with the next change. Priberry Cloud will run this check on every change in your GitHub project. It opens in 2027; the waitlist is open." }), el("a", { class: "go", href: "https://priberry.com/cloud/", target: "_blank", rel: "noopener", textContent: "Join the waitlist" }))] : []));
  report.hidden = false;
  report.focus({ preventScroll: true });
  report.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
}
function showRoles(roles) {
  clearTimeout(timer);
  if (!current) return void (early = roles); // shown as soon as the first report is
  if (current.roles !== undefined) return;
  current.roles = roles;
  // What is already on screen stays as it is: only the new parts are added.
  current.parts.cards.append(...(roles?.findings ?? []).filter((f) => f.blocks).map(card));
  fill(true);
}
function fill(added = false) {
  const { r, parts, roles } = current, n = blockers(r, roles).length, ran = r.status !== "NOT CHECKED";
  if (!added && roles) parts.cards.append(...roles.findings.filter((f) => f.blocks).map(card));
  parts.head.replaceChildren(...[
    el("h2", { class: verdictClass(r, roles) }, el("span"), titleOf(r, roles)),
    r.reason ? el("p", { textContent: r.reason }) : null,
    ran && !n ? el("p", { textContent: `${roles?.findings?.length ? "Nothing else we look for" : "None of the leaks we look for"} showed up in the ${r.files.toLocaleString("en")} files read. That isn't a promise that the app is safe: what wasn't checked is listed below.` }) : null,
    n > 1 ? el("p", { class: "how", textContent: "Worst first. Paste one prompt at a time into your builder, then check again." }) : null,
  ].filter(Boolean));
  parts.roles.replaceChildren(...(roles === null ? [] : [
    el("h3", { textContent: "Can users give themselves more rights?" }),
    el("p", { textContent: roles ? rolesLine(roles) : "Still checking. The rest of the report is ready." }),
    ...(roles ? [
      ...roles.findings.filter((f) => !f.blocks).map(card),
      list("Parts that couldn't be read", (roles.empty ? [] : roles.notChecked).map((x) => line(`${x.what}.`, x.where, x.how))),
      list("Places that could have a hole", roles.places.map((x) => line(`${x.what}.`, x.where, x.how))),
    ] : []),
  ].filter(Boolean)));
  parts.rest.replaceChildren(...[
    list("Worth a look, doesn't block", r.other.map((f) => el("li", {}, el("b", { textContent: f.title }), ` ${f.where ?? ""}. ${f.why ?? ""}`))),
    list("Ignored in your .launch-blockers-ignore file", [...(r.ignored ?? []), ...(roles?.ignored ?? [])].map((f) => el("li", { textContent: `${f.title}: ${f.reason}` }))),
    list("What wasn't checked", [...leftOut(r, roles).map((x) => el("li", {}, el("b", { textContent: `${x.what}: ` }), x.how)), ...(roles?.unseen ?? []).map((t) => el("li", { textContent: t }))]),
  ].filter(Boolean));
  if (!ran || roles === undefined) return;
  current.ready = true;
  const change = compare(before, current);
  if (change) parts.head.append(el("p", { class: "change", textContent: changeLine(change) }));
  parts.top.replaceChildren(...printTop(roles));
  const text = asText(r, roles, change);
  parts.pass.replaceChildren(el("div", { class: "fix pass-on" }, el("h3", { textContent: "Pass it on" }), el("p", { textContent: n ? "Copy the report, or save it as a PDF for a client. It says where the holes are, so send it only to people who work on the app." : "Copy the report, or save it as a PDF for a client." }),
    el("details", {}, el("summary", { textContent: "See the report as text" }), el("pre", { textContent: text })), copyButton(text, "Copy the report"), pdfButton()));
}

$("pick-zip").onclick = () => $("zip").click();
$("zip").onchange = (e) => { const f = e.target.files[0]; if (f) takeZip(f); e.target.value = ""; };
$("pick-folder").onclick = async () => {
  if (!window.showDirectoryPicker) return $("folder").click();
  let h;
  try { h = await window.showDirectoryPicker({ mode: "read" }); } catch { return; }
  take(h.name, async () => ({ files: await fromHandle(h) }));
};
$("folder").onchange = (e) => {
  const files = [...e.target.files].map((file) => ({ path: file.webkitRelativePath, file })).filter((f) => !f.path.split("/").some((p) => SKIP.has(p)));
  e.target.value = "";
  take(files[0]?.path.split("/")[0] ?? "the folder", async () => { if (files.length > MAX_FILES) throw tooMany(); return { files }; });
};
for (const ev of ["dragover", "dragleave", "drop"]) document.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.toggle("over", ev === "dragover"); });
document.addEventListener("drop", (e) => {
  const item = [...(e.dataTransfer?.items ?? [])].find((i) => i.kind === "file"), entry = item?.webkitGetAsEntry?.(), file = item?.getAsFile();
  if (entry?.isDirectory) take(entry.name, async () => ({ files: await fromEntry(entry) }));
  else if (file) takeZip(file);
});
