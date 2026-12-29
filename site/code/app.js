// The page: takes the ZIP or folder, hands it to the worker, shows the report. Everything from the project is put on
// the page as text, never as HTML.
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

// Loaded with the page, so the check works with the internet off. It is replaced only if it breaks.
let worker = start();
function start() {
  const w = new Worker("/code/worker.js?v=dd975ec8bb", { type: "module" });
  w.onmessage = ({ data }) => finish(data);
  w.onerror = () => {
    w.terminate();
    worker = null;
    if (busy) finish({ error: "The check stopped unexpectedly. You can run it on your computer instead: npx launch-blockers check" });
  };
  return w;
}
function finish({ error, report: r }) {
  setBusy(false);
  say(error ?? "", Boolean(error));
  if (r) show(r);
}
function check(job, name) {
  say(`Checking ${name}…`);
  report.hidden = true;
  report.replaceChildren();
  worker ??= start();
  worker.postMessage(job);
}
async function take(name, get) {
  if (busy) return;
  setBusy(true);
  say(`Reading ${name}…`);
  try {
    const job = await get();
    if (job.files && !job.files.length) throw new Error("No files were found in there.");
    check(job, name);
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
// The result as plain text, to hand to a teammate or a client.
function asText(r, title) {
  const out = [`${title}`, `Checked ${new Date().toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" })} with Launch Blockers (greenlit.priberry.com/code), ${r.files.toLocaleString("en")} files read.`];
  r.blocking.forEach((f, i) => out.push("", `${i + 1}. ${f.title}`, `   ${LEVEL[f.severity] ?? ""} · ${f.where}`, ...(f.first ? [`   Do this first: ${f.first}`] : []), `   ${f.why}`, `   Fix prompt: ${f.prompt}`));
  if (r.other.length) out.push("", "Worth a look, doesn't block:", ...r.other.map((f) => `- ${f.title}${f.where ? ` (${f.where})` : ""}`));
  if (r.ignored?.length) out.push("", "Ignored in the project's .launch-blockers-ignore file:", ...r.ignored.map((f) => `- ${f.title}: ${f.reason}`));
  if (r.notChecked.length) out.push("", "What wasn't checked:", ...r.notChecked.map((x) => `- ${x.what}: ${x.how}`));
  return out.join("\n");
}
const LEVEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
function show(r) {
  const rank = { critical: 0, high: 1 };
  r.blocking.sort((a, b) => (rank[a.severity] ?? 2) - (rank[b.severity] ?? 2));
  const n = r.blocking.length, kids = [];
  const title = { BLOCKED: `${n} thing${n === 1 ? "" : "s"} to fix before you launch`, CLEAR: "Nothing here blocks a launch", "NOT CHECKED": "This project couldn't be checked" }[r.status];
  kids.push(el("h2", { class: `verdict ${r.status.split(" ")[0]}` }, el("span"), title));
  if (r.reason) kids.push(el("p", { textContent: r.reason }));
  if (r.status === "CLEAR") kids.push(el("p", { textContent: `None of the leaks we look for showed up in the ${r.files.toLocaleString("en")} files read. That isn't a promise that the app is safe: what wasn't checked is listed below.` }));
  if (n > 1) kids.push(el("p", { textContent: "Worst first. Paste one prompt at a time into your builder, then check again." }));
  for (const f of r.blocking) {
    const more = el("details", {}, el("summary", { textContent: "See the prompt" }), el("pre", { textContent: f.prompt }));
    kids.push(el("div", { class: "fix" },
      el("h3", { textContent: f.title }),
      el("p", { class: "where", textContent: `${LEVEL[f.severity] ?? ""} · ${f.where}` }),
      f.first ? el("p", {}, el("b", { textContent: "Do this first: " }), f.first) : null,
      el("p", { textContent: f.why }), more, copyButton(f.prompt, "Copy the fix prompt"),
      f.replay && /^https:\/\/greenlit\.priberry\.com\//.test(f.replay) ? el("a", { href: f.replay, target: "_blank", rel: "noopener", textContent: "Watch how this leak happens" }) : null));
  }
  const list = (name, items) => items.length && kids.push(el("details", {}, el("summary", { textContent: `${name} (${items.length})` }), el("ul", {}, ...items)));
  list("Worth a look, doesn't block", r.other.map((f) => el("li", {}, el("b", { textContent: f.title }), ` ${f.where ?? ""}. ${f.why ?? ""}`)));
  list("Ignored in your .launch-blockers-ignore file", (r.ignored ?? []).map((f) => el("li", { textContent: `${f.title}: ${f.reason}` })));
  list("What wasn't checked", r.notChecked.map((x) => el("li", {}, el("b", { textContent: `${x.what}: ` }), x.how)));
  if (r.status !== "NOT CHECKED") {
    const text = asText(r, title);
    kids.push(el("div", { class: "fix pass-on" }, el("h3", { textContent: "Pass it on" }), el("p", { textContent: n ? "Copy the whole report for a teammate or client. It says where the holes are, so send it only to people who work on the app." : "Copy the whole report for a teammate or client." }),
      el("details", {}, el("summary", { textContent: "See the report as text" }), el("pre", { textContent: text })), copyButton(text, "Copy the report")));
    kids.push(el("div", { class: "cta" }, el("h2", { textContent: "Your code changes every day" }), el("p", { textContent: "Your builder can bring a hole back with the next change. Priberry Cloud will run this check on every change in your GitHub project. It opens in 2027; the waitlist is open." }), el("a", { class: "go", href: "https://priberry.com/cloud/", target: "_blank", rel: "noopener", textContent: "Join the waitlist" })));
  }
  report.replaceChildren(...kids);
  report.hidden = false;
  report.focus({ preventScroll: true });
  report.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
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
