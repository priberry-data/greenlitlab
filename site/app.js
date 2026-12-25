// The web check: send the address to /api/check and show the grade, the reasons and the fix prompts.
// Everything from the server is put on the page as text, never as HTML.
(() => {
  const f = document.getElementById("f");
  const input = document.getElementById("u");
  const go = document.getElementById("go");
  const out = document.getElementById("out");

  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  };

  // Progress and errors appear right under the box, where the person is already looking. Below the hero they'd be off screen.
  const status = document.getElementById("status");
  const say = (text, kind = "") => {
    status.textContent = text || "";
    status.className = `status ${kind}`;
    status.hidden = !text;
  };

  // Two numbers the server can't work out alone: whether this browser checked the same app before (a fix being
  // re-checked, or someone coming back on a later day), and whether the visitor is one of us testing.
  // Only those two flags are sent; the list of apps stays in this browser.
  const SEEN = "greenlit:seen";
  const store = {
    get: (k, d) => {
      try {
        return JSON.parse(localStorage.getItem(k) || "null") ?? d;
      } catch {
        return d;
      }
    },
    set: (k, v) => {
      try {
        localStorage.setItem(k, JSON.stringify(v));
      } catch {}
    },
  };
  if (new URLSearchParams(location.search).get("internal") === "1") store.set("greenlit:internal", true);
  const internal = store.get("greenlit:internal", false) === true;
  const visit = (url) => {
    let host;
    try {
      host = new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`).hostname.toLowerCase().replace(/^www\./, "");
    } catch {
      return null;
    }
    const today = new Date().toISOString().slice(0, 10);
    const seen = store.get(SEEN, {});
    const last = typeof seen[host] === "string" ? seen[host] : null;
    seen[host] = today;
    // The 50 most recent apps are plenty; older ones fall off.
    const keep = Object.entries(seen).sort((a, b) => (a[1] < b[1] ? 1 : -1)).slice(0, 50);
    store.set(SEEN, Object.fromEntries(keep));
    return last ? (last < today ? "later" : "same") : null;
  };

  // The same wording as allPrompts() in src/grade.mjs, so the web and the CLI give the same combined prompt.
  // test/prompts.test.mjs checks the two stay identical. The last step brings the person back to check again.
  const allPrompts = (list, host) =>
    [`My app has ${list.length} problem${list.length > 1 ? "s" : ""} to fix. Work through them in this order, one at a time. After each one, tell me what you changed before moving on. Don't change anything unrelated.`, ...list.map((f, i) => `${i + 1}. ${f.title}.\n${f.prompt}`), `When every fix is live, check again at https://greenlit.priberry.com/?url=${host} and tell me the new grade.`].join("\n\n");

  // A visitor sent from one of Priberry's studies (a link with from=study-<name> and the app's address) sees one
  // plain line above the result. It says where they came from, never that their app is fine.
  const studyLine = (search) => {
    const q = new URLSearchParams(search);
    const from = q.get("from") || "";
    if (!/^study-[a-z0-9-]{1,60}$/.test(from) || !q.get("url")) return null;
    return from === "study-lovable-leaks" ? "From the study: 1 in 5 public Lovable apps leaked. Here's what this check found on yours." : "You came from a Priberry study. Here's what this check found on your app.";
  };
  // Read once: the first check rewrites the address bar to ?url=… and drops from=.
  const fromStudy = studyLine(location.search);

  const copyButton = (text, label = "Copy") => {
    const b = el("button", "copy", label);
    b.type = "button";
    b.addEventListener("click", async () => {
      // The clipboard API needs focus and permission; the old way works almost everywhere else.
      let ok = false;
      try {
        await navigator.clipboard.writeText(text);
        ok = true;
      } catch {
        const t = document.createElement("textarea");
        t.value = text;
        t.setAttribute("readonly", "");
        t.style.position = "fixed";
        t.style.opacity = "0";
        document.body.append(t);
        t.select();
        try {
          ok = document.execCommand("copy");
        } catch {}
        t.remove();
      }
      b.textContent = ok ? "Copied" : "Select the text to copy";
      setTimeout(() => (b.textContent = label), 1800);
    });
    return b;
  };

  // How old a saved result is, in words.
  const ago = (iso) => {
    const min = Math.round((Date.now() - Date.parse(iso)) / 60000);
    return !iso || Number.isNaN(min) ? "a few minutes ago" : min < 1 ? "just now" : `${min} minute${min === 1 ? "" : "s"} ago`;
  };

  // The database check, for the app's owner, right here. The owner adds a tag made from a key only this browser keeps;
  // Greenlit sees it on the live page, then runs the database checks in short rounds and shows the full result.
  // Off until the owner can prove control of the database itself (the server refuses too); see functions/api/owner.js.
  const OWNER_WEB = false;
  const ownerPanel = (r, host) => {
    const wrap = el("div", "owner");
    if (!OWNER_WEB) {
      wrap.append(el("p", "next", "Your app? Check which of its data strangers can read. Run this on your computer: it uses only the public key your app already ships, and counts what anyone can see without reading the data."), el("pre", "cmd", `npx greenlitlab ${host} --mine`));
      return wrap;
    }
    const store = `greenlit:owner:${host}`;
    let memo = null;
    // Kept so a re-check after a fix needs no new tag. Private windows may refuse storage: then it lasts this visit only.
    const load = () => {
      try {
        return JSON.parse(localStorage.getItem(store) || "null") || memo;
      } catch {
        return memo;
      }
    };
    const keep = (v) => {
      memo = v;
      try {
        localStorage.setItem(store, JSON.stringify(v));
      } catch {}
    };
    const post = async (body) => {
      try {
        const res = await fetch("/api/owner", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
        return { ok: res.ok, data: await res.json().catch(() => ({ error: "Something went wrong. Try again in a minute." })) };
      } catch {
        return { ok: false, data: { error: "Couldn't reach Greenlit. Check your connection and try again." } };
      }
    };
    const msg = el("p", "note");
    const go2 = el("button", "copy", "I've published it, check my database");
    go2.type = "button";
    const fail = (text) => {
      msg.className = "err-line";
      msg.textContent = text;
      go2.disabled = false;
    };
    go2.addEventListener("click", async () => {
      const saved = load();
      if (!saved?.key) return fail("Start again to get your tag.");
      go2.disabled = true;
      msg.className = "note";
      msg.textContent = "Looking for your tag on the live app…";
      const v = await post({ url: r.url, step: "verify", key: saved.key });
      if (!v.ok) return fail(v.data.error);
      const job = v.data.job;
      msg.textContent = v.data.database ? "Your tag is there. Checking your database…" : "Your tag is there. No database address was found in the code Greenlit read, so it's checking for exposed files only…";
      for (let i = 0; i < 45; i++) {
        const n = await post({ step: "next", job });
        if (!n.ok) return fail(n.data.error);
        if (n.data.done) return render(n.data.result);
        if (v.data.database) msg.textContent = `Your tag is there. Checking your database (step ${Math.min(n.data.step + 1, n.data.of)} of ${n.data.of})…`;
      }
      fail("The database check took too long. Try again in a few minutes.");
    });
    const showTag = (tag) => {
      const prompt = `Add this exact tag inside the <head> of my app's main HTML page (index.html, or the root layout), then publish the app:\n${tag}`;
      const box = el("div", "r-prompt");
      const bar = el("div", "r-prompt-bar");
      bar.append(el("span", null, `Step 1 · paste into ${r.pasteInto}, then publish your app`), copyButton(prompt));
      box.append(bar, el("pre", null, prompt));
      wrap.replaceChildren(el("p", null, "The tag proves the app is yours. It's made from a key that only this browser keeps, so nobody else can use your tag. Visitors never see it, and you can take it off afterwards."), box, go2, msg);
    };
    const start = el("button", "copy", "Check my database here");
    start.type = "button";
    start.addEventListener("click", async () => {
      const saved = load();
      if (saved?.key && saved.tag) return showTag(saved.tag);
      start.disabled = true;
      const { ok, data } = await post({ url: r.url, step: "start" });
      start.disabled = false;
      if (!ok) return wrap.replaceChildren(el("p", "err-line", data.error), start);
      keep({ key: data.key, tag: data.tag });
      showTag(data.tag);
    });
    wrap.append(el("p", "next", r.owner ? "Fixed something? Check your database again once the fix is live. Your tag still works." : "Your app? Check which of its data strangers can read, right here. Add one tag to your app; Greenlit then counts what anyone can see, and never reads the data itself."), start, el("p", "small", `Or on your computer: npx greenlitlab ${host} --mine`));
    return wrap;
  };

  function render(r) {
    const card = el("div", "card");
    out.replaceChildren(card);
    if (fromStudy) out.prepend(el("p", "note from-study", fromStudy));
    const host = (() => {
      try {
        return new URL(r.url).host;
      } catch {
        return r.url;
      }
    })();
    const head = el("div", "r-head");
    const text = el("div");
    text.append(el("p", "r-verdict", r.verdict), el("p", "r-meta", `${host}${r.builder ? ` · built with ${r.builder}` : ""}${r.score == null ? "" : ` · ${r.score}/100`} · ${r.scripts} script${r.scripts === 1 ? "" : "s"} read${r.cached ? ` · checked ${ago(r.checkedAt)}` : ""}`));
    head.append(el("span", `grade ${r.grade === "?" ? "g-none" : `g-${r.grade}`}`, r.grade), text);
    card.append(head);
    if (!r.findings.length) card.append(el("p", "ok", "Nothing found that a stranger could use against you."));

    // What this check couldn't see comes first: a good grade means little until you've read it.
    for (const x of r.findings.filter((x) => x.severity === "info")) {
      const box = el("div", "unseen");
      box.append(el("h3", null, x.title), el("p", null, x.why));
      if (x.id === "db:skipped") box.append(ownerPanel(r, host));
      else if (x.fix) box.append(el("p", "next", x.fix));
      if (x.checkPrompt) {
        const p = el("div", "r-prompt");
        const bar = el("div", "r-prompt-bar");
        bar.append(el("span", null, `No terminal? Paste into ${r.pasteInto} to have it check`), copyButton(x.checkPrompt));
        p.append(bar, el("pre", null, x.checkPrompt));
        box.append(p);
      }
      card.append(box);
    }

    const fixes = r.findings.filter((x) => x.prompt);
    if (fixes.length > 1) {
      const all = el("div", "all-fixes");
      all.append(el("span", null, `${fixes.length} fixes. Paste them one at a time, or all at once:`), copyButton(allPrompts(fixes, host), "Copy all fixes"));
      card.append(all);
    }
    let n = 0;
    for (const x of r.findings.filter((x) => x.severity !== "info")) {
      const box = el("div", "finding");
      const h = el("h3");
      h.append(el("i", `dot ${x.severity}`), document.createTextNode(x.title), el("span", "sev", x.severity));
      box.append(h, el("p", null, x.why));
      if (x.first) box.append(el("p", "first", `Do this yourself first: ${x.first}`));
      if (x.prompt) {
        n++;
        const p = el("div", "r-prompt");
        const bar = el("div", "r-prompt-bar");
        bar.append(el("span", null, `Fix ${n} · paste into ${r.pasteInto}`), copyButton(x.prompt));
        p.append(bar, el("pre", null, x.prompt));
        box.append(p);
      } else if (x.fix) box.append(el("p", "next", x.fix));
      card.append(box);
    }
    // After an owner's check, the same panel checks again once a fix is live, with the tag already in place.
    if (r.owner) {
      const box = el("div", "unseen");
      box.append(el("h3", null, "Checked as the app's owner, database included"), ownerPanel(r, host));
      card.append(box);
    }
    const red = r.findings.some((x) => x.severity === "critical" || x.severity === "high");
    if (n) card.append(el("p", "note", `${red ? "Fix the red items first, one prompt at a time. " : ""}When a fix is live, check again here. A new result is ready after two minutes.`));

    // A dated public report, for an owner who wants to show the result. The app must carry the owner's tag first.
    if (r.grade !== "?") {
      const share = el("div", "share");
      const start = el("button", "copy", "Publish a dated report");
      start.type = "button";
      const post = async (step) => {
        try {
          const res = await fetch("/api/report", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: r.url, step }) });
          return { ok: res.ok, data: await res.json().catch(() => ({ error: "Something went wrong. Try again in a minute." })) };
        } catch {
          return { ok: false, data: { error: "Couldn't reach Greenlit. Check your connection and try again." } };
        }
      };
      start.addEventListener("click", async () => {
        start.disabled = true;
        const { ok, data } = await post("start");
        if (!ok) {
          start.disabled = false;
          return share.replaceChildren(el("p", "err-line", data.error), start);
        }
        const prompt = `Add this exact tag inside the <head> of my app's main HTML page (index.html, or the root layout), then publish the app:\n${data.tag}`;
        const box = el("div", "r-prompt");
        const bar = el("div", "r-prompt-bar");
        bar.append(el("span", null, `Step 1 · paste into ${r.pasteInto}, then publish your app`), copyButton(prompt));
        box.append(bar, el("pre", null, prompt));
        const go2 = el("button", "copy", "Step 2 · I've published it, check now");
        go2.type = "button";
        const msg = el("p", "note");
        go2.addEventListener("click", async () => {
          go2.disabled = true;
          msg.textContent = "Checking your live app for the tag…";
          const done = await post("publish");
          go2.disabled = false;
          if (!done.ok || done.data.removed) return (msg.textContent = done.data.error || done.data.message);
          const link = el("a", null, `${location.origin}${done.data.report}`);
          link.href = done.data.report;
          const embed = `<a href="${location.origin}${done.data.report}"><img src="${location.origin}${done.data.badge}" alt="Greenlit report" height="22"></a>`;
          const p = el("p", "note", "Published. Your report: ");
          p.append(link);
          const b2 = el("div", "r-prompt");
          const bar2 = el("div", "r-prompt-bar");
          bar2.append(el("span", null, "A badge for your site. It shows the date and expires after 30 days."), copyButton(embed));
          b2.append(bar2, el("pre", null, embed));
          share.replaceChildren(p, b2);
        });
        share.replaceChildren(el("p", null, "The tag proves the app is yours, and turns public reports on. Visitors never see it. While it is on your app, anyone can refresh the report, so it always shows the latest result, good or bad. Take the tag off and check again to remove the report."), box, go2, msg);
      });
      share.append(el("p", null, "Want to show this result? Turn on a public, dated report page and a badge for your own app. Free. It shows the date and counts for 30 days."), start);
      card.append(share);
    }

    // Weekly re-checks don't exist yet. This counts how many people want them; an email is optional, kept only to
    // tell that person the day they open. No price here: a price next to a free result reads as a paywall, and people leave.
    const w = el("div", "watch");
    w.append(el("p", null, "Your builder rewrites code with every prompt, so a fix can quietly break later. Want Greenlit to re-check this app every week and tell you the moment something opens up? Coming soon."));
    const row = el("div", "watch-row");
    const mail = el("input");
    mail.type = "email";
    mail.autocomplete = "email";
    mail.maxLength = 254;
    mail.placeholder = "you@example.com (optional)";
    mail.setAttribute("aria-label", "Your email, to hear the day weekly re-checks open (optional)");
    const b = el("button", null, "Tell me when it opens");
    b.type = "button";
    const send = async () => {
      const email = mail.value.trim();
      if (email && !mail.checkValidity()) {
        mail.focus();
        return mail.reportValidity();
      }
      b.disabled = true;
      let saved = false;
      try {
        const res = await fetch("/api/watch", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ host, email: email || undefined, internal: internal || undefined }) });
        saved = email ? (await res.json().catch(() => ({}))).saved === true : false;
      } catch {}
      const p = el("p");
      if (saved) p.textContent = `Thank you. We'll email ${email} once, on the day weekly re-checks open. Nothing else.`;
      else {
        p.append(document.createTextNode(email ? "Thank you. We couldn't save your email just now, so write to " : "Thank you, noted. Weekly re-checks aren't open yet. To hear the day they open, leave your email above or write to "));
        const a = el("a", null, "hello@priberry.com");
        a.href = `mailto:hello@priberry.com?subject=${encodeURIComponent("Greenlit early access")}&body=${encodeURIComponent(`App: ${host}\n`)}`;
        p.append(a, document.createTextNode("."));
      }
      if (saved || email) w.replaceChildren(p);
      else {
        b.disabled = false;
        w.replaceChildren(w.firstChild, row, p);
      }
    };
    b.addEventListener("click", send);
    mail.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        send();
      }
    });
    row.append(mail, b);
    w.append(row);
    card.append(w);
    const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
    out.scrollIntoView({ behavior: calm ? "auto" : "smooth", block: "start" });
  }

  // What no check can see. The answers stay in this browser and never change the grade.
  let questions = null;
  let run = 0;
  async function ask(pasteInto) {
    const mine = ++run;
    try {
      questions = questions || (await (await fetch("/api/questions")).json());
    } catch {
      return;
    }
    // A newer check started while the questions were loading.
    if (mine !== run || !out.querySelector(".card")) return;
    const card = el("div", "card asks");
    card.append(el("h2", null, "Seven things only you know"), el("p", "asks-lede", "No check can see these, so Greenlit asks. Your answers stay in your browser and don't change the grade above."));
    const tally = el("p", "note");
    const state = {};
    const count = () => {
      const done = Object.values(state);
      tally.textContent = done.length ? `${done.filter(Boolean).length} of ${questions.length} in place${done.length < questions.length ? `, ${questions.length - done.length} not answered` : ""}.` : "";
    };
    for (const [i, q] of questions.entries()) {
      const box = el("div", "finding");
      const id = `q-${q.id}`;
      const label = el("label", null, `${i + 1}. ${q.ask}`);
      label.htmlFor = id;
      const pick = document.createElement("select");
      pick.id = id;
      pick.append(new Option("Choose an answer…", ""));
      for (const o of q.options) pick.append(new Option(o.label, o.key));
      const answer = el("div");
      pick.addEventListener("change", () => {
        const o = q.options.find((o) => o.key === pick.value);
        answer.replaceChildren();
        if (!o) delete state[q.id];
        else {
          state[q.id] = o.ok;
          if (o.ok) answer.append(el("p", "ok", "In place."));
          else {
            answer.append(el("p", "first", o.note));
            const p = el("div", "r-prompt");
            const bar = el("div", "r-prompt-bar");
            bar.append(el("span", null, `Paste into ${pasteInto}`), copyButton(o.prompt));
            p.append(bar, el("pre", null, o.prompt));
            answer.append(p);
          }
        }
        count();
      });
      box.append(label, pick, answer);
      card.append(box);
    }
    card.append(tally);
    out.append(card);
  }

  async function check(url) {
    run++;
    go.disabled = true;
    go.textContent = "Checking…";
    out.replaceChildren();
    say(`Looking at ${url} the way a stranger would…`, "wait");
    const slow = setTimeout(() => say("Still reading. Bigger apps can take up to a minute.", "wait"), 8000);
    const stop = new AbortController();
    const limit = setTimeout(() => stop.abort(), 60000);
    const fail = (text) => {
      say(text, "err");
      input.focus({ preventScroll: true });
      // The whole message must be on screen, even on a short laptop window or above a phone keyboard.
      status.scrollIntoView({ block: "nearest" });
    };
    const again = visit(url) || undefined;
    try {
      const res = await fetch("/api/check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url, again, internal: internal || undefined }), signal: stop.signal });
      const data = await res.json().catch(() => null);
      if (!data) fail(`The check couldn't finish this time. Try again, or run it on your computer: npx greenlitlab ${url}`);
      else if (!res.ok || data.error) fail(data.error || "Something went wrong. Try again in a minute.");
      else {
        say("");
        render(data);
        ask(data.pasteInto);
      }
    } catch (e) {
      fail(e.name === "AbortError" ? `That took too long. Try again, or run it on your computer: npx greenlitlab ${url}` : "Couldn't reach Greenlit. Check your connection and try again.");
    } finally {
      clearTimeout(slow);
      clearTimeout(limit);
      go.disabled = false;
      go.textContent = "Run check";
    }
  }

  f.addEventListener("submit", (e) => {
    e.preventDefault();
    const url = input.value.trim();
    if (!url) {
      say("Enter your app's address first, like myapp.lovable.app.", "err");
      status.scrollIntoView({ block: "nearest" });
      return input.focus({ preventScroll: true });
    }
    history.replaceState(null, "", `?url=${encodeURIComponent(url)}`);
    check(url);
  });

  // A link like /?url=myapp.lovable.app fills the box; the visitor still presses the button.
  const pre = new URLSearchParams(location.search).get("url");
  if (pre) input.value = pre.slice(0, 300);
})();
