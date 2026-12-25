// Haven's page: the assets, an asset's timeline, its incident, a recovery plan
// and the decision on it, and the recovery. Everything the ledger holds is shown
// as text, never as markup: file names are the attacker's to choose.
"use strict";

const state = { token: sessionStorage.getItem("haven-token") || "", asset: "", plan: null, filter: "all", timer: 0 };

// el makes an element; strings among the children become text.
function el(tag, attrs, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "onclick" || k === "onsubmit" || k === "onchange") e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else if (v !== false && v !== null && v !== undefined) e.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}

async function call(method, path, body) {
  const r = await fetch(path, {
    method,
    headers: { "Authorization": "Bearer " + state.token, ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
  });
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) { signOut("That token is not an operator's."); throw new Error("signed out"); }
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

const enc = encodeURIComponent;
const when = (t) => t && !t.startsWith("0001") ? new Date(t).toLocaleString() : "";
const short = (h) => h ? h.slice(0, 12) : "";
const badge = (v) => v ? el("span", { class: "badge " + v }, v) : null;

function signOut(why) {
  sessionStorage.removeItem("haven-token");
  state.token = "";
  clearInterval(state.timer);
  document.getElementById("app").hidden = true;
  document.getElementById("signout").hidden = true;
  document.getElementById("signin").hidden = false;
  document.getElementById("signin-error").textContent = why || "";
}

async function signIn(token) {
  state.token = token;
  try {
    await loadAssets();
  } catch (e) {
    if (e.message !== "signed out") document.getElementById("signin-error").textContent = e.message;
    return;
  }
  sessionStorage.setItem("haven-token", token);
  document.getElementById("signin").hidden = true;
  document.getElementById("app").hidden = false;
  document.getElementById("signout").hidden = false;
  clearInterval(state.timer);
  state.timer = setInterval(refresh, 5000);
}

async function loadAssets() {
  const assets = await call("GET", "/v1/assets");
  const ul = document.getElementById("assets");
  ul.replaceChildren(...assets.map((a) => el("li", { class: a.name === state.asset ? "on" : "", onclick: () => pick(a.name) },
    el("span", {}, a.name),
    a.incident === "open" ? el("span", { class: "badge open" }, "incident") : badge(a.verdict))));
  if (!state.asset && assets.length) pick(assets[0].name);
}

async function pick(name) {
  state.asset = name;
  state.plan = null;
  try {
    await loadAssets();
    await showAsset();
  } catch (e) {
    if (e.message !== "signed out") console.warn(e);
  }
}

async function refresh() {
  if (!state.token) return;
  // Not while a person is typing a code: the page would be drawn again under them.
  const typing = document.querySelector("#asset input[type=text]");
  try {
    await loadAssets();
    if (state.asset && !(typing && (typing.value || document.activeElement === typing))) await showAsset();
  } catch (e) {
    if (e.message !== "signed out") console.warn(e);
  }
}

async function showAsset() {
  const name = state.asset;
  const [assets, tl, rec] = await Promise.all([
    call("GET", "/v1/assets"),
    call("GET", "/v1/assets/" + enc(name) + "/timeline?limit=300"),
    call("GET", "/v1/assets/" + enc(name) + "/recovery"),
  ]);
  const a = assets.find((x) => x.name === name);
  if (!a) return;
  let plan = state.plan;
  if (!plan) plan = await call("GET", "/v1/assets/" + enc(name) + "/plans/latest").catch(() => null);
  if (plan && plan.incident && plan.incident.status !== "open" && !rec.steps.length) plan = null;
  state.plan = plan;
  const dis = a.incident === "open" ? await call("GET", "/v1/assets/" + enc(name) + "/dismissal").catch(() => null) : null;
  const box = document.getElementById("asset");
  box.replaceChildren(...[
    el("div", { class: "head" }, el("h1", {}, a.name), badge(a.verdict), a.incident ? el("span", { class: "badge " + a.incident }, "incident " + a.incident) : null,
      el("span", { class: "muted mono" }, a.host + ":" + a.path)),
    el("p", { class: "muted" }, a.at ? "Newest snapshot " + short(a.snapshot) + ", taken " + when(a.at) + ", score " + a.score + "." : "No snapshot judged yet."),
    a.incident === "open" ? incidentCard(name, plan) : null,
    dis && !dis.dismissable ? dismissalCard(name, dis) : null,
    plan ? planCard(name, plan) : null,
    rec.steps.length ? recoveryCard(rec.steps) : null,
    a.incident ? reportCard(name) : null,
    el("div", { class: "card" }, el("h3", {}, "Timeline"), timeline(tl)),
  ].filter(Boolean));
}

function incidentCard(name, plan) {
  const make = el("button", { onclick: async () => {
    make.disabled = true;
    try { state.plan = await call("POST", "/v1/assets/" + enc(name) + "/plans"); await showAsset(); }
    catch (e) { err.textContent = e.message; make.disabled = false; }
  } }, plan ? "Plan again" : "Plan a recovery");
  const err = el("p", { class: "error" });
  return el("div", { class: "card" }, el("h3", {}, "Incident"),
    el("p", { class: "muted" }, "A plan restores nothing. It says what a recovery would restore, file by file, and waits for a person."),
    el("div", { class: "row" }, make), err);
}

// dismissalCard is for an incident that is a false alarm: it holds nothing back, and it
// takes the same approvals as a recovery.
function dismissalCard(name, d) {
  const code = el("input", { type: "text", placeholder: "the dismissal code", autocomplete: "off", spellcheck: "false", maxlength: "8" });
  const reason = el("input", { type: "text", placeholder: "why it is a false alarm", autocomplete: "off", maxlength: "500" });
  const teach = el("input", { type: "checkbox", id: "teach" });
  teach.checked = true;
  const err = el("p", { class: "error" });
  const go = el("button", { class: "danger", onclick: async () => {
    go.disabled = true;
    try {
      await call("POST", "/v1/assets/" + enc(name) + "/dismissal", { code: code.value, reason: reason.value, teach: teach.checked });
      await showAsset();
    } catch (e) { err.textContent = e.message; go.disabled = false; }
  } }, "Dismiss as a false alarm");
  return el("div", { class: "card" }, el("h3", {}, "A false alarm?"),
    el("p", { class: "muted" }, "Dismiss it only if you have looked at what fired. " + d.covers + " snapshots are held until " + when(d.hold_until) + " and are let go after that. " + d.approvals.length + " of " + d.needed + " approvals."),
    el("p", {}, "Dismissal code ", el("span", { class: "code" }, d.code)),
    d.approvals.length ? el("ul", {}, d.approvals.map((x) => el("li", {}, x.operator + ": " + x.reason))) : null,
    el("div", { class: "row" }, code, reason, el("label", { for: "teach" }, teach, " the baseline may learn that this is normal"), go), err);
}

function planCard(name, p) {
  const r = p.record;
  const actions = ["all", ...new Set(p.items.map((i) => i.action))];
  const rows = p.items.filter((i) => state.filter === "all" || i.action === state.filter);
  const filters = el("div", { class: "filters" }, actions.map((x) =>
    el("button", { class: x === state.filter ? "" : "quiet", onclick: () => { state.filter = x; showAsset(); } }, x)));
  const code = el("input", { type: "text", placeholder: "the code above", autocomplete: "off", spellcheck: "false", maxlength: "8" });
  const review = el("input", { type: "checkbox", id: "review" });
  const err = el("p", { class: "error" });
  const decide = (approve) => async () => {
    try {
      state.plan = await call("POST", "/v1/assets/" + enc(name) + "/plans/" + p.seq + "/decision", { code: code.value, approve, with_review: review.checked });
      await showAsset();
    } catch (e) { err.textContent = e.message; }
  };
  const approvals = p.decisions.filter((d) => d.approve).length;
  return el("div", { class: "card" },
    el("h3", {}, "Recovery plan " + p.seq),
    el("p", { class: "muted" }, "From the clean point " + short(r.base) + ", made " + when(p.at) + "."),
    el("div", { class: "stats" },
      stat(r.files, "files restored"), stat(r.later, "taken from after the clean point"), stat(r.restored, "put back"),
      stat(r.waiting_for_review, "waiting for review"), stat(r.differ, "differ from the newest snapshot")),
    p.decidable ? el("p", { class: "muted" }, "Cannot be decided on: " + p.decidable + ".") : el("div", {},
      el("p", {}, "Approval code ", el("span", { class: "code" }, p.code), el("span", { class: "muted" }, "  " + approvals + " of " + p.needed + " approvals")),
      el("div", { class: "row" }, code, el("label", { for: "review" }, review, " with the files waiting for review"),
        el("button", { onclick: decide(true) }, "Approve"), el("button", { class: "danger", onclick: decide(false) }, "Refuse")),
      err),
    p.decisions.length ? el("ul", {}, p.decisions.map((d) => el("li", {}, d.operator + (d.approve ? " approved" : " refused") + (d.with_review ? ", with review" : "")))) : null,
    el("h3", {}, "File by file"), filters,
    el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "File"), el("th", {}, "Action"), el("th", {}, "Why"))),
      el("tbody", {}, rows.slice(0, 500).map((i) => el("tr", {}, el("td", { class: "path" }, i.path), el("td", {}, i.action), el("td", {}, i.why))))),
    rows.length > 500 ? el("p", { class: "muted" }, (rows.length - 500) + " more not shown; the haven command lists them all.") : null);
}

// reportCard shows the incident report as it is written: Markdown, as text.
function reportCard(name) {
  const body = el("pre", { class: "report" });
  const show = el("button", { class: "quiet", onclick: async () => {
    const r = await fetch("/v1/assets/" + enc(name) + "/report", { headers: { "Authorization": "Bearer " + state.token }, cache: "no-store" });
    body.textContent = r.ok ? await r.text() : "The report could not be read: " + r.status;
  } }, "Show the incident report");
  return el("div", { class: "card" }, el("h3", {}, "Report"), el("div", { class: "row" }, show), body);
}

function stat(n, label) {
  return el("div", {}, el("b", {}, String(n || 0)), el("span", {}, label));
}

function recoveryCard(steps) {
  const last = steps[steps.length - 1];
  const order = ["approved", "verified", "cut-over"];
  const reached = steps.map((s) => s.step);
  return el("div", { class: "card" }, el("h3", {}, "Recovery " + last.id),
    el("div", { class: "steps" }, order.map((s) => el("span", { class: reached.includes(s) ? "done" : "" }, s)),
      reached.includes("failed") ? el("span", { class: "failed" }, "failed") : null),
    el("p", { class: "mono muted" }, "target " + last.target),
    el("p", { class: "mono muted" }, "old tree kept at " + last.old),
    last.why ? el("ul", {}, last.why.map((w) => el("li", {}, w))) : null);
}

function timeline(tl) {
  return el("ul", { class: "timeline" }, tl.events.map((e) => el("li", {},
    el("span", { class: "when" }, when(e.at)),
    el("span", { class: "kind" }, e.kind),
    el("div", {}, e.verdict ? badge(e.verdict) : null, " ", e.says, e.snapshot ? el("span", { class: "muted mono" }, "  " + short(e.snapshot)) : null,
      e.details && e.details.length ? el("ul", {}, e.details.map((d) => el("li", {}, d))) : null))),
    tl.more ? el("li", { class: "muted" }, "Older records are in the ledger.") : null);
}

document.getElementById("signin-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  signIn(document.getElementById("token").value.trim());
});
document.getElementById("signout").addEventListener("click", () => signOut(""));
if (state.token) signIn(state.token); else signOut("");
