// Runs the page's script against a running control plane, with a document made
// of plain objects: it signs in, finds the asset infected, makes a plan with the
// page's button, types the plan's code and approves it. Exits non-zero, saying
// why, if any of that does not show.
import { readFileSync } from "node:fs";

const [base, token, script, mode] = process.argv.slice(2);

class Node {
  constructor() { this.children = []; this.listeners = {}; this.attributes = {}; this.parent = null; }
  // As a browser does, anything that is not a node is made text.
  append(...cs) { for (let c of cs) { if (!(c instanceof Node)) c = new Text(String(c)); c.parent = this; this.children.push(c); } }
  replaceChildren(...cs) { this.children = []; this.append(...cs); }
  addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
  async fire(t) { for (const f of this.listeners[t] || []) await f({ preventDefault() {} }); }
  get textContent() { return this.children.map((c) => c.textContent).join(""); }
  set textContent(v) { this.children = [new Text(String(v))]; }
  setAttribute(k, v) { this.attributes[k] = v; if (k === "type") this.type = v; }
  *walk() { yield this; for (const c of this.children) if (c.walk) yield* c.walk(); }
}
class Text extends Node {
  constructor(s) { super(); this.s = s; }
  get textContent() { return this.s; }
}
class Element extends Node {
  constructor(tag) { super(); this.tag = tag; this.hidden = false; this.value = ""; this.checked = false; this.className = ""; this.disabled = false; }
}
globalThis.Node = Node;
const ids = {};
for (const id of ["signin", "app", "signout", "signin-error", "signin-form", "token", "assets", "asset", "who"]) ids[id] = new Element("div");
const document = {
  activeElement: null,
  createElement: (t) => new Element(t),
  createTextNode: (s) => new Text(s),
  getElementById: (id) => ids[id],
  querySelector: (q) => {
    if (q !== "#asset input[type=text]") throw new Error("querySelector " + q);
    for (const n of ids.asset.walk()) if (n.tag === "input" && n.type === "text") return n;
    return null;
  },
  input: (placeholder) => [...ids.asset.walk()].find((n) => n.tag === "input" && n.attributes.placeholder === placeholder),
};
const store = {};
globalThis.document = document;
globalThis.sessionStorage = { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = v; }, removeItem: (k) => { delete store[k]; } };
const realFetch = fetch;
globalThis.fetch = (path, opts) => realFetch(base + path, opts);
globalThis.setInterval = () => 0;
globalThis.clearInterval = () => {};

const fail = (why) => { console.error(why + "\n--- the page shows:\n" + ids.asset.textContent.slice(0, 3000)); process.exit(1); };
const settle = () => new Promise((r) => setTimeout(r, 300));
const button = (label) => [...ids.asset.walk()].find((n) => n.tag === "button" && n.textContent === label);

new Function(readFileSync(script, "utf8"))();
await settle();
if (ids.signin.hidden) fail("no sign-in form with no token");
ids.token.value = token;
await ids["signin-form"].fire("submit");
await settle();
if (ids.app.hidden) fail("not signed in: " + ids["signin-error"].textContent);
const text = ids.asset.textContent;
if (/null|undefined|NaN|\[object/.test(text)) fail("a value shown as code would show it");
for (const want of ["docs", "infected", "incident open", "Timeline", "canary"]) if (!text.includes(want)) fail("no " + JSON.stringify(want));
if (mode === "dismiss") {
  // A false alarm: the dismissal card is there, and dismissing closes the incident.
  const dcode = (text.match(/Dismissal code ([a-z2-7]{8})/) || [])[1];
  if (!dcode) fail("no dismissal code");
  document.input("the dismissal code").value = dcode;
  document.input("why it is a false alarm").value = "a tool rewrote a canary";
  await button("Dismiss as a false alarm").fire("click");
  await settle();
  const after = ids.asset.textContent;
  if (/null|undefined|NaN|\[object/.test(after)) fail("a value shown as code would show it");
  if (!after.includes("incident dismissed") || button("Dismiss as a false alarm")) fail("the dismissal does not show");
  console.log("ok");
  process.exit(0);
}
const make = button("Plan a recovery") || button("Plan again");
if (!make) fail("no button to plan with");
await make.fire("click");
await settle();
const shown = ids.asset.textContent;
const code = (shown.match(/Approval code ([a-z2-7]{8})/) || [])[1];
if (!code) fail("no approval code");
for (const want of ["Recovery plan", "notes.txt", "File by file"]) if (!shown.includes(want)) fail("no " + JSON.stringify(want));
document.input("the code above").value = code;
await button("Approve").fire("click");
await settle();
if (/null|undefined|NaN|\[object/.test(ids.asset.textContent)) fail("a value shown as code would show it");
if (!ids.asset.textContent.includes("alice approved")) fail("the approval does not show");
if (!ids.asset.textContent.includes("Recovery ")) fail("the recovery does not show");
await button("Show the incident report").fire("click");
await settle();
if (!ids.asset.textContent.includes("# Incident report: docs")) fail("the report does not show");
console.log("ok");
