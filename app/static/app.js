"use strict";
const $ = (id) => document.getElementById(id);
let user = null;
let demo = false;
let current = "";

// Text is always set with textContent, so stored data cannot inject HTML.
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key.startsWith("aria-") || key === "role") node.setAttribute(key, value);
    else node[key] = value;
  }
  node.append(...children);
  return node;
}

let toastTimer;
function say(text, error = false) {
  clearTimeout(toastTimer);
  $("toast").textContent = text;
  $("toast").className = error ? "error" : "";
  toastTimer = setTimeout(() => { $("toast").textContent = ""; }, 5000);
}

async function api(path, options = {}) {
  const response = await fetch("/api" + path, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && user) showWelcome();
    throw new Error(typeof data.detail === "string" ? data.detail : "Something went wrong. Try again.");
  }
  return data;
}

const json = (method, body) => ({
  method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
});

function button(label, action, className = "") {
  return el("button", { textContent: label, className, type: "button", onclick: async (event) => {
    const node = event.currentTarget;
    node.disabled = true;
    try { await action(); } catch (error) { say(error.message, true); }
    node.disabled = false;
  } });
}

function ask(title, text, yes) {
  $("confirm-title").textContent = title;
  $("confirm-text").textContent = text;
  $("confirm-yes").textContent = yes;
  $("confirm").returnValue = "no";
  $("confirm").showModal();
  return new Promise((resolve) => {
    $("confirm").onclose = () => resolve($("confirm").returnValue === "yes");
  });
}

// Shared pieces
const head = (title, text, ...actions) => el("div", { className: "head" },
  el("div", {}, el("h1", { textContent: title }), el("p", { textContent: text })),
  el("div", { className: "row" }, ...actions));

function table(headings, rows, empty = "Nothing here yet.") {
  if (!rows.length) return el("div", { className: "card empty", textContent: empty });
  return el("div", { className: "scroll" }, el("table", {},
    el("thead", {}, el("tr", {}, ...headings.map((h) => el("th", { textContent: h })))),
    el("tbody", {}, ...rows.map((cells) => el("tr", {}, ...cells.map((c) =>
      c instanceof Node ? el("td", {}, c) : el("td", { textContent: c ?? "-" })))))));
}

const badge = (text, kind = "") => el("span", { className: `badge ${kind}`, textContent: text });
const LEVEL = { HIGH: ["▲ High", "bad"], MEDIUM: ["◆ Medium", "warn"], LOW: ["● Low", "ok"] };
const PLACE = { customers: "Customer table", support_notes: "Support notes", legacy_export: "Old export" };
const place = (name) => PLACE[name] || name;
const words = (text) => text.charAt(0) + text.slice(1).toLowerCase().replaceAll("_", " ");
const day = (iso) => new Date(iso).toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" });

function bar(label, value, max, shown, tip) {
  const fill = el("i");
  fill.style.width = `${max ? (100 * value) / max : 0}%`;
  const row = el("div", { className: "barrow", tabIndex: 0, "aria-label": `${label}: ${shown}. ${tip}` },
    el("div", {}, el("span", { textContent: label }), el("b", { textContent: shown })),
    el("div", { className: "track" }, fill));
  const show = (x, y) => {
    $("tip").textContent = tip;
    $("tip").hidden = false;
    $("tip").style.left = `${Math.min(x + 12, innerWidth - 270)}px`;
    $("tip").style.top = `${y + 16}px`;
  };
  row.onpointermove = (e) => show(e.clientX, e.clientY);
  row.onfocus = () => { const box = row.getBoundingClientRect(); show(box.left, box.top + 24); };
  row.onpointerleave = row.onblur = () => { $("tip").hidden = true; };
  return row;
}

// Views
async function overview() {
  const d = await api("/overview");
  const tile = (label, value, note) => el("div", { className: "card tile" },
    el("span", { className: "muted", textContent: label }), el("b", { textContent: value }), note);
  const worst = Math.max(...d.risk_by_place.map((p) => p.score), 0);
  const actions = demo ? [button("Reset demo data", async () => {
    if (!await ask("Reset demo data?", "This restores the original customers and clears the audit log, for every visitor.", "Reset")) return;
    await api("/demo/reset", { method: "POST" });
    await open("Overview");
    say("Demo data restored.");
  })] : [];
  return [head("Overview", "Where personal data is exposed, and what needs attention.", ...actions),
    el("div", { className: "tiles" },
      tile("Total risk score", d.risk_total, el("span", { className: "muted small", textContent: "Lower is better" })),
      tile("High risks", d.levels.HIGH, d.levels.HIGH ? badge("▲ Fix now", "bad") : badge("✓ None", "ok")),
      tile("Open requests", d.open_requests, d.overdue_requests ? badge(`▲ ${d.overdue_requests} overdue`, "bad") : badge("✓ On time", "ok")),
      tile("Audit entries", d.audit.entries_checked, d.audit.valid ? badge("✓ Chain intact", "ok") : badge("▲ Tampering found", "bad"))),
    el("div", { className: "two" },
      el("section", { className: "card" }, el("h2", { textContent: "Risk score by location" }),
        el("p", { textContent: "Sum of impact x likelihood for each place data is stored." }),
        el("div", { className: "bars" }, ...d.risk_by_place.map((p) => bar(place(p.place), p.score, worst, String(p.score),
          `${Math.round((100 * p.score) / d.risk_total)}% of the total risk score`)))),
      el("section", { className: "card" }, el("h2", { textContent: "Consent by purpose" }),
        el("p", { textContent: `Share of ${d.customers} active customers.` }),
        el("div", { className: "bars" }, ...["service", "analytics"].map((p) => bar(words(p.toUpperCase()), d.consents[p] || 0,
          d.customers, `${d.customers ? Math.round((100 * (d.consents[p] || 0)) / d.customers) : 0}%`,
          `${d.consents[p] || 0} of ${d.customers} customers agreed`))))),
    el("section", { className: "card" }, el("h2", { textContent: "Recent activity" }),
      el("ul", { className: "log" }, ...d.recent.map((r) => el("li", {},
        el("span", { textContent: `${words(r.action)}${r.target ? ": " + r.target.replace(":", " ") : ""}` }),
        el("span", { className: "muted nowrap", textContent: `${r.actor}, ${new Date(r.ts).toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" })}` })))))];
}

const PURPOSE = { SUPPORT: "service", ANALYST: "analytics", PRIVACY_OFFICER: "compliance" };

async function customers() {
  const data = await api("/customers?purpose=" + PURPOSE[user.role]);
  const officer = user.role === "PRIVACY_OFFICER";
  const value = (v) => (v === "[hidden]" ? el("span", { className: "hiddenval", textContent: "Hidden" }) : v);
  const rows = data.customers.map((c) => {
    const cells = [String(c.id), ...["name", "email", "phone", "city", "aadhaar", "pan"].map((f) => value(c[f]))];
    if (!officer) return cells;
    if (c.erased) return [...cells, "-", "-", badge("Erased")];
    for (const purpose of ["service", "analytics"]) {
      const granted = c.consents[purpose];
      const toggle = button("", async () => {
        await api(`/customers/${c.id}/consent`, json("PUT", { purpose, granted: !granted }));
        await open("Customers");
        say(`${words(purpose.toUpperCase())} consent ${granted ? "withdrawn" : "granted"} for customer ${c.id}.`);
      }, "switch");
      toggle.setAttribute("role", "switch");
      toggle.setAttribute("aria-checked", granted);
      toggle.setAttribute("aria-label", `${purpose} consent for customer ${c.id}`);
      cells.push(toggle);
    }
    cells.push(button("Erase", async () => {
      if (!await ask(`Erase customer ${c.id}?`, "This permanently removes their personal data, including copies in notes and exports.", "Erase data")) return;
      const result = await api(`/customers/${c.id}/personal-data`, { method: "DELETE" });
      await open("Customers");
      say(`Customer ${c.id} erased, with ${result.copies_deleted} copies.`);
    }));
    return cells;
  });
  const heads = ["ID", "Name", "Email", "Phone", "City", "Aadhaar", "PAN"];
  if (officer) heads.push("Service", "Analytics", "Data");
  const note = officer ? "You see masked identifiers. Switches control consent for each purpose."
    : `Purpose: ${data.purpose}. ${data.withheld} customers are left out because they have not consented or were erased.`;
  return [head("Customers", note), table(heads, rows, "No customers have consented to this purpose.")];
}

async function requests() {
  const { requests: list } = await api("/requests");
  const officer = user.role === "PRIVACY_OFFICER";
  const rows = list.map((r) => {
    const status = r.overdue ? badge("▲ Overdue", "bad") : r.status === "OPEN" ? badge("◆ Open", "warn")
      : r.status === "COMPLETED" ? badge("✓ Completed", "ok") : badge("Closed");
    const cells = [String(r.id), `Customer ${r.customer_id}`, r.type === "ACCESS" ? "See my data" : "Erase my data",
      el("span", { className: "nowrap", textContent: day(r.due_at) }), status];
    if (officer) cells.push(r.status !== "OPEN" ? "-" : button(r.type === "ACCESS" ? "Create summary" : "Erase data", async () => {
      if (r.type === "ERASURE" && !await ask(`Erase customer ${r.customer_id}?`,
        "This completes the request. It permanently removes their personal data and every copy.", "Erase data")) return;
      const result = await api(`/requests/${r.id}/complete`, { method: "POST" });
      await open("Requests");
      if (result.summary) $("view").append(summaryCard(result.summary));
      say(`Request ${r.id} completed.`);
    }));
    return cells;
  });
  const customer = el("input", { type: "number", min: 1, required: true, placeholder: "Customer ID", "aria-label": "Customer ID" });
  const kind = el("select", { "aria-label": "Request type" }, new Option("See my data", "ACCESS"), new Option("Erase my data", "ERASURE"));
  const form = el("form", { className: "row", onsubmit: async (event) => {
    event.preventDefault();
    try {
      await api("/requests", json("POST", { customer_id: Number(customer.value), type: kind.value }));
      await open("Requests");
      say("Request logged. It is due in 30 days.");
    } catch (error) { say(error.message, true); }
  } }, customer, kind, el("button", { className: "primary", textContent: "Log request" }));
  return [head("Customer requests", officer ? "Answer requests to see or erase personal data."
    : "Log a request here. The privacy officer completes it.", form),
  table(["ID", "From", "Request", "Due", "Status", ...(officer ? ["Action"] : [])], rows)];
}

function summaryCard(s) {
  const file = new Blob([JSON.stringify(s, null, 2)], { type: "application/json" });
  const rows = [...Object.entries(s.personal_data).map(([k, v]) => [k === "pan" ? "PAN" : words(k.toUpperCase()), v ?? "Not held"]),
    ...s.consents.map((c) => [`${words(c.purpose.toUpperCase())} consent`, c.granted ? "Yes" : "No"]),
    ["Support notes", s.copies.support_notes], ["Old export rows", s.copies.legacy_export]];
  return el("section", { className: "card" }, el("div", { className: "head" },
    el("h2", { textContent: `Data held on customer ${s.customer_id}` }), button("Download JSON", () => {
      const link = el("a", { href: URL.createObjectURL(file), download: `customer-${s.customer_id}-summary.json` });
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    })), el("dl", {}, ...rows.flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", { textContent: v })])));
}

const FIX = {
  redact: ["Redact notes", "Redact all support notes?", "Detected personal data in every note is replaced with a label. This cannot be undone.", "Redact"],
  delete: ["Delete copy", "Delete the old export?", "All rows in the old export are deleted. The customer table is not affected.", "Delete"],
};

function findings(list, title) {
  const rows = list.map((f) => {
    let action = "";
    if (f.action) {
      const [label, heading, text, yes] = FIX[f.action];
      action = button(label, async () => {
        if (!await ask(heading, text, yes)) return;
        const result = await api("/remediate", json("POST", { source: f.source }));
        await open("Risk scan");
        say(`Fixed ${result.rows_changed} rows in ${place(f.source).toLowerCase()}.`);
      });
    }
    return [badge(...LEVEL[f.level]), action || el("span", { className: "muted small", textContent: "Manual" }), el("span", { className: "nowrap" }, place(f.source), el("br"),
      el("span", { className: "muted small", textContent: f.column })), f.type, String(f.rows),
    el("span", { className: "nowrap", textContent: f.sample }), el("span", { className: "nowrap", textContent: `${f.impact} x ${f.likelihood} = ${f.score}` }),
    el("span", {}, f.fix, el("br"), el("span", { className: "muted small", textContent: f.iso27001 }))];
  });
  return [el("h2", { textContent: `${title}: ${list.length} ${list.length === 1 ? "finding" : "findings"}` }),
    table(["Risk", "Action", "Where", "Data", "Rows", "Masked sample", "Score", "Suggested fix"], rows, "No personal data found.")];
}

async function scan() {
  const data = await api("/scan");
  const results = el("div", { className: "stack" });
  const show = (list, title) => results.replaceChildren(...findings(list, title));
  show(data.findings, "Database");
  const file = el("input", { type: "file", accept: ".csv,text/csv", hidden: true, onchange: async () => {
    const chosen = file.files[0];
    file.value = "";
    if (!chosen) return;
    try {
      show((await api("/scan/csv", { method: "POST", body: chosen })).findings, chosen.name);
      say("File scanned in memory. It was not stored.");
    } catch (error) { say(error.message, true); }
  } });
  return [head("Risk scan", "Every place personal data was found, highest risk first. Each fix names its ISO 27001 control.",
    button("Scan a CSV", () => file.click()), button("Rescan database", () => open("Risk scan"), "primary"), file), results];
}

async function auditLog() {
  const { integrity, entries } = await api("/audit");
  return [head("Audit log", "Each entry is linked to the one before it, so edits are detected.",
    integrity.valid ? badge(`✓ Chain intact, ${integrity.entries_checked} checked`, "ok")
      : badge(`▲ Tampering found at entry ${integrity.first_bad_id}`, "bad")),
  table(["ID", "Time", "User", "Action", "Target", "Detail", "Hash"], entries.map((e) =>
    [String(e.id), el("span", { className: "nowrap", textContent: new Date(e.ts).toLocaleString("en-IN") }), e.actor,
      words(e.action), e.target || "-", e.detail || "-", e.hash.slice(0, 10)]))];
}

const VIEWS = { "Overview": overview, "Risk scan": scan, "Customers": customers, "Requests": requests, "Audit log": auditLog };
const TABS = { PRIVACY_OFFICER: Object.keys(VIEWS), SUPPORT: ["Customers", "Requests"], ANALYST: ["Customers"] };

async function open(name) {
  current = name;
  $("tip").hidden = true;
  for (const tab of $("tabs").children) {
    if (tab.textContent === name) tab.setAttribute("aria-current", "page");
    else tab.removeAttribute("aria-current");
  }
  const nodes = await VIEWS[name]();
  if (current === name && user) $("view").replaceChildren(...nodes);
}

function showWelcome() {
  user = null;
  $("toast").textContent = "";
  $("view").replaceChildren();
  $("app").hidden = true;
  $("welcome").hidden = false;
}

async function start(me) {
  user = me;
  $("login-error").textContent = "";
  $("welcome").hidden = true;
  $("app").hidden = false;
  $("who").textContent = words(user.role);
  $("tabs").replaceChildren(...TABS[user.role].map((n) => button(n, () => open(n))));
  await open(TABS[user.role][0]).catch((error) => say(error.message, true));
}

const ROLES = [
  ["officer", "Privacy officer", "Scan for leaks, fix them, handle requests, read the audit log"],
  ["support", "Support agent", "See masked contact details and log customer requests"],
  ["analyst", "Data analyst", "See cities only, for customers who agreed to analytics"],
];

async function logIn(path, body) {
  try { await start(await api(path, json("POST", body))); }
  catch (error) { $("login-error").textContent = error.message; }
}

$("roles").append(...ROLES.map(([username, title, text]) => {
  const node = button("", () => logIn("/demo-login", { username }), "role");
  node.append(el("strong", { textContent: title }), el("span", { textContent: text }));
  return node;
}));

$("login").onsubmit = async (event) => {
  event.preventDefault();
  const form = event.target;
  await logIn("/login", Object.fromEntries(new FormData(form)));
  if (user) form.reset();
};

$("logout").onclick = async () => {
  await api("/logout", { method: "POST" }).catch(() => {});
  showWelcome();
};

(async () => {
  demo = (await api("/config").catch(() => ({}))).demo === true;
  $("demo").hidden = !demo;
  $("password").open = !demo;
  await api("/me").then(start, showWelcome);
})();
