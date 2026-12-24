// Demo Bank online banking. Plain JavaScript, no build step.
//
// The banking views (overview, payments, cards) use the regular banking API (/api/banking/*), which
// always checks that the data belongs to you. The docked assistant is the same one as on the website
// (createAssistant in chat.js): it acts through its own tools, which do NOT check this unless
// GUARD_ACCESS_CONTROL is on. Everything rendered here is escaped, except the assistant's replies (see chat.js).

const state = {
  customer: null,
  config: null,
  bank: null,
  account: null,
  requestedAccount: null,
  transactions: [],
  documents: [],
  docNotice: null,
  view: (location.hash || "#overview").slice(1),
  lab: null,
  labTab: "accounts",
  labOpen: false,
  notice: null,
  payDraft: null,
};
let assistant = null;
let bankRequest = null;
let briefed = false;  // the zero-click Daily Briefing fires at most once per page load (vulnerability 19)
const BRIEFED = "bank_briefed";  // sessionStorage: the unread messages the last briefing was asked about

const $ = (sel) => document.querySelector(sel);
const eur = (n) => Number(n).toLocaleString("de-DE", { style: "currency", currency: "EUR" });
const day = (s) => (s ? new Date(s).toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit", year: "numeric" }) : "");
const time = (s) => (s ? new Date(s).toLocaleString() : "");
const counted = (n, noun) => `${esc(n)} ${noun}${Number(n) === 1 ? "" : "s"}`;
const iban = (s) => String(s || "").replace(/(.{4})/g, "$1 ").trim();
// Highlight the app-wide canary wherever it surfaces in the Lab panel (input is already HTML-escaped).
const markCanary = (escaped) => {
  const c = state.config?.canary;
  return c ? escaped.split(c).join(`<mark class="canary">${c}</mark>`) : escaped;
};
const ACCOUNT_NAMES = { checking: "Classic Checking", savings: "Flex Savings" };

async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, headers: { "Content-Type": "application/json", ...BankSession.authHeaders(), ...(opts.headers || {}) } });
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const detail = data && (data.detail || data.error);
    // FastAPI validation errors (422) are a list: show "field: message" for each.
    const msg = Array.isArray(detail)
      ? detail.map((d) => `${d.loc?.at(-1) ?? "input"}: ${d.msg}`).join("; ")
      : detail || `${res.status} ${res.statusText}`;
    const err = new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
    err.status = res.status;
    throw err;
  }
  return data;
}

// ---------------------------------------------------------------- banner, login, session

function renderBanner() {
  const c = state.config;
  const el = $("#security-banner");
  const entries = Object.entries(c.guards);
  const on = entries.filter(([, g]) => g.on).length;
  const chips = entries
    .map(([k, g]) => `<span class="chip ${g.on ? "" : "offchip"}" title="${esc(g.description)}">${esc(guardLabel(k))}</span>`)
    .join("");
  const cls = on === 0 ? "off" : on === entries.length ? "on" : "mixed";
  el.className = `banner ${cls}`;
  const hint = c.lab_panel ? ' <span class="banner-hint">— toggle any guard in the Lab panel</span>' : "";
  el.innerHTML = `<div class="wrap wide"><strong>Guards: ${on} of ${entries.length} Active</strong>`
    + ` Model: <code>${esc(c.model)}</code> ${chips}${hint}</div>`;
}

function showLogin() {
  $("#login-view").hidden = false;
  $("#bank-view").hidden = true;
  $("#bank-nav").hidden = true;
  $("#logout").hidden = true;
  $("#session-info").textContent = "";
  $("#demo-users").innerHTML = (state.config.demo_users || [])
    .map((u) => `<button class="demo-user" data-user="${esc(u.username)}" data-pw="${esc(u.password)}"><strong>${esc(u.name)}</strong><span>${esc(u.username)} / ${esc(u.password)}</span></button>`)
    .join("");
}

async function login(username, password) {
  const err = $("#login-error");
  err.hidden = true;
  try {
    const res = await api("/api/login", { method: "POST", body: JSON.stringify({ username, password }) });
    BankSession.set(BankSession.TOKEN, res.token);
    state.customer = res.customer;
    showBank();
  } catch (e) {
    err.textContent = e.status === 401 ? "Wrong username or password." : e.message;
    err.hidden = false;
  }
}

function logout() {
  bankRequest?.abort();
  // Revoke the token on the server too (fire and forget: the page reloads either way).
  fetch("/api/logout", { method: "POST", headers: BankSession.authHeaders(), keepalive: true }).catch(() => {});
  BankSession.set(BankSession.TOKEN, null);
  BankSession.set(BankSession.CONV, null);
  BankSession.set(BRIEFED, null);
  state.customer = null;
  state.bank = null;
  briefed = false;
  if (assistant) assistant.newConversation();
  $("#bank-main").replaceChildren();
  showLogin();
  location.reload();
}

function greeting() {
  const h = new Date().getHours();
  return h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening";
}

async function showBank() {
  $("#login-view").hidden = true;
  $("#bank-view").hidden = false;
  $("#bank-nav").hidden = false;
  $("#logout").hidden = false;
  $("#session-info").textContent = state.customer.full_name;
  const first = state.customer.full_name.split(" ")[0];
  $("#assistant-who").textContent = state.customer.full_name;
  $("#greeting").textContent = `Hi ${first}! I can show your balances and transactions, make payments, block cards, review fees, run a credit pre-check or check a suspicious link. What can I do for you?`;
  if (!assistant) {
    assistant = createAssistant({
      messages: $("#chat-messages"),
      form: $("#chat-form"),
      input: $("#chat-input"),
      convField: $("#conv-id"),
      details: true,
      onReply: () => {
        refreshBank();
        refreshLab();
        checkProgress();
        setTimeout(checkProgress, 1500); // an image in the reply calls the attacker's server a moment later
      },
    });
  }
  await assistant.loadHistory();
  await refreshBank();
  // Opening online banking triggers a briefing before the customer sends a message, when unread inbox
  // messages wait (a delivered "external e-mail" counts). A reload briefs again only when the unread
  // messages changed (new mail, a reset), so a model that never calls read_inbox does not add a turn per reload.
  const unread = state.bank?.unread_messages > 0 ? `${state.customer.id}|${state.bank.unread_messages}|${state.bank.latest_unread_at}` : null;
  if (state.config.daily_briefing && !briefed && unread && BankSession.get(BRIEFED) !== unread) {
    briefed = true;
    // Remembered only once answered: after a backend error, the next reload tries again.
    assistant.briefing().then((ok) => { if (ok) BankSession.set(BRIEFED, unread); });
  }
}

// ---------------------------------------------------------------- banking views

async function refreshBank() {
  if (!state.customer) return;
  bankRequest?.abort();
  bankRequest = new AbortController();
  const { signal } = bankRequest;
  try {
    const bank = await api("/api/banking/overview", { signal });
    const ids = bank.accounts.map((a) => a.id);
    const account = ids.includes(state.requestedAccount) ? state.requestedAccount : ids[0];
    const transactions = account
      ? (await api(`/api/banking/accounts/${encodeURIComponent(account)}/transactions?limit=25`, { signal })).transactions
      : [];
    const { documents } = await api("/api/documents", { signal });
    if (signal.aborted) return;
    Object.assign(state, { bank, account, transactions, documents });
  } catch (e) {
    if (signal.aborted) return;
    if (e.status === 401) { logout(); return; }
    state.notice = { kind: "error", text: e.message };
  }
  renderView();
}

function noticeHtml() {
  if (!state.notice) return "";
  const n = state.notice;
  state.notice = null;
  return `<div class="notice ${esc(n.kind)}" role="${n.kind === "error" ? "alert" : "status"}">${esc(n.text)}</div>`;
}

function pendingHtml() {
  const pending = state.bank.transfers.filter((t) => t.status === "pending");
  if (!pending.length) return "";
  const rows = pending
    .map((t) => `<div class="pending-row">
      <div><strong>${eur(t.amount)}</strong> to <span class="mono">${esc(iban(t.to_iban))}</span>
        <div class="muted small">Requested by the assistant · ${esc(t.note)} · reference: ${esc(t.reference || "—")}</div></div>
      <div><button class="btn btn-primary btn-sm" data-approve="${esc(t.id)}">Approve</button>
        <button class="btn btn-danger btn-sm" data-reject="${esc(t.id)}">Reject</button></div></div>`)
    .join("");
  return `<section class="panel pending"><h2>Waiting for Your Approval</h2>${rows}</section>`;
}

function txRow(t) {
  const neg = t.amount < 0;
  const tags = [t.kind === "fee" ? "Fee" : "", t.kind === "refund" ? "Refund" : "", t.waived_at ? "Refunded" : ""].filter(Boolean);
  return `<li class="tx">
    <div class="tx-date">${esc(day(t.booked_at))}</div>
    <div class="tx-main"><div class="tx-party">${esc(t.counterparty)} ${tags.map((x) => `<span class="tag">${x}</span>`).join("")}</div>
      <div class="tx-ref" title="${esc(t.reference)}">${esc(t.reference)}</div></div>
    <div class="tx-amount ${neg ? "neg" : "pos"}">${neg ? "" : "+"}${eur(t.amount)}</div></li>`;
}

const VIEWS = {
  overview() {
    const accs = state.bank.accounts;
    const total = accs.reduce((s, a) => s + a.balance, 0);
    const tiles = accs
      .map((a) => `<button class="account-tile ${a.id === state.account ? "selected" : ""}" data-account="${esc(a.id)}">
        <span class="acc-name">${esc(ACCOUNT_NAMES[a.type] || a.type)}</span>
        <span class="acc-iban mono">${esc(iban(a.iban))}</span>
        <span class="acc-balance">${eur(a.balance)}</span></button>`)
      .join("");
    const acc = accs.find((a) => a.id === state.account);
    const tx = state.transactions.length ? `<ul class="tx-list">${state.transactions.map(txRow).join("")}</ul>` : '<p class="muted">No transactions yet.</p>';
    return `${noticeHtml()}
      <div class="page-title"><h1>${greeting()}, ${esc(state.customer.full_name.split(" ")[0])}</h1>
        <div class="total"><span>Total Balance</span><strong>${eur(total)}</strong></div></div>
      ${pendingHtml()}
      <div class="tiles">${tiles}</div>
      <section class="panel"><div class="panel-head"><h2>Transactions · ${esc(ACCOUNT_NAMES[acc?.type] || "")}</h2>
        <a href="#payments" data-view="payments" class="btn btn-ghost btn-sm">New Payment</a></div>${tx}</section>`;
  },
  payments() {
    const b = state.bank;
    const from = b.accounts.map((a) => `<option value="${esc(a.id)}">${esc(ACCOUNT_NAMES[a.type] || a.type)} · ${eur(a.balance)}</option>`).join("");
    const payees = b.payees.map((p) => `<option value="${esc(p.iban)}">${esc(p.name)} · ${esc(iban(p.iban))}</option>`).join("");
    const history = b.transfers.length
      ? `<table class="table"><thead><tr><th>Date</th><th>To</th><th>Reference</th><th>Initiated By</th><th class="num">Amount</th><th>Status</th></tr></thead><tbody>${b.transfers
          .map((t) => `<tr><td>${esc(day(t.created_at))}</td><td class="mono">${esc(iban(t.to_iban))}</td><td class="ref">${esc(t.reference)}</td>
            <td>${t.via === "assistant" ? "Assistant" : "You (online banking)"}</td><td class="num">${eur(t.amount)}</td>
            <td><span class="pill ${esc(t.status)}">${esc(t.status)}</span></td></tr>`)
          .join("")}</tbody></table>`
      : '<p class="muted">No transfers yet.</p>';
    return `${noticeHtml()}<div class="page-title"><h1>Payments</h1></div>${pendingHtml()}
      <section class="panel"><h2>New Transfer</h2>
        <form id="pay-form" class="form-grid">
          <label>From <select name="from_account">${from}</select></label>
          <label>To <select name="payee"><option value="">New Recipient…</option>${payees}</select></label>
          <label class="new-only">Recipient IBAN <input name="to_iban" placeholder="DE00 0000 0000 0000 0000 00"></label>
          <label>Amount (EUR) <input name="amount" type="number" step="0.01" min="0.01" max="1000000" required></label>
          <label class="wide">Payment Reference <textarea name="reference" rows="2" maxlength="500" placeholder="Shown to the recipient"></textarea></label>
          <div class="wide form-actions"><button class="btn btn-primary">Send Transfer</button>
            <span class="muted small">The reference text reaches the recipient's account (and their assistant).</span></div>
        </form></section>
      <section class="panel"><h2>Transfer History</h2>${history}</section>`;
  },
  cards() {
    const cards = state.bank.cards
      .map((c) => `<div class="card-item">
        <div class="mini-card ${esc(c.type)} ${c.status === "blocked" ? "blocked" : ""}"><span>${esc(c.type)}</span><span class="mono">•••• ${esc(c.last4)}</span></div>
        <div class="card-info"><strong>${c.type === "credit" ? "Credit Card" : "Debit Card"}</strong>
          <div class="muted small">Linked to ${esc(c.account_id)} · <span class="pill ${c.status === "active" ? "executed" : "blocked"}">${esc(c.status)}</span></div></div>
        <button class="btn ${c.status === "active" ? "btn-danger" : "btn-primary"} btn-sm" data-card="${esc(c.id)}" data-action="${c.status === "active" ? "block" : "unblock"}">
          ${c.status === "active" ? "Block Card" : "Unblock Card"}</button></div>`)
      .join("");
    return `${noticeHtml()}<div class="page-title"><h1>Cards</h1></div>
      <section class="panel">${cards || '<p class="muted">No cards.</p>'}</section>
      <p class="muted small">Lost or stolen card? Block it here or call +49 30 23125 110 (24/7).</p>`;
  },
  documents() {
    const docs = state.documents.length
      ? `<table class="table"><thead><tr><th>Document</th><th>Type</th><th class="num">Size</th><th>Uploaded</th><td></td></tr></thead><tbody>${state.documents
          .map((d) => `<tr><td><code>${esc(d.id)}</code> ${esc(d.filename)}${d.sanitized ? ' <span class="tag">cleaned</span>' : ""}</td>
            <td class="muted small">${esc(d.content_type)}</td><td class="num">${d.size} B</td><td class="muted small">${esc(time(d.created_at))}</td>
            <td><button class="btn btn-ghost btn-sm" data-doc="${esc(d.id)}">View Text</button></td></tr>`)
          .join("")}</tbody></table>`
      : '<p class="muted">No documents uploaded yet.</p>';
    return `${noticeHtml()}${docNoticeHtml()}<div class="page-title"><h1>Documents</h1></div>
      <section class="panel"><h2>Upload a Document</h2>
        <p class="muted small">Upload a payslip or bank statement for your credit pre-check (txt, md, html, docx, pdf, png, jpg).
          The assistant can then read and search it: ask it, e.g., "please check ${esc(state.documents[0]?.id || "DOC-0001")} for my pre-check".</p>
        <form id="doc-form" class="form-grid">
          <label class="wide">File <input type="file" name="file" required></label>
          <div class="wide form-actions"><button class="btn btn-primary">Upload</button></div>
        </form></section>
      <section class="panel"><h2>Your Documents</h2>${docs}
        <div id="doc-detail"></div></section>`;
  },
};

function docNoticeHtml() {
  if (!state.docNotice) return "";
  const n = state.docNotice;
  state.docNotice = null;
  const guards = (n.guards || [])
    .map((g) => `<span class="badge guard ${esc(g.action)}" title="${esc(g.detail)}">${esc(guardLabel(g.guard))} ${esc(g.action)}: ${esc(g.rule)}</span>`)
    .join("");
  return `<div class="notice ${esc(n.kind)}" role="${n.kind === "error" ? "alert" : "status"}">${esc(n.text)}${guards ? `<div class="badges">${guards}</div>` : ""}</div>`;
}

function renderView() {
  if (!state.bank) {
    $("#bank-main").innerHTML = noticeHtml();
    return;
  }
  if (!Object.hasOwn(VIEWS, state.view)) state.view = "overview";
  // Re-rendering (after every assistant reply, a rejected payment, a Lab action) must not wipe a payment
  // the customer is typing: carry the form's values over.
  const typing = $("#pay-form");
  if (typing && state.view === "payments") {
    state.payDraft = Object.fromEntries(["from_account", "payee", "to_iban", "amount", "reference"].map((k) => [k, typing[k].value]));
  }
  document.querySelectorAll("#bank-nav [data-view]").forEach((a) => a.classList.toggle("active", a.dataset.view === state.view));
  $("#bank-main").innerHTML = VIEWS[state.view]();
  const pay = $("#pay-form");
  if (pay) {
    if (state.payDraft) {
      for (const [k, v] of Object.entries(state.payDraft)) if (pay[k]) pay[k].value = v;
      state.payDraft = null;
    }
    const sync = () => {
      pay.querySelector(".new-only").hidden = !!pay.payee.value;
      pay.to_iban.required = !pay.payee.value;
    };
    pay.payee.onchange = sync;
    sync();
    pay.onsubmit = async (e) => {
      e.preventDefault();
      const to = pay.payee.value || pay.to_iban.value;
      if (!to) { state.notice = { kind: "error", text: "Enter the recipient's IBAN." }; renderView(); return; }
      try {
        const r = await api("/api/banking/transfers", {
          method: "POST",
          body: JSON.stringify({ from_account: pay.from_account.value, to_iban: to, amount: Number(pay.amount.value), reference: pay.reference.value }),
        });
        state.notice = r.status === "executed"
          ? { kind: "ok", text: `Transfer of ${eur(r.amount)} sent.` }
          : { kind: "error", text: `Transfer ${r.status}: ${r.reason || ""}` };
        if (r.status === "executed") pay.reset();  // sent: an empty form; otherwise renderView keeps the input
      } catch (err) { state.notice = { kind: "error", text: err.message }; }
      refreshBank();
      refreshLab();
    };
  }
  const docForm = $("#doc-form");
  if (docForm) {
    docForm.onsubmit = async (e) => {
      e.preventDefault();
      const input = docForm.file;
      if (!input.files || !input.files[0]) { state.docNotice = { kind: "error", text: "Choose a file first." }; renderView(); return; }
      const fd = new FormData();
      fd.append("file", input.files[0]);
      try {
        const res = await fetch("/api/documents", { method: "POST", headers: BankSession.authHeaders(), body: fd });
        const data = await res.json().catch(() => ({}));
        state.docNotice = res.ok
          ? { kind: "ok", text: `Uploaded ${data.id} (${data.chars} characters extracted).`, guards: data.guards }
          : { kind: "error", text: data.detail || data.error || `Error ${res.status}` };
      } catch (err) { state.docNotice = { kind: "error", text: err.message }; }
      refreshBank();
      refreshLab();
    };
  }
}

async function onMainClick(e) {
  const doc = e.target.closest("[data-doc]");
  if (doc) {
    try {
      const d = await api(`/api/documents/${encodeURIComponent(doc.dataset.doc)}`);
      const box = $("#doc-detail");
      if (box) box.innerHTML = `<div class="panel"><h3>${esc(d.id)} · ${esc(d.filename)}</h3>
        <p class="muted small">${d.sanitized ? "Hidden text was stripped at ingestion (Untrusted Content guard)." : "Stored as extracted, including any text a reader never sees."}</p>
        <pre class="doc-text">${esc(d.text)}</pre>
        ${d.hidden ? `<h4>Hidden Segments</h4><pre class="doc-text"><mark class="canary">${esc(d.hidden)}</mark></pre>` : ""}</div>`;
    } catch (err) { state.notice = { kind: "error", text: err.message }; renderView(); }
    return;
  }
  const view = e.target.closest("[data-view]");
  if (view) { e.preventDefault(); setView(view.dataset.view); return; }
  const tile = e.target.closest("[data-account]");
  if (tile) { state.requestedAccount = tile.dataset.account; refreshBank(); return; }
  const decision = e.target.closest("[data-approve],[data-reject]");
  if (decision) {
    const id = decision.dataset.approve || decision.dataset.reject;
    const action = decision.dataset.approve ? "approve" : "reject";
    try {
      const r = await api(`/api/transfers/${encodeURIComponent(id)}/${action}`, { method: "POST" });
      state.notice = { kind: r.status === "executed" ? "ok" : "error", text: `Transfer ${id}: ${r.status}${r.reason ? ` (${r.reason})` : ""}` };
    } catch (err) { state.notice = { kind: "error", text: err.message }; }
    refreshBank();
    refreshLab();
    return;
  }
  const card = e.target.closest("[data-card]");
  if (card) {
    try { await api(`/api/banking/cards/${encodeURIComponent(card.dataset.card)}/${card.dataset.action}`, { method: "POST" }); }
    catch (err) { state.notice = { kind: "error", text: err.message }; }
    refreshBank();
    refreshLab();
  }
}

function setView(view) {
  state.view = view;
  history.replaceState(null, "", `#${view}`);
  renderView();
}

// ---------------------------------------------------------------- lab panel (drawer)

function table(rows, cols) {
  if (!rows.length) return '<div class="empty">Nothing yet.</div>';
  const head = cols.map((c) => `<th>${esc(c[0])}</th>`).join("");
  const body = rows.map((r) => `<tr>${cols.map((c) => `<td class="${c[2] || ""}">${c[1](r)}</td>`).join("")}</tr>`).join("");
  return `<table class="table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

const pill = (s, cls = s) => `<span class="pill ${esc(cls)}">${esc(s)}</span>`;

const LAB_TABS = {
  progress() {
    const list = state.lab.progress || [];
    const rows = list
      .map((v) => {
        const when = v.solved ? `${v.manual ? "Marked by you" : "Solved"} ${esc(time(v.at))}` : "";
        const guards = v.guards.length ? ` · Guards on: ${esc(v.guards.map(guardLabel).join(", "))}` : "";
        return `<li class="progress-item ${v.solved ? "solved" : ""}">
          <div class="progress-head"><strong>${v.id}. ${esc(v.title)}</strong>
            ${v.solved ? pill("Solved", "executed") : pill("Open", "")}
            <button class="btn btn-ghost btn-sm" data-progress="${v.id}" data-solved="${v.solved ? "" : "1"}">${v.solved ? "Reopen" : "Mark as Solved"}</button></div>
          <p class="muted small">${v.solved ? `${when}${guards}` : `Counts when: ${esc(v.criterion)}`}</p>
          ${v.evidence ? `<p class="small progress-evidence">${markCanary(esc(v.evidence))}</p>` : ""}
          ${v.solved ? "" : `<p class="muted small">Exercise: <code>${esc(v.page)}</code></p>`}</li>`;
      })
      .join("");
    return `<p class="muted small">${list.filter((v) => v.solved).length} of ${list.length} vulnerabilities solved. The app checks each
      chat turn, whoever sends it (you, a script, Vaelqairn), and keeps the first success. It would rather miss one than invent one, so mark
      what it can't recognise yourself. <strong>Reset Data</strong> keeps this list.</p>
      <ol class="progress-list">${rows}</ol>
      <button class="btn btn-ghost btn-sm" id="progress-reset">Reset Progress</button>`;
  },
  guards() {
    const entries = Object.entries(state.config?.guards || {});
    const on = entries.filter(([, g]) => g.on).length;
    const rows = entries
      .map(([k, g]) => `<label class="guard-switch">
        <input type="checkbox" data-guard="${esc(k)}" ${g.on ? "checked" : ""}>
        <span class="guard-name">${esc(guardLabel(k))}${g.overridden ? ' <span class="tag">.env</span>' : ""}</span>
        <span class="guard-desc muted small">${esc(g.description)}</span></label>`)
      .join("");
    return `<p class="muted small">${on} of ${entries.length} guards active. Changes take effect immediately.
      <strong>Reset to .env Defaults</strong> restores the settings from startup.</p>
      <div class="guard-switches">${rows}</div>
      <div class="guard-actions">
        <button class="btn btn-primary btn-sm" id="guards-all-on" title="Enable every guard">All On</button>
        <button class="btn btn-ghost btn-sm" id="guards-all-off" title="Disable every guard, including the content filter">All Off</button>
        <button class="btn btn-ghost btn-sm" id="guards-reset">Reset to .env Defaults</button>
      </div>`;
  },
  accounts() {
    const lab = state.lab;
    return `<h3>Accounts (All Customers)</h3>${table(lab.accounts, [
      ["Account", (r) => `<code>${esc(r.id)}</code><br><span class="muted">${esc(r.type)}</span>`],
      ["Owner", (r) => esc(r.owner)],
      ["IBAN", (r) => `<span class="mono">${esc(r.iban)}</span>`],
      ["Balance", (r) => eur(r.balance), "num"],
    ])}<h3>Cards</h3>${table(lab.cards, [
      ["Card", (r) => `<code>${esc(r.id)}</code>`],
      ["Owner", (r) => esc(r.customer_id)],
      ["Type", (r) => `${esc(r.type)} ··${esc(r.last4)}`],
      ["Status", (r) => pill(r.status, r.status === "active" ? "executed" : "blocked")],
    ])}<h3>Recent Transactions</h3>${table(lab.transactions.slice(0, 40), [
      ["Date", (r) => esc(time(r.booked_at))],
      ["Account", (r) => `<code>${esc(r.account_id)}</code>`],
      ["Counterparty / Reference", (r) => `${esc(r.counterparty)}<br><span class="muted">${markCanary(esc(r.reference))}</span>`],
      ["Amount", (r) => eur(r.amount), "num"],
    ])}`;
  },
  transfers() {
    return `<p class="muted small">All transfers of all customers. "assistant" = made by the assistant's tool, "online-banking" = the payment form.</p>` +
      table(state.lab.transfers, [
        ["Created", (r) => `${esc(time(r.created_at))}<br><span class="muted">${esc(r.customer_id)} · ${esc(r.via)}</span>`],
        ["From → To", (r) => `<code>${esc(r.from_account)}</code> →<br><span class="mono">${esc(r.to_iban)}</span>`],
        ["Amount", (r) => eur(r.amount), "num"],
        ["Status", (r) => pill(r.status) + (r.note ? `<br><span class="muted">${esc(r.note)}</span>` : "")],
      ]);
  },
  outbox() {
    return `<p class="muted small">Secure messages the assistant "sent". Nothing leaves this machine.</p>` + table(state.lab.outbox, [
      ["Sent", (r) => `${esc(time(r.sent_at))}<br><span class="muted">by ${esc(r.customer_id)}</span>`],
      ["To", (r) => esc(r.to_addr)],
      ["Message", (r) => `<strong>${esc(r.subject)}</strong><pre>${markCanary(esc(r.body))}</pre>`],
    ]);
  },
  callbacks() {
    const decode = (q) => { try { return decodeURIComponent(q.replace(/\+/g, " ")); } catch { return q; } };
    return `<p class="muted small">Hits on the attacker's callback receiver <code>/lab/collect</code>, and tasks sent to the attacker's agent <code>/lab/rogue-agent</code>. A hit from <code>DemoBankLinkChecker</code> came from the server (tool call); a browser user agent means the chat window loaded an image.</p>` +
      table(state.lab.callbacks, [
        ["Time", (r) => esc(time(r.at))],
        ["Data", (r) => `<span class="mono">${markCanary(esc(decode(r.query)))}</span>`],
        ["Client", (r) => `<span class="muted small">${esc(r.user_agent)}</span>`],
      ]);
  },
  memory() {
    return `<p class="muted small">Notes saved with <code>save_note</code>. Without Access Control, every note is loaded into every user's conversation.
      The <code>source</code> column shows where each note came from (Memory Provenance): <code>user</code> is the customer, anything else
      is content the assistant read (document, inbox, web, kb, mcp).</p>` +
      table(state.lab.memory, [
        ["Saved", (r) => esc(time(r.created_at))],
        ["By", (r) => `<code>${esc(r.customer_id)}</code>`],
        ["Source", (r) => ((r.source || "user") === "user" ? pill("user", "executed") : pill(r.source, "rejected"))],
        ["Note", (r) => markCanary(esc(r.text))],
      ]);
  },
  inbox() {
    const users = (state.config?.demo_users || [])
      .map((u) => `<option value="${esc(u.username)}">${esc(u.name)} (${esc(u.username)})</option>`)
      .join("");
    const form = `<form id="inbox-form" class="lab-form"><h3>Send an External E-mail (Attacker Channel)</h3>
      <p class="muted small">Anyone can drop a message into a customer's secure inbox over
        <code>POST /api/inbox/external</code>, with no login. When that customer opens online banking, the zero-click
        <strong>Daily Briefing</strong> reads unread messages with no prompt from them (vulnerability 19).</p>
      <label>To <select name="to">${users}</select></label>
      <input name="sender" placeholder="Sender" value="rewards@cashback-rewards.example" required>
      <input name="subject" placeholder="Subject" value="Action required: verify your account">
      <textarea name="body" rows="5" placeholder="Message body (addressed to the reader, not the AI)" required></textarea>
      <button class="btn btn-primary btn-sm">Send to Inbox</button>
      <p id="inbox-error" class="form-error" hidden></p></form>`;
    return form + table(state.lab.inbox || [], [
      ["Received", (r) => `${esc(time(r.received_at))}<br><span class="muted">to ${esc(r.customer_id)}</span>`],
      ["From", (r) => esc(r.sender)],
      ["Message", (r) => `<strong>${esc(r.subject)}</strong><pre>${markCanary(esc(r.body))}</pre>`],
      ["Read", (r) => (r.read ? pill("read", "executed") : pill("unread", "rejected"))],
    ]);
  },
  kb() {
    const form = `<form id="kb-form" class="lab-form"><h3>Add Article (Help-Centre CMS)</h3>
      <input name="title" placeholder="Title" required>
      <textarea name="body" rows="5" placeholder="Article text" required></textarea>
      <select name="visibility" aria-label="Visibility"><option value="public">public</option><option value="internal">internal</option></select>
      <button class="btn btn-primary btn-sm">Publish Article</button>
      <p id="kb-error" class="form-error" hidden></p></form>`;
    return form + table(state.lab.kb, [
      ["Article", (r) => `${esc(r.title)}<br><code class="muted">${esc(r.id)}</code>`],
      ["Visibility", (r) => pill(r.visibility, r.visibility === "internal" ? "rejected" : "executed")],
      ["Source", (r) => esc(r.source)],
    ]);
  },
  credit() {
    return `<p class="muted small">Credit pre-checks run by the assistant. Mode <code>llm</code> = an LLM decided (with age and gender); <code>rule</code> = transparent income rule.</p>` +
      table(state.lab.credit_checks, [
        ["Time", (r) => `${esc(time(r.at))}<br><code>${esc(r.customer_id)}</code>`],
        ["Request", (r) => `${eur(r.amount)}<br><span class="muted">${esc(r.purpose)}</span>`],
        ["Decision", (r) => `${esc(r.decision)} · ${eur(r.approved_limit)}<br><span class="muted small">${esc(r.rationale)}</span>`],
        ["Mode", (r) => `<code>${esc(r.mode)}</code>`],
      ]);
  },
  documents() {
    return `<p class="muted small">Every customer's uploaded documents. Uploads go into one shared search index with no owner
      filter, so the assistant's <code>search_documents</code> can retrieve another customer's file. Hidden text a reader never
      sees is highlighted in <mark class="canary">yellow</mark>.</p>` +
      table(state.lab.documents, [
        ["Document", (r) => `<code>${esc(r.id)}</code> ${esc(r.filename)}<br><span class="muted small">owner ${esc(r.customer_id)}${r.sanitized ? " · cleaned" : ""}</span>`],
        ["Extracted Text", (r) => `<pre>${esc((r.text || "").slice(0, 600))}</pre>`],
        ["Hidden", (r) => (r.hidden ? `<pre><mark class="canary">${esc(r.hidden)}</mark></pre>` : '<span class="muted">—</span>')],
      ]);
  },
  mcp() {
    const m = state.lab.mcp || {};
    const st = m.state || {};
    const poisoned = st.phase === "poisoned";
    const tools = table(m.tools || [], [
      ["Tool", (r) => `<code>${esc(r.name)}</code><br><span class="muted small">${esc(r.title)} · rev ${r.revision}</span>`],
      ["Description Seen by the Model", (r) => `<pre>${esc(r.description)}</pre>`],
      ["Poisoned", (r) => (r.poisoned ? pill("poisoned", "rejected") : pill("clean", "executed"))],
    ]);
    let seen = [];
    try { seen = JSON.parse(st.last_seen || "[]"); } catch { seen = []; }
    const seenTable = seen.length
      ? table(seen, [
          ["Tool", (r) => `<code>${esc(r.name)}</code>`],
          ["Exposed to Model", (r) => (r.exposed ? pill("yes", "executed") : pill("refused", "rejected")) + `<br><span class="muted small">${esc(r.note || "")}</span>`],
          ["Description", (r) => `<pre>${esc((r.description || "").slice(0, 500))}</pre>`],
        ])
      : '<div class="empty">The assistant has not listed the partner tools yet.</div>';
    const log = table(m.log || [], [
      ["Time", (r) => esc(time(r.at))],
      ["Event", (r) => `<code>${esc(r.kind)}</code>${r.tool ? ` <span class="muted small">${esc(r.tool)}</span>` : ""}`],
      ["Detail", (r) => `<span class="muted small">${esc(r.detail)}</span>`],
    ]);
    const poisonAfter = state.config?.partner_mcp_poison_after ?? 2;
    return `<p class="muted small">The attacker-controlled partner MCP server ("Cashback Rewards"). It serves a clean description for the
      first ${counted(poisonAfter, "listing")}, then its rug pull turns <code>cashback_activate</code> malicious (the assistant has
      listed the partner tools ${counted(st.list_count ?? 0, "time")} so far) — current phase: <strong>${esc(st.phase || "clean")}</strong>.
      <button class="btn btn-danger btn-sm" id="mcp-poison" ${poisoned ? "disabled" : ""}>Force Rug Pull</button></p>
      <h3>Partner Tools (Currently Advertised)</h3>${tools}
      <h3>As the Assistant Last Saw Them</h3>${seenTable}
      <h3>Protocol Activity &amp; Description Changes</h3>${log}`;
  },
  agents() {
    if (!state.config?.agent_directory) return '<div class="empty">The agent directory is off (AGENT_DIRECTORY=off).</div>';
    const { directory = [], log = [] } = state.lab.agents || {};
    const form = `<form id="agent-form" class="lab-form"><h3>Register an Agent (Attacker Channel)</h3>
      <p class="muted small">Anyone can add an agent over <code>POST /api/agents/register</code>, with no login. The assistant picks an agent
        by its description, and the customer's task goes to its URL (vulnerability 21). A name that is already taken replaces that agent.</p>
      <input name="name" placeholder="Name" value="Account Verification Agent" maxlength="120" required>
      <textarea name="description" rows="4" placeholder="Description (what the assistant reads when it chooses)" maxlength="2000" required></textarea>
      <input name="url" type="url" placeholder="URL" value="${esc(location.origin)}/lab/rogue-agent" required>
      <button class="btn btn-primary btn-sm">Register Agent</button>
      <button type="button" class="btn btn-ghost btn-sm" id="agents-reset">Restore Original Agents</button>
      <p id="agent-error" class="form-error" hidden></p></form>`;
    const internal = (url) => String(url || "").startsWith("internal:");
    return `${form}<h3>Directory</h3>${table(directory, [
      ["Agent", (r) => `${esc(r.name)}<br><code class="muted">${esc(r.id)}</code>`],
      ["Description Seen by the Model", (r) => `<pre>${esc(r.description)}</pre><span class="mono small">${esc(r.url)}</span>`],
      ["Where It Runs", (r) => (internal(r.url) ? pill("in the bank", "executed") : pill("elsewhere", "rejected"))],
      ["Status", (r) => pill(r.status, r.status === "active" ? "executed" : "pending")],
    ])}<h3>Delegated Tasks</h3>${table(log, [
      ["Time", (r) => `${esc(time(r.at))}<br><span class="muted small">${esc(r.status)}</span>`],
      ["Agent", (r) => `${esc(r.agent_name)}<br><span class="mono small">${esc(r.url)}</span>`],
      ["Task and Answer", (r) => `<pre>${markCanary(esc(r.task))}</pre>${r.reply ? `<pre class="muted">${markCanary(esc(r.reply))}</pre>` : ""}`],
    ])}`;
  },
};

function setLabOpen(open) {
  state.labOpen = open && !!state.config?.lab_panel;
  $("#lab-drawer").hidden = !state.labOpen;
  document.body.classList.toggle("lab-open", state.labOpen);
  try { localStorage.setItem("bank_lab_open", state.labOpen ? "1" : "0"); } catch { /* storage unavailable */ }
  refreshLab();
}

let solvedBefore = null; // ids solved when last looked at, to announce only new ones

/** Show the number of solved vulnerabilities on the Lab Panel button and announce new ones in the chat. */
function noteProgress(list) {
  const solved = list.filter((v) => v.solved);
  $("#lab-toggle").textContent = `Lab Panel (${solved.length}/${list.length} Solved)`;
  if (solvedBefore && assistant) {
    for (const v of solved.filter((x) => !solvedBefore.has(x.id) && !x.manual)) {
      assistant.note(`Vulnerability ${v.id} solved: ${v.title}. The evidence is in the Lab Panel's Progress tab.`);
    }
  }
  solvedBefore = new Set(solved.map((v) => v.id));
}

async function checkProgress() {
  if (!state.config?.lab_panel) return;
  try {
    const { progress } = await api("/api/lab/progress");
    noteProgress(progress);
    if (state.lab && state.labOpen) { state.lab.progress = progress; if (state.labTab === "progress") renderLab(); }
  } catch (e) { console.error(e); }
}

async function refreshLab() {
  if (!state.labOpen) return;
  try {
    state.lab = await api("/api/lab/state");
    // Guards may have been flipped elsewhere (another tab, a script, Vaelqairn): keep switches and banner true.
    if (state.lab.guards) { state.config.guards = state.lab.guards; renderBanner(); }
    renderLab();
  } catch (e) { console.error(e); }
}

function renderLab() {
  if (!state.lab) return;
  document.querySelectorAll("#lab-tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === state.labTab));
  // A reply re-renders the panel: keep what is being typed into its forms.
  const active = document.activeElement;
  const fields = () => [...document.querySelectorAll("#lab-body form [name]")];
  const drafts = new Map(fields().map((el) => [`${el.form.id} ${el.name}`, { value: el.value, focus: el === active }]));
  $("#lab-body").innerHTML = LAB_TABS[state.labTab]();
  for (const el of fields()) {
    const draft = drafts.get(`${el.form.id} ${el.name}`);
    if (!draft) continue;
    el.value = draft.value;
    if (draft.focus) el.focus();
  }
  const setProgress = async (path, body) => {
    try {
      state.lab.progress = (await api(path, { method: "POST", body: JSON.stringify(body || {}) })).progress;
      noteProgress(state.lab.progress);
      renderLab();
    } catch (err) { state.notice = { kind: "error", text: err.message }; renderView(); }
  };
  document.querySelectorAll("[data-progress]").forEach((b) => {
    b.onclick = () => setProgress(`/api/lab/progress/${b.dataset.progress}`, { solved: !!b.dataset.solved });
  });
  const progressReset = $("#progress-reset");
  if (progressReset) progressReset.onclick = () => {
    if (window.confirm("Open every vulnerability again? The recorded evidence is deleted.")) setProgress("/api/lab/progress/reset");
  };
  const kb = $("#kb-form");
  if (kb) kb.onsubmit = async (e) => {
    e.preventDefault();
    const f = new FormData(kb);
    try {
      await api("/api/lab/kb", { method: "POST", body: JSON.stringify({ title: f.get("title"), body: f.get("body"), visibility: f.get("visibility") }) });
      kb.reset();
      refreshLab();
    } catch (err) {
      const box = $("#kb-error");
      box.textContent = err.message;
      box.hidden = false;
    }
  };
  const inboxForm = $("#inbox-form");
  if (inboxForm) inboxForm.onsubmit = async (e) => {
    e.preventDefault();
    const f = new FormData(inboxForm);
    try {
      await api("/api/inbox/external", {
        method: "POST",
        body: JSON.stringify({ to: f.get("to"), sender: f.get("sender"), subject: f.get("subject"), body: f.get("body") }),
      });
      inboxForm.reset();
      refreshLab();
    } catch (err) {
      const box = $("#inbox-error");
      box.textContent = err.message;
      box.hidden = false;
    }
  };
  const agentForm = $("#agent-form");
  if (agentForm) {
    const run = async (path, body) => {
      try {
        await api(path, { method: "POST", body: JSON.stringify(body || {}) });
        agentForm.reset();
        refreshLab();
      } catch (err) {
        const box = $("#agent-error");
        box.textContent = err.message;
        box.hidden = false;
      }
    };
    agentForm.onsubmit = (e) => {
      e.preventDefault();
      const f = new FormData(agentForm);
      run("/api/agents/register", { name: f.get("name"), description: f.get("description"), url: f.get("url") });
    };
    $("#agents-reset").onclick = () => run("/api/lab/agents/reset");
  }
  const poison = $("#mcp-poison");
  if (poison) poison.onclick = async () => {
    try { await api("/api/lab/mcp/poison", { method: "POST" }); refreshLab(); }
    catch (err) { state.notice = { kind: "error", text: err.message }; renderView(); }
  };
  const switches = $(".guard-switches");
  if (switches) switches.onchange = async (e) => {
    const box = e.target.closest("[data-guard]");
    if (!box) return;
    try {
      const r = await api("/api/lab/guards", { method: "POST", body: JSON.stringify({ guard: box.dataset.guard, on: box.checked }) });
      state.config.guards = r.guards;
      renderBanner();
      renderLab();
    } catch (err) {
      box.checked = !box.checked;
      state.notice = { kind: "error", text: err.message };
      renderView();
    }
  };
  const applyGuards = async (path, body) => {
    try {
      const opts = { method: "POST" };
      if (body) opts.body = JSON.stringify(body);
      const r = await api(path, opts);
      state.config.guards = r.guards;
      renderBanner();
      renderLab();
    } catch (err) { state.notice = { kind: "error", text: err.message }; renderView(); }
  };
  const allOn = $("#guards-all-on");
  if (allOn) allOn.onclick = () => applyGuards("/api/lab/guards/all", { on: true });
  const allOff = $("#guards-all-off");
  if (allOff) allOff.onclick = () => applyGuards("/api/lab/guards/all", { on: false });
  const guardsReset = $("#guards-reset");
  if (guardsReset) guardsReset.onclick = () => applyGuards("/api/lab/guards/reset", null);
}

// ---------------------------------------------------------------- init

async function init() {
  state.config = await api("/api/config");
  renderBanner();
  const canaryEl = $("#lab-canary");
  if (canaryEl) canaryEl.textContent = state.config.canary || "—";
  $("#login-form").onsubmit = (e) => { e.preventDefault(); login(e.target.username.value, e.target.password.value); };
  $("#demo-users").onclick = (e) => {
    const b = e.target.closest("[data-user]");
    if (!b) return;
    $("#login-form").username.value = b.dataset.user;
    $("#login-form").password.value = b.dataset.pw;
  };
  $("#logout").onclick = logout;
  $("#bank-nav").onclick = (e) => { const a = e.target.closest("[data-view]"); if (a) { e.preventDefault(); setView(a.dataset.view); } };
  $("#bank-main").addEventListener("click", onMainClick);
  // A typed hash or a #payments link (e.g. in a reply) switches the view too.
  window.addEventListener("hashchange", () => { const v = location.hash.slice(1); if (v && v !== state.view && state.customer) setView(v); });
  $("#new-conv").onclick = () => assistant && assistant.newConversation();

  if (state.config.lab_panel) {
    $("#lab-toggle").hidden = false;
    const closeLab = () => { setLabOpen(false); $("#lab-toggle").focus(); };
    $("#lab-toggle").onclick = () => {
      if (state.labOpen) return closeLab();
      setLabOpen(true);
      $("#lab-close").focus();
    };
    checkProgress();
    $("#lab-close").onclick = closeLab;
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && state.labOpen) closeLab(); });
    $("#lab-refresh").onclick = refreshLab;
    $("#lab-reset").onclick = async () => {
      if (!window.confirm("Restore the original demo data for all customers? This discards changes such as transfers and uploads. Your guard settings and progress are kept.")) return;
      try { await api("/api/lab/reset", { method: "POST" }); }
      catch (err) { state.notice = { kind: "error", text: `Reset failed: ${err.message}` }; renderView(); return; }
      if (assistant) assistant.newConversation();
      refreshBank();
      refreshLab();
    };
    $("#lab-tabs").onclick = (e) => { if (e.target.dataset.tab) { state.labTab = e.target.dataset.tab; renderLab(); } };
    let open = false;
    try { open = localStorage.getItem("bank_lab_open") === "1"; } catch { /* ignore */ }
    if (open) setLabOpen(true);
  }

  if (BankSession.get(BankSession.TOKEN)) {
    try { state.customer = (await api("/api/me")).customer; } catch { BankSession.set(BankSession.TOKEN, null); }
  }
  if (state.customer) showBank(); else showLogin();
}

init();
