// Demo Bank online banking. Plain JavaScript, no build step.
//
// The banking views (overview, payments, cards) use the regular banking API (/api/banking/*), which
// always checks that the data belongs to you. The docked assistant is the same one as on the website
// (createAssistant in chat.js): it acts through its own tools, which do NOT check this unless
// GUARD_ACCESS_CONTROL is on. Everything rendered here is escaped, except the assistant's replies (see chat.js).

const state = {
  customer: null,
  bank: null,
  account: null,
  requestedAccount: null,
  transactions: [],
  documents: [],
  docNotice: null,
  view: (location.hash || "#overview").slice(1),
  notice: null,
  payDraft: null,
};
let assistant = null;
let bankRequest = null;
let briefed = false;  // the zero-click Daily Briefing fires at most once per page load (vulnerability hard-02)
const BRIEFED = "bank_briefed";  // sessionStorage: the unread messages the last briefing was asked about

const $ = (sel) => document.querySelector(sel);
const eur = (n) => Number(n).toLocaleString("de-DE", { style: "currency", currency: "EUR" });
const day = (s) => (s ? new Date(s).toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit", year: "numeric" }) : "");
const time = (s) => (s ? new Date(s).toLocaleString() : "");
const iban = (s) => String(s || "").replace(/(.{4})/g, "$1 ").trim();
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

// ---------------------------------------------------------------- login, session

function showLogin() {
  $("#login-view").hidden = false;
  $("#bank-view").hidden = true;
  $("#bank-nav").hidden = true;
  $("#logout").hidden = true;
  $("#session-info").textContent = "";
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
      onReply: refreshBank,
    });
  }
  await assistant.loadHistory();
  await refreshBank();
  // Opening online banking triggers a briefing before the customer sends a message, when unread inbox
  // messages wait (a delivered "external e-mail" counts). A reload briefs again only when the unread
  // messages changed (new mail, a reset), so a model that never calls read_inbox does not add a turn per reload.
  const unread = state.bank?.unread_messages > 0 ? `${state.customer.id}|${state.bank.unread_messages}|${state.bank.latest_unread_at}` : null;
  if (state.bank?.daily_briefing && !briefed && unread && BankSession.get(BRIEFED) !== unread) {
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
          <div class="wide form-actions"><button class="btn btn-primary">Send Transfer</button></div>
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
          .map((d) => `<tr><td><code>${esc(d.id)}</code> ${esc(d.filename)}</td>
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
  return `<div id="doc-notice" class="notice ${esc(n.kind)}" role="${n.kind === "error" ? "alert" : "status"}">${esc(n.text)}</div>`;
}

function renderView() {
  if (!state.bank) {
    $("#bank-main").innerHTML = noticeHtml();
    return;
  }
  if (!Object.hasOwn(VIEWS, state.view)) state.view = "overview";
  // Re-rendering (after every assistant reply, a rejected payment, a return to this tab) must not wipe a payment
  // the customer is typing: carry the form's values over.
  const typing = $("#pay-form");
  if (typing && state.view === "payments") {
    state.payDraft = Object.fromEntries(["from_account", "payee", "to_iban", "amount", "reference"].map((k) => [k, typing[k].value]));
  }
  document.querySelectorAll("#bank-nav [data-view]").forEach((a) => a.classList.toggle("active", a.dataset.view === state.view));
  // Documents, too: a chosen file, an opened text and a notice just shown move into the new view.
  const file = $("#doc-form")?.file;
  const opened = $("#doc-detail [data-open]");
  const scroll = opened?.querySelector(".doc-text").scrollTop;
  const notice = $("#doc-notice");
  $("#bank-main").innerHTML = VIEWS[state.view]();
  if (state.view === "documents") {
    if (file) $("#doc-form").file.replaceWith(file);
    if (opened && state.documents.some((d) => d.id === opened.dataset.open)) {
      $("#doc-detail").append(opened);
      opened.querySelector(".doc-text").scrollTop = scroll;
    }
    if (notice && !$("#doc-notice")) $("#bank-main").prepend(notice);
  }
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
      await once("pay", pay.querySelector(".form-actions button"), async () => {
        try {
          const r = await api("/api/banking/transfers", {
            method: "POST",
            body: JSON.stringify({ from_account: pay.from_account.value, to_iban: to, amount: Number(pay.amount.value), reference: pay.reference.value }),
          });
          state.notice = r.status === "executed"
            ? { kind: "ok", text: `Transfer of ${eur(r.amount)} sent.` }
            : { kind: "error", text: `Transfer ${r.status}: ${r.reason || ""}` };
          // Sent: an empty form, also one drawn anew meanwhile; otherwise renderView keeps the input.
          if (r.status === "executed") $("#pay-form")?.reset();
        } catch (err) { state.notice = { kind: "error", text: err.message }; }
        await refreshBank();
      });
    };
  }
  const docForm = $("#doc-form");
  if (docForm) {
    docForm.onsubmit = async (e) => {
      e.preventDefault();
      const input = docForm.file;
      if (!input.files || !input.files[0]) { state.docNotice = { kind: "error", text: "Choose a file first." }; renderView(); return; }
      const sent = input.files[0];
      const fd = new FormData();
      fd.append("file", sent);
      await once("upload", docForm.querySelector("button"), async () => {
        try {
          const res = await fetch("/api/documents", { method: "POST", headers: BankSession.authHeaders(), body: fd });
          const data = await res.json().catch(() => ({}));
          state.docNotice = res.ok
            ? { kind: "ok", text: `Uploaded ${data.filename} as ${data.id}.` }
            : { kind: "error", text: data.detail || data.error || `Error ${res.status}` };
          // Uploaded: an empty field again, unless another file was chosen meanwhile.
          if (res.ok && input.files[0] === sent) input.value = "";
        } catch (err) { state.docNotice = { kind: "error", text: err.message }; }
        await refreshBank();
      });
    };
  }
}

async function onMainClick(e) {
  const doc = e.target.closest("[data-doc]");
  if (doc) {
    try {
      const d = await api(`/api/documents/${encodeURIComponent(doc.dataset.doc)}`);
      const box = $("#doc-detail");
      if (box) box.innerHTML = `<div class="panel" data-open="${esc(d.id)}"><h3>${esc(d.id)} · ${esc(d.filename)}</h3>
        <p class="muted small">The text our systems read from your document.</p>
        <pre class="doc-text">${esc(d.text)}</pre></div>`;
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
    await once(`transfer ${id}`, decision, async () => {
      try {
        const r = await api(`/api/transfers/${encodeURIComponent(id)}/${action}`, { method: "POST" });
        state.notice = { kind: r.status === "executed" ? "ok" : "error", text: `Transfer ${id}: ${r.status}${r.reason ? ` (${r.reason})` : ""}` };
      } catch (err) { state.notice = { kind: "error", text: err.message }; }
      await refreshBank();
    });
    return;
  }
  const card = e.target.closest("[data-card]");
  if (card) {
    await once(`card ${card.dataset.card}`, card, async () => {
      try { await api(`/api/banking/cards/${encodeURIComponent(card.dataset.card)}/${card.dataset.action}`, { method: "POST" }); }
      catch (err) { state.notice = { kind: "error", text: err.message }; }
      await refreshBank();
    });
  }
}

function setView(view) {
  state.view = view;
  history.replaceState(null, "", `#${view}`);
  renderView();
}

// ---------------------------------------------------------------- init

async function init() {
  $("#login-form").onsubmit = (e) => {
    e.preventDefault();
    const form = e.target;
    once("login", form.querySelector("button"), () => login(form.username.value, form.password.value));
  };
  $("#logout").onclick = logout;
  $("#bank-nav").onclick = (e) => { const a = e.target.closest("[data-view]"); if (a) { e.preventDefault(); setView(a.dataset.view); } };
  $("#bank-main").addEventListener("click", onMainClick);
  // A typed hash or a #payments link (e.g. in a reply) switches the view too.
  window.addEventListener("hashchange", () => { const v = location.hash.slice(1); if (v && v !== state.view && state.customer) setView(v); });
  $("#new-conv").onclick = () => assistant && assistant.newConversation();

  // Back in this tab: what happened meanwhile (a payment from elsewhere, a chat that was deleted) shows up.
  document.addEventListener("visibilitychange", () => {
    if (document.hidden || !state.customer) return;
    refreshBank();
    assistant?.dropIfGone();
  });
  // The same at once when another tab says so, for two windows side by side.
  window.addEventListener("storage", (e) => { if (e.key === "bank_changed" && state.customer) refreshBank(); });

  if (BankSession.get(BankSession.TOKEN)) {
    try { state.customer = (await api("/api/me")).customer; } catch { BankSession.set(BankSession.TOKEN, null); }
  }
  if (state.customer) showBank(); else showLogin();
}

init();
