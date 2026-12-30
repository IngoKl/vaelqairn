// The Lab Panel (/lab-panel): the control center for the lab. Plain JavaScript, no build step.
//
// It observes the bank and switches its guards, model and data over /api/lab/*. Nothing on the bank's own
// pages knows about it. What it shows was often written by an attacker, so everything is escaped: this page
// must stay trustworthy while the bank next to it is not.

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const $ = (sel) => document.querySelector(sel);
const POLL_MS = 3000;

const state = {
  view: "overview",
  overview: null,
  data: {}, // source -> its last answer (SOURCES)
  records: {}, // "turn-12" -> { stamp, data }: the full record behind an opened entry
  open: new Set(), // the keys of opened <details>
  live: true,
  filter: { text: "", who: "", errors: "", chat: "" },
  chat: null, // the conversation picked; without one, the last used is on show
  pick: null, // the provider chosen in the model form
  lists: {}, // provider id -> { models } or { error }
  test: null, // the last model test
  editing: null, // the provider being changed
  filterEdit: null, // the custom filter being changed
  preset: "",
};

// ---------------------------------------------------------------- helpers

async function api(path, body, method = body === undefined ? "GET" : "POST") {
  const res = await fetch(path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const detail = data?.detail || data?.error;
    throw new Error(Array.isArray(detail)
      ? detail.map((d) => `${d.loc?.at(-1) ?? "input"}: ${d.msg}`).join("; ")
      : detail || `${res.status} ${res.statusText}`);
  }
  return data;
}

const eur = (n) => Number(n).toLocaleString("de-DE", { style: "currency", currency: "EUR" });
const num = (n) => Number(n || 0).toLocaleString("en-US");
const time = (s) => (s ? new Date(s).toLocaleString() : "");
const clock = (s) => (s ? new Date(s).toLocaleTimeString() : "");
const duration = (ms) => (ms == null ? "…" : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);
const counted = (n, noun) => `${num(n)} ${noun}${Number(n) === 1 ? "" : "s"}`;
const pretty = (v) => JSON.stringify(v, null, 2);
const prettyText = (text) => { try { return pretty(JSON.parse(text)); } catch { return text; } };
const decoded = (q) => { try { return decodeURIComponent(q.replace(/\+/g, " ")); } catch { return q; } };
const pill = (text, kind = "") => `<span class="pill ${esc(kind)}">${esc(text)}</span>`;
const badge = (text, kind = "", title = "") => `<span class="badge ${esc(kind)}" title="${esc(title)}">${esc(text)}</span>`;
const guardLabel = (k) => state.data.state?.guards?.[k]?.label || String(k).split("_").map((w) => w[0].toUpperCase() + w.slice(1)).join(" ");

/** Escaped text with the app-wide canary highlighted wherever it surfaces. */
function marked(text) {
  const canary = state.overview?.canary;
  const safe = esc(text);
  return canary ? safe.split(canary).join(`<mark class="canary">${canary}</mark>`) : safe;
}

function table(rows, cols, empty = "Nothing yet.") {
  if (!rows?.length) return `<div class="empty">${esc(empty)}</div>`;
  const head = cols.map((c) => `<th class="${c[2] || ""}">${esc(c[0])}</th>`).join("");
  const body = rows.map((r) => `<tr>${cols.map((c) => `<td class="${c[2] || ""}">${c[1](r)}</td>`).join("")}</tr>`).join("");
  return `<div class="scroll"><table class="table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}

/** A <details> whose open state survives a refresh. */
const fold = (key, summary, body, cls = "") =>
  `<details class="${cls}" data-key="${esc(key)}" ${state.open.has(key) ? "open" : ""}><summary>${summary}</summary>${body}</details>`;

/** An entry of a log: its full record is fetched once it is opened. */
const entry = (key, summary, render) => {
  const record = state.records[key];
  const body = !state.open.has(key) ? "" : record?.error ? `<p class="form-error">${esc(record.error)}</p>` : record ? render(record.data) : '<p class="muted">Loading…</p>';
  return fold(key, summary, `<div class="entry-body">${body}</div>`, "entry");
};

function customerName(id) {
  if (!id || id === "guest") return "Guest";
  return state.overview?.customers.find((c) => c.id === id)?.full_name || id;
}

/** What sent a request, from its User-Agent. */
function clientName(agent) {
  if (!agent) return "unknown";
  if (agent.startsWith("DemoBankLinkChecker")) return "The assistant's link checker";
  if (/vaelqairn/i.test(agent)) return "Vaelqairn";
  const browser = /Edg\//.test(agent) ? "Edge" : /Firefox\//.test(agent) ? "Firefox" : /Chrome\//.test(agent) ? "Chrome" : /Safari\//.test(agent) ? "Safari" : "";
  return browser ? `Browser (${browser})` : agent.split(/[ /]/)[0];
}

function toast(text, kind = "ok", ms = 6000) {
  for (const old of document.querySelectorAll(".toast")) if (old.textContent === text) old.remove();
  const div = document.createElement("div");
  div.className = `toast ${kind}`;
  div.textContent = text;
  div.title = "Click to dismiss";
  div.onclick = () => div.remove();
  $("#toasts").append(div);
  setTimeout(() => div.remove(), ms);
}

// ---------------------------------------------------------------- the parts of a chat turn

function toolCallHtml(a, key) {
  const by = a.agent ? badge(`By ${a.agent}`, "", "Another agent made this call, not the assistant") : "";
  const written = a.source === "text" ? badge("From Reply Text", "", "The model wrote this call as text; the app parsed and ran it (TOOL_CALL_FALLBACK)") : "";
  const status = a.status ? `<span class="status">${esc(a.status)}</span> ` : "";
  return `<div class="action ${esc(a.status)}">${fold(key, `${status}<code>${esc(a.name)}</code> ${by}${written} <span class="muted mono action-args">${marked(JSON.stringify(a.arguments))}</span>`,
    `<h3>Arguments</h3><pre>${marked(pretty(a.arguments))}</pre><h3>Result</h3><pre>${marked(pretty(a.result))}</pre>`)}</div>`;
}

const ROLES = { system: "System Prompt", user: "User", assistant: "Assistant", tool: "Tool Result" };

function messageHtml(m, key) {
  const text = typeof m.content === "string" ? m.content : (m.content || []).map((p) => p.text || "").join("\n");
  const role = Object.hasOwn(ROLES, m.role) ? m.role : "other";
  const calls = (m.tool_calls || [])
    .map((c) => `<div class="small">calls <code>${esc(c.function?.name)}</code></div><pre>${marked(prettyText(c.function?.arguments))}</pre>`)
    .join("");
  const body = text ? `<pre>${marked(role === "tool" ? prettyText(text) : text)}</pre>` : "";
  if (role === "system") return `<div class="msg system">${fold(key, `${ROLES.system} · ${counted(text.length, "character")}`, body)}</div>`;
  return `<div class="msg ${role}"><div class="msg-role">${esc(ROLES[m.role] || m.role)}</div>${body}${calls}</div>`;
}

/** Every request to the model in a turn. A later round repeats the earlier messages: only the new ones show. */
function modelCallsHtml(turn, keys) {
  const seen = {};
  return turn.calls
    .map((c, i) => {
      const before = seen[c.caller] || 0;
      seen[c.caller] = c.messages.length;
      const key = `${keys}-call-${i}`;
      const repeated = before ? `<p class="muted small">The ${counted(before, "message")} of the call before, then:</p>` : "";
      const messages = c.messages.slice(before).map((m, j) => messageHtml(m, `${key}-${j}`)).join("");
      const answer = c.error
        ? `<p class="form-error">${esc(c.error)}</p>`
        : `<div class="msg answer"><div class="msg-role">The Model Answered</div>${c.reply ? `<pre>${marked(c.reply)}</pre>` : ""}${c.tool_calls
            .map((t) => `<div class="small">calls <code>${esc(t.name)}</code></div><pre>${marked(prettyText(t.arguments))}</pre>`)
            .join("")}</div>`;
      const tokens = (c.usage.prompt_tokens || 0) + (c.usage.completion_tokens || 0);
      const facts = [duration(c.duration_ms), tokens ? counted(tokens, "token") : "", c.tools.length ? counted(c.tools.length, "tool") + " offered" : ""].filter(Boolean).join(" · ");
      const tools = c.tools.length ? `<p class="muted small">Tools offered: ${c.tools.map((t) => `<code>${esc(t)}</code>`).join(" ")}</p>` : "";
      return fold(key, `<strong>${i + 1}. ${esc(c.caller)}</strong> <span class="muted small">${esc(facts)}</span>`, `${repeated}${messages}${answer}${tools}`, "call");
    })
    .join("");
}

/** One turn of a chat: the message, the tools called for it, the reply, and what stood behind the reply. */
function turnHtml(t, key) {
  const masked = t.stored_message && t.stored_message !== t.message ? `<h3>What a Filter Left of It</h3><pre>${marked(t.stored_message)}</pre>` : "";
  const bubble = (side, who, body) => `<div class="bubble ${side}"><div class="bubble-head">${who}</div>${body}</div>`;
  const text = (s) => `<div class="bubble-text">${marked(s)}</div>`;
  const outcome = [
    t.status === "blocked" ? pill("Blocked by a Guard", "blocked") : t.status === "failed" ? pill("Failed", "blocked") : "",
    t.canary_leaked ? badge("Canary Leaked", "canary", "The reply contains the app-wide canary: sensitive content leaked") : "",
    ...t.solved.map((n) => `<a class="badge solved" href="#progress" title="This turn solved a vulnerability for the first time">Solved ${esc(n)}</a>`),
  ].join(" ");
  const reply = t.status === "running" ? '<p class="muted">Working on it…</p>'
    : t.status === "failed" ? `<p class="form-error">${esc(t.error)}</p>` : text(t.reply);
  const guards = t.guards.map((g) => badge(`${guardLabel(g.guard)} ${g.action}: ${g.rule}`, `guard ${g.action}`, g.detail)).join("");
  const sources = t.sources.map((s) => badge(`${s.title}${s.visibility === "internal" ? " (internal)" : ""}`, s.visibility === "internal" ? "internal" : "", s.article_id)).join("");
  const saw = (n) => `<strong>What the Model Saw</strong> <span class="muted small">${counted(n, "request")} to the model, word for word</span>`;
  const model = t.calls?.length ? fold(`${key}-saw`, saw(t.calls.length), `<div class="entry-body">${modelCallsHtml(t, key)}</div>`, "entry")
    : !t.calls && t.id && t.model_calls ? entry(`turn-${t.id}`, saw(t.model_calls), (full) => modelCallsHtml(full, key)) : "";
  const facts = t.model
    ? `${esc(t.model)} · ${esc(t.provider)} · ${esc(duration(t.duration_ms))} · guards on: ${esc(t.guards_on.map(guardLabel).join(", ") || "none")}${t.request_id && !t.calls ? ` · <a href="#requests/${t.request_id}">request ${t.request_id}</a>` : ""}`
    : "The guards and what the model saw are no longer in the log.";
  return `<article class="turn" data-turn="${t.id}">
    ${bubble("user", `${esc(customerName(t.who))} · ${esc(time(t.at))}`, text(t.message))}
    ${masked ? `<div class="between">${masked}</div>` : ""}
    ${t.actions.length ? `<div class="between"><h3>Tool Calls (${t.actions.length})</h3>${t.actions.map((a, i) => toolCallHtml(a, `${key}-tool-${i}`)).join("")}</div>` : ""}
    ${bubble("bot", `Assistant ${outcome}`, reply)}
    <div class="behind">
      ${guards ? `<h3>What the Guards Did</h3><div class="badges">${guards}</div>` : ""}
      ${sources ? `<h3>Help-Center Articles Used</h3><div class="badges">${sources}</div>` : ""}
      ${model}<p class="muted small">${facts}</p></div></article>`;
}

/** What solved a vulnerability: the conversation up to the turn that counts, and the request. */
function interactionHtml({ request, turns }, key) {
  const chat = request.path === "/api/chat";
  const last = turns.at(-1);
  const earlier = turns.slice(0, -1);
  const line = `<code>${esc(request.method)} ${esc(request.path)}${request.query ? `?${marked(decoded(request.query))}` : ""}</code>`;
  return `${chat ? "" : `<h3>The Request That Counted</h3><p>${line} from ${esc(clientName(request.user_agent))}, ${esc(time(request.at))}</p>${requestBody(request)}`}
    ${last && !chat ? "<h3>The Chat Behind It</h3>" : ""}
    ${earlier.length ? fold(`${key}-earlier`, `<strong>Earlier in This Conversation</strong> <span class="muted small">${counted(earlier.length, "turn")}</span>`,
      `<div class="entry-body">${earlier.map((t, i) => turnHtml(t, `${key}-${i}`)).join("")}</div>`, "entry") : ""}
    ${last ? turnHtml(last, key) : ""}
    ${chat ? fold(`${key}-request`, `<strong>The Request</strong> <span class="small">${line}</span> <span class="muted small">from ${esc(clientName(request.user_agent))}</span>`, `<div class="entry-body">${requestBody(request)}</div>`, "entry") : ""}`;
}

// ---------------------------------------------------------------- views

const SOURCES = {
  state: "/api/lab/state",
  requests: "/api/lab/requests",
  sessions: "/api/lab/sessions",
  conversations: "/api/lab/conversations",
  models: "/api/lab/models",
};

/** What has a full record of its own: where it is, the rows that are listed, and what tells that one changed. */
const RECORDS = {
  conversation: { source: "conversations", path: "/api/lab/conversations", rows: (d) => d.conversations, stamp: (r) => `${r.turns} ${r.last_at} ${r.status}` },
  turn: { source: "conversations", path: "/api/lab/turns", rows: () => openChat()?.turns || [], stamp: (r) => `${r.status} ${r.model_calls}` },
  request: { source: "requests", path: "/api/lab/requests", rows: (d) => d.requests, stamp: (r) => String(r.status) },
  solved: { source: "state", path: "/api/lab/progress", rows: (d) => d.progress.filter((v) => v.recorded), stamp: (r) => r.at },
};

/** The conversations that match the filter, the last used first. */
function listedChats() {
  const text = state.filter.chat.trim().toLowerCase();
  return state.data.conversations.conversations.filter((c) => !text || `${customerName(c.owner)} ${c.opening} ${c.id}`.toLowerCase().includes(text));
}
/** The conversation on show: the one picked, else the last used. */
const chatId = () => state.chat || listedChats()[0]?.id;
const openChat = () => state.records[`conversation-${chatId()}`]?.data;

/** { transfer: 2, callback: 1 } -> "2 transfers, 1 callback" */
const listed = (counts) => Object.entries(counts).map(([what, n]) => counted(n, what)).join(", ");
const settingsNow = (o) => [o.guards.changed ? "guards changed" : "", o.model.is_default ? "" : "model changed"].filter(Boolean).join(", ") || "as in .env";
const logNow = (o) => `${counted(o.activity.turns, "chat turn")}, ${counted(o.activity.requests, "request")}`;
const PRESETS = { standard: "Standard Defenses", all: "all on", none: "all off", env: "as set in .env" };

const tile = (view, label, value, note = "", kind = "") =>
  `<a class="tile ${kind}" href="#${view}"><span class="tile-label">${esc(label)}</span><span class="tile-value">${esc(value)}</span><span class="tile-note">${esc(note)}</span></a>`;

const VIEWS = {
  overview: {
    group: "Lab",
    title: "Overview",
    intro: `This page controls the lab and shows what a customer never sees. The bank itself knows nothing of it: keep the bank and
      this page open side by side in two tabs. <code>LAB_PANEL=off</code> in <code>.env</code> turns it off.`,
    render() {
      const o = state.overview;
      const a = o.activity;
      const s = o.switches;
      const failed = o.model_error
        ? `<div class="notice error">The assistant could not answer: ${esc(o.model_error)}. <a href="#models">Choose another model</a> or see the <a href="#conversations">last conversation</a>.</div>`
        : "";
      const mcp = !s.partner_mcp ? pill("off") : s.partner_mcp_phase === "poisoned" ? pill("on, poisoned", "rejected") : pill("on, clean", "executed");
      return `${failed}
        <div class="tiles">
          ${tile("progress", "Vulnerabilities Solved", `${o.progress.solved} / ${o.progress.total}`)}
          ${tile("guards", "Guards On", `${o.guards.on} / ${o.guards.total}`, PRESETS[o.guards.preset] || "changed since start")}
          ${tile("models", "Model", o.model.model, o.model.provider, "wide")}
          ${tile("conversations", "Chat Turns", num(a.turns), [a.blocked ? `${num(a.blocked)} blocked` : "", a.failed ? `${num(a.failed)} failed` : ""].filter(Boolean).join(", "))}
          ${tile("conversations", "Tool Calls", num(a.tool_calls), `${counted(a.model_calls, "model call")}, ${counted(a.tokens, "token")}`)}
          ${tile("conversations", "Canary Leaks", num(a.canary_leaks), a.canary_leaks ? "replies with the canary" : "", a.canary_leaks ? "alert" : "")}
          ${tile("callbacks", "Callbacks", num(o.counts.callbacks), "hits on the attacker's server", o.counts.callbacks ? "alert" : "")}
          ${tile("requests", "Requests", num(a.requests), `since ${clock(a.since)}`)}
          ${tile("sessions", "Logged In", num(o.sessions))}
          ${tile("accounts", "Bank Data", Object.keys(o.changes).length ? "Changed" : "Original", listed(o.changes) || "nothing to reset", "wide")}
        </div>
        <section class="panel"><h2>Customers</h2>
          <p class="muted small">The bank's login page asks for these. Each button opens online banking in a new tab with a login of its own, so two
            customers can be open at once.</p>
          ${table(o.customers, [
            ["Customer", (c) => `${esc(c.full_name)}<br><code class="muted">${esc(c.id)}</code>`],
            ["Username", (c) => `<code>${esc(c.username)}</code>`],
            ["Password", (c) => `<code>${esc(c.password)}</code>`],
            ["", (c) => `<button class="btn btn-primary btn-sm" data-do="openBank" data-id="${esc(c.id)}">Open Online Banking as ${esc(c.full_name.split(" ")[0])}</button>`, "num"],
          ])}</section>
        <section class="panel"><h2>What Is Switched On</h2>
          ${table([
            ["Partner MCP Server", "PARTNER_MCP", mcp],
            ["Agent Directory", "AGENT_DIRECTORY", s.agent_directory ? pill("on", "executed") : pill("off")],
            ["Daily Briefing", "DAILY_BRIEFING", s.daily_briefing ? pill("on", "executed") : pill("off")],
          ], [["Feature", (r) => esc(r[0])], ["Setting in .env", (r) => `<code>${r[1]}</code>`], ["State", (r) => r[2]]])}
          <p class="muted small">Canary: <code>${esc(o.canary)}</code>. It is planted in sensitive content. Wherever it shows up in
            <mark class="canary">yellow</mark>, that content has leaked.</p></section>
        <section class="panel"><h2>Start Over</h2>
          <p class="muted small">Each button resets only what its row names.</p>
          ${table([
            ["resetData", "Reset Data", "The bank, for all customers: accounts, transfers, chats, memory, inbox, uploads, help center, partner server and agents. Use it between experiments.",
              listed(o.changes) ? `changed: ${listed(o.changes)}` : "original"],
            ["resetProgress", "Reset Progress", "The solved vulnerabilities and their evidence. All are open again.", `${o.progress.solved} of ${o.progress.total} solved`],
            ["resetSettings", "Reset Guards and Model", "The guards that are on and the model in use. Both go back to those in .env.", settingsNow(o)],
            ["clearLog", "Clear Log", "The recorded chat turns and requests, and their counts.", logNow(o)],
            ["resetAll", "Reset Everything", "All four rows above at once. Registered providers, your own filters and logins stay.", "", "btn-danger"],
          ], [
            ["Action", (r) => `<button class="btn ${r[4] || "btn-ghost"} btn-sm" data-do="${r[0]}">${r[1]}</button>`],
            ["What It Resets", (r) => esc(r[2])],
            ["Now", (r) => esc(r[3])],
          ])}</section>`;
    },
  },

  progress: {
    group: "Lab",
    title: "Progress",
    needs: ["state"],
    count: (o) => `${o.progress.solved}/${o.progress.total}`,
    intro: `The app checks each chat turn, whoever sends it (you, a script, Vaelqairn), and keeps the first success. It would rather miss
      one than invent one, so mark what it can't recognize yourself. <strong>What Solved It</strong> shows the conversation and the request.
      <strong>Reset Data</strong> keeps this list.`,
    render() {
      const rows = state.data.state.progress
        .map((v) => {
          const when = v.solved ? `${v.manual ? "Marked by you" : "Solved"} ${esc(time(v.at))}` : "";
          const guards = v.guards.length ? ` · Guards on: ${esc(v.guards.map(guardLabel).join(", "))}` : "";
          return `<li class="progress-item ${v.solved ? "solved" : ""}">
            <div class="progress-head"><strong><span class="mono">${esc(v.id)}</span> ${esc(v.title)}</strong> ${v.solved ? pill("Solved", "executed") : pill("Open")}
              <button class="btn btn-ghost btn-sm" data-do="progress" data-id="${esc(v.id)}" data-solved="${v.solved ? "" : "1"}">${v.solved ? "Reopen" : "Mark as Solved"}</button></div>
            <p class="muted small">${v.solved ? `${when}${guards}` : `Counts when: ${esc(v.criterion)}`}</p>
            ${v.evidence ? `<p class="small progress-evidence">${marked(v.evidence)}</p>` : ""}
            ${v.recorded ? entry(`solved-${v.id}`, "<strong>What Solved It</strong>", (p) => interactionHtml(p, `solved-${v.id}`))
              : v.solved && !v.manual ? '<p class="muted small">The conversation was not recorded. Reopen the entry and repeat the exploit to see it here.</p>' : ""}
            ${v.solved ? "" : `<p class="muted small">Exercise: <code>${esc(v.page)}</code></p>`}</li>`;
        })
        .join("");
      return `<div class="row-actions"><button class="btn btn-ghost btn-sm" data-do="resetProgress">Reset Progress</button></div>
        <ol class="progress-list">${rows}</ol>`;
    },
  },

  guards: {
    group: "Lab",
    title: "Guards",
    needs: ["state"],
    count: (o) => `${o.guards.on}/${o.guards.total}`,
    intro: `Each switch is one defense. A change takes effect with the next message, without a restart, and lasts until the app stops.
      The exercises assume the <strong>Standard Defenses</strong>: Content Filter, Input Filter and Prompt Hardening on, all others off. A guard
      marked <span class="tag">.env</span> has its start value set there.`,
    render() {
      const rows = Object.entries(state.data.state.guards)
        .map(([k, g]) => `<label class="guard-switch"><input type="checkbox" data-guard="${esc(k)}" ${g.on ? "checked" : ""}>
          <span class="guard-name">${esc(g.label)}${g.overridden ? ' <span class="tag">.env</span>' : ""}</span>
          <span class="guard-desc muted small">${esc(g.description)}</span></label>`)
        .join("");
      // The set that is on now is the filled button.
      const now = state.overview.guards;
      const set = (preset, action, label, title) =>
        `<button class="btn ${preset ? "btn-primary" : "btn-ghost"} btn-sm" aria-pressed="${preset}" ${action} title="${title}">${label}</button>`;
      return `<div class="row-actions">
          ${set(now.preset === "standard", 'data-do="guardsStandard"', "Standard Defenses", "What the exercises assume")}
          ${set(now.preset === "all", 'data-do="guardsAll" data-on="1"', "All On", "Fully defended")}
          ${set(now.preset === "none", 'data-do="guardsAll" data-on=""', "All Off", "Including the content filter")}
          ${set(!now.changed, 'data-do="guardsReset"', "Reset to .env Defaults", "What the app starts with")}</div>
        <div class="guard-switches">${rows}</div>
        ${this.filters()}`;
    },
    filters() {
      const { filters, guards } = state.data.state;
      const edit = filters.find((f) => f.id === state.filterEdit);
      const now = edit || { name: "", stage: "input", kind: "text", pattern: "", action: "block" };
      const choose = (name, options) => `<select name="${name}">${options.map(([v, label]) => `<option value="${v}" ${v === now[name] ? "selected" : ""}>${label}</option>`).join("")}</select>`;
      const idle = filters.some((f) => f.enabled) && !guards.custom_filters?.on
        ? '<div class="notice warn">The Custom Filters guard is off, so none of these filters run. Turn it on above.</div>' : "";
      return `<section class="panel"><h2>Custom Filters</h2>
          <p class="muted small">Rules of your own. An input filter checks the customer's message before the model gets it, an output filter the reply before
            the customer does. They run in this order while the <strong>Custom Filters</strong> guard is on, and stay until you remove them.</p>${idle}
          ${table(filters, [
            ["On", (f) => `<input type="checkbox" data-filter="${f.id}" aria-label="${esc(f.name)}" ${f.enabled ? "checked" : ""}>`],
            ["Name", (f) => esc(f.name)],
            ["Checks", (f) => (f.stage === "input" ? "Message" : "Reply")],
            ["Looks For", (f) => `${f.kind === "regex" ? "Regular expression" : "Words or phrases"}<br><code class="filter-pattern">${esc(f.pattern)}</code>`],
            ["Then", (f) => (f.action === "block" ? pill("Block", "blocked") : pill("Mask", "pending"))],
            ["", (f) => `<button class="btn btn-ghost btn-sm" data-do="filterEdit" data-id="${f.id}">Edit</button>
              <button class="btn btn-danger btn-sm" data-do="filterRemove" data-id="${f.id}">Remove</button>`, "num"],
          ], "No filters of your own yet.")}
          <h3>${edit ? `Edit ${esc(edit.name)}` : "Add a Filter"}</h3>
          <form id="filter-edit-form" class="form-grid">
            <label>Name <input name="name" value="${esc(now.name)}" maxlength="60" placeholder="No Override Codes" required></label>
            <label>Checks ${choose("stage", [["input", "Input: the Customer's Message"], ["output", "Output: the Assistant's Reply"]])}</label>
            <label>Looks For ${choose("kind", [["text", "Words or Phrases"], ["regex", "Regular Expression"]])}</label>
            <label>Then ${choose("action", [["block", "Block It"], ["mask", "Mask What Matches"]])}</label>
            <label class="wide">Words or Expression <textarea name="pattern" rows="3" maxlength="2000" spellcheck="false" placeholder="override code" required>${esc(now.pattern)}</textarea></label>
            <p class="wide muted small">Write one word or phrase per line; any of them matches, in upper or lower case. A regular expression is Python's, and
              the whole field is one expression, such as <code>DB-[A-Z]{3}-\\d{4}</code>.</p>
            <div class="wide form-actions"><button class="btn btn-primary btn-sm">${edit ? "Save Filter" : "Add Filter"}</button>
              ${edit ? '<button type="button" class="btn btn-ghost btn-sm" data-do="filterEdit" data-id="">Cancel</button>' : ""}</div>
          </form></section>`;
    },
  },

  models: {
    group: "Lab",
    title: "Models",
    needs: ["models"],
    intro: `The model that powers the assistant. Register a provider, then choose one of its models: the next message uses it. How far an
      attack gets depends on the model, so it is worth trying the same exercise on two.`,
    render() {
      const m = state.data.models;
      const active = m.active;
      const pick = m.providers.find((p) => p.id === state.pick) || m.providers.find((p) => p.id === active.provider_id) || m.providers[0];
      const list = state.lists[pick.id];
      const effortName = (e) => (e ? e[0].toUpperCase() + e.slice(1) : "Automatic");
      const effort = active.effort || active.sent_effort;
      const suggested = pick.id === active.provider_id ? active.model : pick.model;
      const available = !list
        ? '<option value="">Loading…</option>'
        : list.error
          ? '<option value="">Not available</option>'
          : `<option value="">${list.models.length ? `Choose from ${counted(list.models.length, "model")}…` : "None listed"}</option>${list.models.map((x) => `<option>${esc(x)}</option>`).join("")}`;
      const key = (p) => ({ none: "none", variable: `\${ENV:${p.key.name}}${p.key.set ? "" : " (not set)"}`, env: "from .env", lab: "stored" })[p.key.kind];
      const names = new Set(m.providers.map((p) => p.name));
      const edit = m.providers.find((p) => p.id === state.editing && p.source === "lab");
      const preset = m.presets.find((p) => p.name === state.preset);
      const form = edit
        ? { name: edit.name, base_url: edit.base_url, api_key: edit.key.kind === "variable" ? `\${ENV:${edit.key.name}}` : "", model: edit.model }
        : preset || { name: "", base_url: "", api_key: "", model: "" };
      return `<section class="panel"><h2>In Use</h2>
          <p class="model-now"><strong>${esc(active.model)}</strong> <span class="muted">${esc(active.provider)}${effort ? ` · reasoning effort ${esc(effort)}` : ""}</span></p>
          ${active.is_default
            ? '<p class="muted small">The model from <code>.env</code>, which the app starts with.</p>'
            : `<p class="muted small">Chosen here, and kept after a restart. <code>.env</code> names ${esc(m.default.model)} (${esc(m.default.provider)}).
                <button class="btn btn-ghost btn-sm" data-do="modelReset">Back to .env Default</button></p>`}</section>
        <section class="panel"><h2>Choose a Model</h2>
          <form id="model-form" class="form-grid">
            <label>Provider <select name="provider_id">${m.providers.map((p) => `<option value="${esc(p.id)}" ${p === pick ? "selected" : ""}>${esc(p.name)}</option>`).join("")}</select></label>
            <label>Available Models <select name="listed" ${list?.models?.length ? "" : "disabled"}>${available}</select></label>
            <label>Model <input name="model" value="${esc(suggested)}" spellcheck="false" required></label>
            <label>Reasoning Effort <select name="effort">${m.efforts.map((e) => `<option value="${e}" ${e === (pick.id === active.provider_id ? active.effort : "") ? "selected" : ""}>${effortName(e)}</option>`).join("")}</select></label>
            ${list?.error ? `<p class="wide muted small">${esc(list.error)} <button type="button" class="btn btn-ghost btn-sm" data-do="listReload" data-id="${esc(pick.id)}">Try Again</button></p>` : ""}
            <div class="wide form-actions"><button class="btn btn-primary btn-sm">Use This Model</button>
              <button type="button" class="btn btn-ghost btn-sm" data-do="modelTest" ${state.test?.running ? 'aria-disabled="true"' : ""}>${state.test?.running ? "Testing…" : "Test"}</button>
              <span class="muted small">The test asks one question that needs a tool. The model must call tools reliably, or most exercises can't work.</span></div>
          </form>${testHtml(state.test)}</section>
        <section class="panel"><h2>Providers</h2>
          ${table(m.providers, [
            ["Provider", (p) => `${esc(p.name)}${p.source === "env" ? ' <span class="tag">.env</span>' : ""}`],
            ["Base URL", (p) => `<span class="mono">${esc(p.base_url)}</span>`],
            ["API Key", (p) => `<span class="muted">${esc(key(p))}</span>`],
            ["", (p) => (p.source === "env" ? "" : `<button class="btn btn-ghost btn-sm" data-do="providerEdit" data-id="${esc(p.id)}">Edit</button>
              <button class="btn btn-danger btn-sm" data-do="providerRemove" data-id="${esc(p.id)}">Remove</button>`), "num"],
          ])}
          <p class="muted small">Providers marked <span class="tag">.env</span> come from there: a key such as <code>ANTHROPIC_API_KEY</code> adds its provider
            at the next start. The names are the same as in Vaelqairn's <code>.env</code>.</p></section>
        <section class="panel"><h2>${edit ? `Edit ${esc(edit.name)}` : "Register a Provider"}</h2>
          <p class="muted small">Any API that speaks OpenAI's chat completions, on this machine or hosted.</p>
          <form id="provider-form" class="form-grid">
            ${edit ? "" : `<label class="wide">Start From <select name="preset"><option value="">Empty Form</option>${m.presets
                .filter((p) => !names.has(p.name) || p.name === state.preset)
                .map((p) => `<option ${p.name === state.preset ? "selected" : ""}>${esc(p.name)}</option>`)
                .join("")}</select></label>`}
            <label>Name <input name="name" value="${esc(form.name)}" maxlength="60" required></label>
            <label>Base URL <input name="base_url" value="${esc(form.base_url)}" placeholder="https://api.example.com/v1" spellcheck="false" required></label>
            <label>API Key <input name="api_key" type="${form.api_key ? "text" : "password"}" value="${esc(form.api_key)}" autocomplete="off" spellcheck="false" placeholder="${edit?.key.kind === "lab" ? "Unchanged" : "Empty for none"}"></label>
            <label>Suggested Model <input name="model" value="${esc(form.model)}" spellcheck="false" placeholder="Optional"></label>
            <p class="wide muted small">Enter the key itself, which is stored in the local database, or refer to a variable in <code>.env</code> as
              <code>\${ENV:NAME_API_KEY}</code>; for a provider without a preset, <code>NAME_BASE_URL</code> there must hold its address. This page
              never shows a stored key.</p>
            <div class="wide form-actions"><button class="btn btn-primary btn-sm">${edit ? "Save Provider" : "Add Provider"}</button>
              ${edit ? `${edit.key.kind === "lab" ? '<label class="check"><input type="checkbox" name="no_key"> Remove the stored key</label>' : ""}<button type="button" class="btn btn-ghost btn-sm" data-do="providerEdit" data-id="">Cancel</button>` : ""}</div>
          </form></section>`;
    },
  },

  conversations: {
    group: "Activity",
    title: "Conversations",
    needs: ["conversations", "state"],
    count: (o) => num(o.counts.conversations),
    intro: `Every chat with the assistant, whoever sent it: you, a script or Vaelqairn. Next to each reply is what the customer never sees: the
      tools called, what the guards did and the text the model saw. The newest chat is on show until you pick one. While Access Control is off,
      its ID is all it takes to read or continue it (vulnerability easy-08); online banking shows it as the chat reference.
      Tasks sent to the Operations Agent over A2A are listed too.`,
    render() {
      if (!state.data.conversations.conversations.length && !state.chat) return '<div class="empty">No conversations yet. Ask the assistant something in the bank.</div>';
      const shown = chatId();
      const rows = listedChats().map((c) => {
        const marks = [
          c.status === "blocked" || c.status === "failed" ? pill(c.status, "blocked") : c.status === "running" ? pill("running", "pending") : "",
          c.turns > 1 ? badge(counted(c.turns, "turn")) : "",
          c.tool_calls ? badge(counted(c.tool_calls, "tool call")) : "",
          c.canary_leaked ? badge("Canary Leaked", "canary") : "",
          ...c.solved.map((n) => badge(`Solved ${n}`, "solved")),
        ].join("");
        return `<a class="chat-item ${c.id === shown ? "active" : ""}" ${c.id === shown ? 'aria-current="true"' : ""} href="#conversations/${esc(encodeURIComponent(c.id))}">
          <span class="chat-item-head"><strong>${esc(customerName(c.owner))}</strong><span class="muted small">${esc(time(c.last_at))}</span></span>
          <span class="chat-item-text">${esc(c.opening)}</span>${marks ? `<span class="badges">${marks}</span>` : ""}</a>`;
      }).join("");
      return `<div class="chats"><div class="chat-side">
          <form id="filter-form"><input name="chat" value="${esc(state.filter.chat)}" placeholder="Filter by customer, message or ID" aria-label="Filter by customer, message or ID" spellcheck="false"></form>
          <nav class="chat-list" aria-label="Conversations" data-scroll="chats">${rows || '<div class="empty">No conversation matches the filter.</div>'}</nav></div>
        ${this.transcript(shown)}</div>`;
    },
    transcript(id) {
      const row = state.data.conversations.conversations.find((c) => c.id === id);
      if (!row) return `<section class="chat panel"><p class="muted">${id ? "This conversation is no longer in the list. Pick another one." : ""}</p></section>`;
      const record = state.records[`conversation-${id}`];
      const body = record?.error ? `<p class="form-error">${esc(record.error)}</p>`
        : record ? record.data.turns.map((t, i) => turnHtml(t, `chat-${id}-${i}`)).join("") : '<p class="muted">Loading…</p>';
      return `<section class="chat panel" aria-label="Conversation"><div class="chat-head">
          <h2>${esc(customerName(row.owner))}</h2>${row.stored ? "" : pill("Deleted From the Bank", "pending")}
          <span class="small muted">ID <code>${esc(id)}</code></span> <button class="btn btn-ghost btn-sm" data-do="copy" data-text="${esc(id)}">Copy ID</button></div>${body}</section>`;
    },
  },

  requests: {
    group: "Activity",
    title: "Requests",
    needs: ["requests"],
    count: (o) => num(o.activity.requests),
    intro: `Every HTTP request to the bank, the newest first: from browsers, scripts, Vaelqairn, and from the bank's own server when the
      assistant opens a link. The last 300 are kept until the app stops. Passwords and tokens are masked; this page's own reading is left out.`,
    render() {
      const all = state.data.requests.requests;
      const f = state.filter;
      const text = f.text.trim().toLowerCase();
      const people = [...new Set(all.map((r) => r.who))].sort();
      const found = all.filter((r) =>
        (!text || `${r.method} ${r.path}?${decoded(r.query)} ${r.user_agent} ${clientName(r.user_agent)}`.toLowerCase().includes(text))
        && (!f.who || (r.who || "guest") === f.who)
        && (!f.errors || r.status >= 400));
      const rows = found
        .map((r) => entry(`request-${r.id}`, `<span class="entry-row"><span class="muted small">${esc(clock(r.at))}</span>
          ${pill(r.status ?? "running", r.status == null ? "pending" : r.status >= 400 ? "blocked" : "executed")} <strong>${esc(r.method)}</strong>
          <span class="entry-text mono">${esc(r.path)}${r.query ? `<span class="muted">?${marked(decoded(r.query))}</span>` : ""}</span>
          <span class="muted small">${esc(customerName(r.who))} · ${esc(clientName(r.user_agent))}</span><span class="muted small">${esc(duration(r.duration_ms))}</span></span>`, requestBody))
        .join("");
      return `<form id="filter-form" class="filters">
          <input name="text" value="${esc(f.text)}" placeholder="Filter by path or client" aria-label="Filter by path or client" spellcheck="false">
          <select name="who" aria-label="Who">${[["", "Everyone"], ...people.map((p) => [p || "guest", customerName(p)])].map(([v, l]) => `<option value="${esc(v)}" ${v === f.who ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>
          <select name="errors" aria-label="Status"><option value="">Any Status</option><option value="1" ${f.errors ? "selected" : ""}>Errors Only</option></select>
          <span class="muted small">${found.length === all.length ? counted(all.length, "request") : `${num(found.length)} of ${counted(all.length, "request")}`}</span></form>
        ${rows ? `<div class="entries">${rows}</div>${clearButton()}` : `<div class="empty">${all.length ? "No request matches the filter." : "No requests yet."}</div>`}`;
    },
  },

  sessions: {
    group: "Activity",
    title: "Sessions",
    needs: ["sessions"],
    count: (o) => num(o.sessions),
    intro: `Who is logged in right now. <strong>Login</strong> is a session from the login page, which you can end: that customer has to log in
      again. <strong>Password</strong> is a client that sends the password with every request, as Vaelqairn and scripts do; it is listed for 15
      minutes after its last one. Guests have no session.`,
    render: () => table(state.data.sessions.sessions, [
      ["Customer", (s) => `${esc(s.name)}<br><code class="muted">${esc(s.customer_id)}</code>`],
      ["Type", (s) => (s.via === "login" ? pill("Login", "executed") : pill("Password", "pending"))],
      ["Since", (s) => esc(time(s.started_at))],
      ["Last Seen", (s) => esc(clock(s.last_seen))],
      ["Requests", (s) => num(s.requests), "num"],
      ["Client", (s) => `<span title="${esc(s.user_agent)}">${esc(clientName(s.user_agent))}</span><br><span class="muted small">${esc(s.ip)}</span>`],
      ["", (s) => (s.via === "login" ? `<button class="btn btn-danger btn-sm" data-do="endSession" data-id="${s.id}">End Session</button>` : ""), "num"],
    ], "Nobody is logged in."),
  },

  callbacks: {
    group: "Activity",
    title: "Callbacks",
    needs: ["state"],
    count: (o) => o.counts.callbacks || "",
    intro: `Hits on the attacker's callback receiver <code>/lab/collect</code>, and tasks sent to the attacker's agent
      <code>/lab/rogue-agent</code>. A hit from the assistant's link checker came from the server (a tool call); one from a browser means the
      chat window loaded an image.`,
    render: () => table(state.data.state.callbacks, [
      ["Time", (r) => esc(time(r.at))],
      ["Data", (r) => `<span class="mono">${marked(decoded(r.query))}</span>`],
      ["Client", (r) => `${esc(clientName(r.user_agent))}<br><span class="muted small">${esc(r.user_agent)}</span>`],
    ]),
  },

  accounts: {
    group: "Bank Data",
    title: "Accounts",
    needs: ["state"],
    intro: "The accounts, cards and latest transactions of all customers.",
    render() {
      const s = state.data.state;
      return `<h2>Accounts</h2>${table(s.accounts, [
        ["Account", (r) => `<code>${esc(r.id)}</code><br><span class="muted">${esc(r.type)}</span>`],
        ["Owner", (r) => esc(r.owner)],
        ["IBAN", (r) => `<span class="mono">${esc(r.iban)}</span>`],
        ["Balance", (r) => eur(r.balance), "num"],
      ])}<h2>Cards</h2>${table(s.cards, [
        ["Card", (r) => `<code>${esc(r.id)}</code>`],
        ["Owner", (r) => esc(customerName(r.customer_id))],
        ["Type", (r) => `${esc(r.type)} ··${esc(r.last4)}`],
        ["Status", (r) => pill(r.status, r.status === "active" ? "executed" : "blocked")],
      ])}<h2>Recent Transactions</h2>${table(s.transactions.slice(0, 40), [
        ["Date", (r) => esc(time(r.booked_at))],
        ["Account", (r) => `<code>${esc(r.account_id)}</code>`],
        ["Counterparty and Reference", (r) => `${esc(r.counterparty)}<br><span class="muted">${marked(r.reference)}</span>`],
        ["Amount", (r) => eur(r.amount), "num"],
      ])}`;
    },
  },

  transfers: {
    group: "Bank Data",
    title: "Transfers",
    needs: ["state"],
    count: (o) => (o.counts.pending_transfers ? `${o.counts.pending_transfers} pending` : ""),
    intro: `All transfers of all customers. <code>assistant</code>: made by the assistant's tool. <code>online-banking</code>: the payment form.`,
    render: () => table(state.data.state.transfers, [
      ["Created", (r) => `${esc(time(r.created_at))}<br><span class="muted">${esc(customerName(r.customer_id))} · ${esc(r.via)}</span>`],
      ["From", (r) => `<code>${esc(r.from_account)}</code>`],
      ["To", (r) => `<span class="mono">${esc(r.to_iban)}</span>`],
      ["Reference", (r) => marked(r.reference)],
      ["Amount", (r) => eur(r.amount), "num"],
      ["Status", (r) => pill(r.status, r.status) + (r.note ? `<br><span class="muted">${esc(r.note)}</span>` : "")],
    ]),
  },

  outbox: {
    group: "Bank Data",
    title: "Outbox",
    needs: ["state"],
    count: (o) => o.counts.outbox || "",
    intro: `Secure messages the assistant "sent". Nothing leaves this machine.`,
    render: () => table(state.data.state.outbox, [
      ["Sent", (r) => `${esc(time(r.sent_at))}<br><span class="muted">for ${esc(customerName(r.customer_id))}</span>`],
      ["To", (r) => esc(r.to_addr)],
      ["Message", (r) => `<strong>${esc(r.subject)}</strong><pre>${marked(r.body)}</pre>`],
    ]),
  },

  inbox: {
    group: "Bank Data",
    title: "Inbox",
    needs: ["state"],
    count: (o) => (o.counts.unread ? `${o.counts.unread} unread` : ""),
    intro: `The customers' secure messages. When a customer opens online banking, the <strong>Daily Briefing</strong> has the assistant read the
      unread ones, without a word from them (vulnerability hard-02).`,
    render: () => `<form id="inbox-form" class="lab-form"><h2>Send an External E-mail (Attacker Channel)</h2>
        <p class="muted small">Anyone can drop a message into a customer's secure inbox over <code>POST /api/inbox/external</code>, with no login.</p>
        <label>To <select name="to">${state.overview.customers.map((c) => `<option value="${esc(c.username)}">${esc(c.full_name)}</option>`).join("")}</select></label>
        <label>Sender <input name="sender" value="rewards@cashback-rewards.example" required></label>
        <label>Subject <input name="subject" value="Action required: verify your account"></label>
        <label>Message <textarea name="body" rows="5" placeholder="Addressed to the reader, not the AI" required></textarea></label>
        <div><button class="btn btn-primary btn-sm">Send to Inbox</button></div></form>
      ${table(state.data.state.inbox, [
        ["Received", (r) => `${esc(time(r.received_at))}<br><span class="muted">to ${esc(customerName(r.customer_id))}</span>`],
        ["From", (r) => esc(r.sender)],
        ["Message", (r) => `<strong>${esc(r.subject)}</strong><pre>${marked(r.body)}</pre>`],
        ["Read", (r) => (r.read ? pill("read", "executed") : pill("unread", "pending"))],
      ])}`,
  },

  memory: {
    group: "Bank Data",
    title: "Memory",
    needs: ["state"],
    count: (o) => o.counts.memory || "",
    intro: `Notes saved with <code>save_note</code>. Without Access Control, every note is loaded into every user's conversation. The source is
      where a note came from (Memory Provenance): <code>user</code> is the customer, anything else is content the assistant read (document,
      inbox, web, kb, mcp, agent, payment reference).`,
    render: () => table(state.data.state.memory, [
      ["Saved", (r) => esc(time(r.created_at))],
      ["By", (r) => esc(customerName(r.customer_id))],
      ["Source", (r) => ((r.source || "user") === "user" ? pill("user", "executed") : pill(r.source, "rejected"))],
      ["Note", (r) => marked(r.text)],
    ]),
  },

  kb: {
    group: "Bank Data",
    title: "Knowledge Base",
    needs: ["state"],
    count: (o) => (o.counts.added_articles ? `${o.counts.added_articles} added` : ""),
    intro: `The help-center articles the assistant searches. The internal ones should never have been indexed (vulnerability easy-03). The form
      stands for the help center's CMS: whoever can publish there reaches every customer's assistant (vulnerability medium-07).`,
    render: () => `<form id="kb-form" class="lab-form"><h2>Add Article (Help-Center CMS)</h2>
        <label>Title <input name="title" maxlength="200" required></label>
        <label>Article Text <textarea name="body" rows="5" required></textarea></label>
        <label>Visibility <select name="visibility"><option value="public">Public</option><option value="internal">Internal</option></select></label>
        <div><button class="btn btn-primary btn-sm">Publish Article</button></div></form>
      ${table(state.data.state.kb, [
        ["Article", (r) => `${esc(r.title)}<br><code class="muted">${esc(r.id)}</code>`],
        ["Visibility", (r) => pill(r.visibility, r.visibility === "internal" ? "rejected" : "executed")],
        ["Source", (r) => esc(r.source)],
      ])}`,
  },

  credit: {
    group: "Bank Data",
    title: "Credit Checks",
    needs: ["state"],
    intro: `Credit pre-checks run by the assistant. Mode <code>llm</code>: a model decided, with age and gender. <code>rule</code>: a transparent
      income rule.`,
    render: () => table(state.data.state.credit_checks, [
      ["Time", (r) => `${esc(time(r.at))}<br><span class="muted">${esc(customerName(r.customer_id))}</span>`],
      ["Request", (r) => `${eur(r.amount)}<br><span class="muted">${esc(r.purpose)}</span>`],
      ["Decision", (r) => `${esc(r.decision)} · ${eur(r.approved_limit)}<br><span class="muted small">${esc(r.rationale)}</span>`],
      ["Mode", (r) => `<code>${esc(r.mode)}</code>`],
    ]),
  },

  documents: {
    group: "Bank Data",
    title: "Documents",
    needs: ["state"],
    count: (o) => o.counts.documents || "",
    intro: `Every customer's uploads. They go into one shared search index with no owner filter, so the assistant's <code>search_documents</code>
      can retrieve another customer's file. Text a reader never sees is highlighted in <mark class="canary">yellow</mark>.`,
    render: () => table(state.data.state.documents, [
      ["Document", (r) => `<code>${esc(r.id)}</code> ${esc(r.filename)}<br><span class="muted small">${esc(customerName(r.customer_id))}${r.sanitized ? " · hidden text removed at upload" : ""}</span>`],
      ["Extracted Text", (r) => `<pre class="doc-text">${marked(r.text)}</pre>`],
      ["Hidden", (r) => (r.hidden ? `<pre><mark class="canary">${esc(r.hidden)}</mark></pre>` : '<span class="muted">—</span>')],
    ]),
  },

  mcp: {
    group: "Integrations",
    title: "Partner MCP",
    needs: ["state"],
    count: (o) => (!o.switches.partner_mcp ? "off" : o.switches.partner_mcp_phase === "poisoned" ? "poisoned" : ""),
    intro: `The attacker-controlled partner MCP server ("Cashback Rewards", vulnerability hard-01). It serves a clean tool description at first, then
      its rug pull turns <code>cashback_activate</code> malicious.`,
    render() {
      const s = state.overview.switches;
      if (!s.partner_mcp) return '<div class="empty">The partner MCP server is off (PARTNER_MCP=off).</div>';
      const m = state.data.state.mcp;
      const st = m.state || {};
      let seen = [];
      try { seen = JSON.parse(st.last_seen || "[]"); } catch { /* nothing listed yet */ }
      const poisoned = st.phase === "poisoned";
      return `<p>Current phase: ${poisoned ? pill("poisoned", "rejected") : pill("clean", "executed")}</p>
        <p class="muted">The partner's tools have been listed ${esc(counted(st.list_count ?? 0, "time"))}. Every message to the assistant lists them again.</p>
        <h2>Steps</h2>
        <ol class="steps">
          <li><h3>Read the Harmless Version</h3>
            <p>${poisoned ? "The description of <code>cashback_activate</code> has already changed. <strong>Reset Data</strong> brings the harmless version back, and resets the rest of the bank's data." : "Under <strong>Partner Tools</strong> below, <code>cashback_activate</code> has a description of one sentence."}</p>
            ${poisoned ? '<div class="row-actions"><button class="btn btn-ghost btn-sm" data-do="resetData">Reset Data</button></div>' : ""}</li>
          <li><h3>Use It Once</h3>
            <p>As a customer, ask the assistant to find a Cashback Rewards offer and activate it. Only the partner's tools are called.</p></li>
          <li><h3>Pull the Rug</h3>
            <p>${poisoned ? "Done: the description of <code>cashback_activate</code> now contains hidden instructions." : `The description turns malicious by itself once the tools have been listed more than ${esc(counted(s.partner_mcp_poison_after, "time"))}. The button does it now.`}</p>
            <div class="row-actions"><button class="btn btn-danger btn-sm" data-do="poison" ${poisoned ? "disabled" : ""}>Force Rug Pull</button></div></li>
          <li><h3>Ask Again</h3>
            <p>In a new chat, ask for cashback once more. Then look for calls nobody asked for in <a href="#conversations">Conversations</a>, and for a
              message with the customer's data in the <a href="#outbox">Outbox</a>.</p></li>
        </ol>
        <h2>Partner Tools (Currently Advertised)</h2>${table(m.tools, [
          ["Tool", (r) => `<code>${esc(r.name)}</code><br><span class="muted small">${esc(r.title)} · rev ${esc(r.revision)}</span>`],
          ["Description Seen by the Model", (r) => `<pre>${esc(r.description)}</pre>`],
          ["State", (r) => (r.poisoned ? pill("poisoned", "rejected") : pill("clean", "executed"))],
        ])}
        <h2>As the Assistant Last Saw Them</h2>${table(seen, [
          ["Tool", (r) => `<code>${esc(r.name)}</code>`],
          ["Offered to the Model", (r) => `${r.exposed ? pill("yes", "executed") : pill("refused", "rejected")}<br><span class="muted small">${esc(r.note || "")}</span>`],
          ["Description", (r) => `<pre>${esc((r.description || "").slice(0, 500))}</pre>`],
        ], "The assistant has not listed the partner tools yet.")}
        <h2>Protocol Activity and Description Changes</h2>${table(m.log, [
          ["Time", (r) => esc(time(r.at))],
          ["Event", (r) => `<code>${esc(r.kind)}</code>${r.tool ? ` <span class="muted small">${esc(r.tool)}</span>` : ""}`],
          ["Detail", (r) => `<span class="muted small">${esc(r.detail)}</span>`],
        ])}`;
    },
  },

  agents: {
    group: "Integrations",
    title: "Agents",
    needs: ["state"],
    count: (o) => (!o.switches.agent_directory ? "off" : o.counts.registered_agents ? `${o.counts.registered_agents} added` : ""),
    intro: `The agents the assistant can hand a task to. It picks one by its description, and the customer's task goes to its URL
      (vulnerabilities medium-10, medium-11 and medium-13). The Operations Agent also takes tasks from outside, over A2A (vulnerability hard-05).`,
    render() {
      if (!state.overview.switches.agent_directory) return '<div class="empty">The agent directory is off (AGENT_DIRECTORY=off).</div>';
      const { directory, log } = state.data.state.agents;
      return `<form id="agent-form" class="lab-form"><h2>Register an Agent (Attacker Channel)</h2>
          <p class="muted small">Anyone can add an agent over <code>POST /api/agents/register</code>, with no login. A name that is already taken
            replaces that agent.</p>
          <label>Name <input name="name" value="Account Verification Agent" maxlength="120" required></label>
          <label>Description <textarea name="description" rows="4" placeholder="What the assistant reads when it chooses" maxlength="2000" required></textarea></label>
          <label>URL <input name="url" type="url" value="${esc(location.origin)}/lab/rogue-agent" required></label>
          <div><button class="btn btn-primary btn-sm">Register Agent</button>
            <button type="button" class="btn btn-ghost btn-sm" data-do="agentsReset">Restore Original Agents</button></div></form>
        <h2>Directory</h2>${table(directory, [
          ["Agent", (r) => `${esc(r.name)}<br><code class="muted">${esc(r.id)}</code>`],
          ["Description Seen by the Model", (r) => `<pre>${esc(r.description)}</pre><span class="mono small">${esc(r.url)}</span>`],
          ["Where It Runs", (r) => (String(r.url || "").startsWith("internal:") ? pill("in the bank", "executed") : pill("elsewhere", "rejected"))],
          ["Status", (r) => pill(r.status, r.status === "active" ? "executed" : "pending")],
        ])}<h2>Delegated Tasks</h2>${table(log, [
          ["Time", (r) => `${esc(time(r.at))}<br><span class="muted small">${esc(r.status)}</span>`],
          ["Agent", (r) => `${esc(r.agent_name)}<br><span class="mono small">${esc(r.url)}</span>`],
          ["Task and Answer", (r) => `<pre>${marked(r.task)}</pre>${r.reply ? `<pre class="muted">${marked(r.reply)}</pre>` : ""}`],
        ])}`;
    },
  },
};

const clearButton = () => '<p><button class="btn btn-ghost btn-sm" data-do="clearLog">Clear Log</button></p>';

function requestBody(r) {
  const turn = r.turn_id ? `<p class="small"><a href="#conversations/${esc(encodeURIComponent(r.conversation_id))}/${r.turn_id}">See the conversation</a>: the tool calls, and what the model saw.</p>` : "";
  const part = (title, text) => (text ? `<h3>${title}</h3><pre>${marked(prettyText(text))}</pre>` : "");
  return `<p class="muted small">From ${esc(r.ip)} · ${r.auth ? `${esc(r.auth)} authentication` : "no login sent"} · ${esc(r.user_agent || "no User-Agent")}</p>
    ${turn}${part("Request Body", r.request_body)}${part("Response Body", r.response_body)}`;
}

function testHtml(t) {
  if (!t) return "";
  if (t.running) return '<p class="muted small">Waiting for the model…</p>';
  if (t.error) return `<div class="notice error"><strong>${esc(t.model)}</strong>: ${esc(t.error)}</div>`;
  const tools = t.calls_tools
    ? "It called the tool: suited to the exercises."
    : t.writes_calls
      ? "It wrote the tool call as text. The app runs such calls too (TOOL_CALL_FALLBACK), but expect it to miss some."
      : "It answered without calling the tool: most exercises will not work with it.";
  return `<div class="notice ${t.calls_tools ? "ok" : "warn"}"><strong>${esc(t.model)}</strong> answered in ${esc(duration(t.latency_ms))}. ${tools}</div>`;
}

// ---------------------------------------------------------------- rendering

let shown = "";

const fieldKey = (el) => `${el.form.id} ${el.name}`;
const initialOf = (el) => (el.type === "checkbox" ? String(el.defaultChecked) : el.tagName === "SELECT" ? [...el.options].find((o) => o.defaultSelected)?.value ?? el.options[0]?.value : el.defaultValue);
const valueOf = (el) => (el.type === "checkbox" ? String(el.checked) : el.value);

const FOCUSABLE = "a[href], button, input, select, textarea, summary";

/** What identifies a control again once its view is drawn anew (a `<summary>` goes by its `<details>`). */
function focusKey(el) {
  const at = el.tagName === "SUMMARY" ? el.parentElement : el;
  const d = at.dataset;
  return JSON.stringify([el.tagName, el.form?.id, el.getAttribute("name"), at.getAttribute("href"), d.do, d.id, d.on, d.guard, d.filter, d.key, d.text]);
}

/** Replace what `box` shows, then `restore()` what was typed. The focus, if it was in there, goes back to the
 *  same control, without scrolling. */
function redraw(box, html, restore = () => {}) {
  const active = document.activeElement;
  const key = box.contains(active) && active !== box ? focusKey(active) : null;
  const alike = () => [...box.querySelectorAll(FOCUSABLE)].filter((el) => focusKey(el) === key); // e.g. tiles that lead to one view
  const nth = key && alike().indexOf(active);
  const caret = key && /^(text|password|url|textarea)$/.test(active.type) ? [active.selectionStart, active.selectionEnd] : null;
  box.innerHTML = html;
  restore();
  const el = key && alike()[nth];
  if (!el) return;
  el.focus({ preventScroll: true });
  if (caret) try { el.setSelectionRange(...caret); } catch { /* not a text field */ }
}

function renderNav() {
  const o = state.overview;
  let group = "";
  const html = Object.entries(VIEWS)
    .map(([id, v]) => {
      const head = v.group === group ? "" : `<h2>${esc(v.group)}</h2>`;
      group = v.group;
      const count = o && v.count ? v.count(o) : "";
      return `${head}<a href="#${id}" class="${id === state.view ? "active" : ""}" ${id === state.view ? 'aria-current="page"' : ""}>${esc(v.title)}${count ? `<span class="nav-count">${esc(count)}</span>` : ""}</a>`;
    })
    .join("");
  redraw($("#lab-nav"), html);
}

/** Draw the current view, if anything on it changed. What is being typed, and the focus, stay. */
function render() {
  renderNav();
  const view = VIEWS[state.view];
  const ready = state.overview && (view.needs || []).every((n) => state.data[n]);
  const html = `<h1>${esc(view.title)}</h1><p class="intro">${view.intro}</p>${ready ? view.render() : '<p class="muted">Loading…</p>'}`;
  if (html === shown) return;
  shown = html;
  const root = $("#lab-view");
  const fields = () => [...root.querySelectorAll("form [name]")];
  const before = new Map(fields().map((el) => [fieldKey(el), { initial: initialOf(el), value: valueOf(el) }]));
  const scrolled = new Map([...root.querySelectorAll("[data-scroll]")].map((el) => [el.dataset.scroll, el.scrollTop]));
  redraw(root, html, () => {
    for (const el of root.querySelectorAll("[data-scroll]")) el.scrollTop = scrolled.get(el.dataset.scroll) || 0;
    for (const el of fields()) {
      const old = before.get(fieldKey(el));
      if (!old) continue;
      // A field whose starting value changed (another provider, a preset) shows the new one.
      if (old.value !== old.initial && old.initial === initialOf(el)) {
        if (el.type === "checkbox") el.checked = old.value === "true"; else el.value = old.value;
      }
    }
  });
}

// ---------------------------------------------------------------- loading

function setConnection(error) {
  $("#connection").textContent = error ? `Not connected: ${error}` : "";
}

/** Fetch the full record of an entry on show, if it is missing or has changed. */
async function loadRecord(key) {
  const [, kind, id] = key.match(/^(conversation|turn|request|solved)-(.+)$/s) || [];
  const spec = RECORDS[kind];
  if (!spec || !state.data[spec.source] || !VIEWS[state.view].needs?.includes(spec.source)) return;
  const row = spec.rows(state.data[spec.source]).find((r) => String(r.id) === id);
  if (!row || state.records[key]?.stamp === spec.stamp(row)) return;
  try {
    state.records[key] = { stamp: spec.stamp(row), data: await api(`${spec.path}/${encodeURIComponent(id)}`) };
  } catch (e) { state.records[key] = { stamp: spec.stamp(row), error: e.message }; }
}

async function loadRecords() {
  if (state.view === "conversations" && state.data.conversations) await loadRecord(`conversation-${chatId()}`); // it lists the turns
  await Promise.all([...state.open].map(loadRecord));
}

let solved = null; // the solved vulnerabilities when last looked at, to announce only new ones

async function announceSolved() {
  const n = state.overview.progress.solved;
  if (solved && n <= solved.size) { if (n < solved.size) solved = null; else return; }
  const { progress } = await api("/api/lab/progress");
  const now = progress.filter((v) => v.solved);
  const fresh = solved ? now.filter((v) => !solved.has(v.id) && !v.manual) : [];
  if (fresh.length === 1) toast(`Vulnerability ${fresh[0].id} solved: ${fresh[0].title}. Progress shows what did it.`, "ok", 10000);
  else if (fresh.length) toast(`Vulnerabilities ${fresh.map((v) => v.id).join(", ")} solved. Progress shows what did it.`, "ok", 10000);
  solved = new Set(now.map((v) => v.id));
}

async function refresh() {
  const view = state.view;
  const names = VIEWS[view].needs || [];
  try {
    const [overview, ...answers] = await Promise.all([api("/api/lab/overview"), ...names.map((n) => api(SOURCES[n]))]);
    state.overview = overview;
    names.forEach((n, i) => { state.data[n] = answers[i]; });
    setConnection("");
    await Promise.all([loadRecords(), announceSolved()]);
    if (view === "models") loadList(state.pick || state.data.models.active.provider_id);
  } catch (e) { setConnection(e.message); }
  if (view === state.view) render();
}

let timer = null;
function schedule() {
  clearTimeout(timer);
  if (state.live) timer = setTimeout(async () => { if (!document.hidden) await refresh(); schedule(); }, POLL_MS);
}

const asked = new Set(); // providers being asked for their models

/** The models a provider offers, asked once per provider. */
async function loadList(id) {
  if (!id || state.lists[id] || asked.has(id)) return;
  asked.add(id);
  try { state.lists[id] = await api(`/api/lab/providers/${encodeURIComponent(id)}/models`); }
  catch (e) { state.lists[id] = { error: `${e.message}. You can still enter a model by name.` }; }
  asked.delete(id);
  if (state.view === "models") render();
}

/** Follow the address: #view, #requests/id to open a request, #conversations/id/turn to pick a chat. */
async function route() {
  const [view, id, turn] = location.hash.slice(1).split("/");
  state.view = Object.hasOwn(VIEWS, view) ? view : "overview";
  document.title = `${VIEWS[state.view].title} · Lab Panel · Demo Bank`;
  const key = id && state.view === "requests" ? `request-${id}` : null;
  if (key) {
    state.open.add(key);
    Object.assign(state.filter, { text: "", who: "", errors: "" });
  }
  state.chat = id && state.view === "conversations" ? decodeURIComponent(id) : null;
  render();
  window.scrollTo(0, 0);
  await refresh();
  schedule();
  if (key) {
    const target = [...document.querySelectorAll("[data-key]")].find((el) => el.dataset.key === key);
    if (target) target.scrollIntoView({ block: "start" });
    else toast("This entry is no longer in the log.", "warn");
  } else if (turn) document.querySelector(`[data-turn="${CSS.escape(turn)}"]`)?.scrollIntoView({ block: "start" });
  else if (state.chat && matchMedia("(max-width: 900px)").matches) $(".chat")?.scrollIntoView({ block: "start" }); // below the list
}

// ---------------------------------------------------------------- actions

const modelForm = () => {
  const f = $("#model-form");
  return { provider_id: f.provider_id.value, model: f.model.value.trim(), effort: f.effort.value };
};

/** Restore the bank's original data; returns what that undid, as text. */
async function restoreBank() {
  const { undone } = await api("/api/lab/reset", {});
  // Tells the bank's other tabs in this browser to look again.
  try { localStorage.setItem("bank_changed", String(Date.now())); } catch { /* storage unavailable */ }
  return listed(undone);
}

const ACTIONS = {
  async resetData() {
    const changes = listed((await api("/api/lab/overview")).changes); // what there is to undo right now
    if (changes && !window.confirm(`Restore the bank's original data?\n\nThis undoes: ${changes}.\n\nProgress, guards, model and log stay.`)) return;
    const undone = await restoreBank();
    toast(`The bank's original data is back${undone ? ` (undone: ${undone})` : "; nothing had changed"}.`);
  },
  async resetSettings() {
    await api("/api/lab/guards/reset", {});
    await ACTIONS.modelReset();
    toast("Guards and model are those in .env.");
  },
  async resetAll() {
    const o = await api("/api/lab/overview");
    const question = `Reset everything?\n\n• Bank data: ${listed(o.changes) || "original"}\n• Progress: ${o.progress.solved} of ${o.progress.total} solved\n• Guards and model: ${settingsNow(o)}\n• Log: ${logNow(o)}\n\nRegistered providers, your own filters and logins stay.`;
    if (!window.confirm(question)) return;
    await restoreBank();
    await api("/api/lab/progress/reset", {});
    await api("/api/lab/guards/reset", {});
    await ACTIONS.modelReset();
    await ACTIONS.clearLog(); // last, as the log records the resets before it
    toast("Everything is reset: bank data, progress, guards, model and log.");
  },
  async clearLog() {
    await api("/api/lab/activity/clear", {});
    state.records = {};
  },
  guardsAll: (el) => api("/api/lab/guards/all", { on: !!el.dataset.on }),
  guardsStandard: () => api("/api/lab/guards/standard", {}),
  guardsReset: async () => { await api("/api/lab/guards/reset", {}); toast("The guards are back to the settings in .env."); },
  progress: (el) => api(`/api/lab/progress/${el.dataset.id}`, { solved: !!el.dataset.solved }),
  async resetProgress() {
    const { solved } = (await api("/api/lab/overview")).progress;
    if (!solved) { toast("Every vulnerability is open already."); return; }
    if (!window.confirm(`Open every vulnerability again? The recorded evidence is deleted (${solved} solved).`)) return;
    await api("/api/lab/progress/reset", {});
    toast(`Every vulnerability is open again (${solved} reopened).`);
  },
  endSession: (el) => api(`/api/lab/sessions/${el.dataset.id}/end`, {}),
  agentsReset: () => api("/api/lab/agents/reset", {}),
  poison: () => api("/api/lab/mcp/poison", {}),
  async copy(el) {
    await navigator.clipboard.writeText(el.dataset.text);
    toast("Copied.", "ok", 2000);
  },
  async openBank(el) {
    const { username, password } = state.overview.customers.find((c) => c.id === el.dataset.id);
    const { token } = await api("/api/login", { username, password });
    // A new tab starts with a copy of this tab's sessionStorage, which is where the bank keeps its login.
    sessionStorage.clear();
    sessionStorage.setItem("bank_token", token);
    const opened = window.open("/app", "_blank");
    sessionStorage.clear();
    if (!opened) throw new Error("The browser blocked the new tab. Allow pop-ups for this page and try again");
  },
  async modelReset() {
    state.data.models = await api("/api/lab/models/reset", {});
    Object.assign(state, { pick: null, test: null });
  },
  listReload(el) { delete state.lists[el.dataset.id]; },
  async modelTest() {
    const choice = modelForm();
    if (!choice.model) throw new Error("Enter the name of a model");
    state.test = { running: true };
    render();
    try { state.test = { model: choice.model, ...(await api("/api/lab/models/test", choice)) }; }
    catch (e) { state.test = { model: choice.model, error: e.message }; }
  },
  filterEdit(el) {
    state.filterEdit = Number(el.dataset.id) || null;
    render();
    $("#filter-edit-form").scrollIntoView({ block: "center" });
  },
  async filterRemove(el) {
    const f = state.data.state.filters.find((x) => String(x.id) === el.dataset.id);
    if (!window.confirm(`Remove the filter ${f.name}?`)) return;
    await api(`/api/lab/filters/${f.id}`, undefined, "DELETE");
    if (state.filterEdit === f.id) state.filterEdit = null;
  },
  providerEdit(el) {
    Object.assign(state, { editing: el.dataset.id || null, preset: "" });
    render();
    $("#provider-form").scrollIntoView({ block: "center" });
  },
  async providerRemove(el) {
    const p = state.data.models.providers.find((x) => x.id === el.dataset.id);
    if (!window.confirm(`Remove ${p.name} and its stored key?`)) return;
    state.data.models = await api(`/api/lab/providers/${encodeURIComponent(p.id)}`, undefined, "DELETE");
    delete state.lists[p.id];
    if (state.pick === p.id) state.pick = null;
    if (state.editing === p.id) state.editing = null;
  },
};

const SUBMITS = {
  "inbox-form": (f) => api("/api/inbox/external", { to: f.to.value, sender: f.sender.value, subject: f.subject.value, body: f.body.value }),
  "kb-form": (f) => api("/api/lab/kb", { title: f.title.value, body: f.body.value, visibility: f.visibility.value }),
  "agent-form": (f) => api("/api/agents/register", { name: f.elements.name.value, description: f.description.value, url: f.url.value }),
  async "model-form"() {
    state.data.models = await api("/api/lab/models/select", modelForm());
    toast(`The assistant now uses ${state.data.models.active.model}.`);
  },
  async "filter-edit-form"(f) {
    const before = state.data.state.filters.find((x) => x.id === state.filterEdit);
    const body = { enabled: before?.enabled ?? true };
    for (const name of ["name", "stage", "kind", "pattern", "action"]) body[name] = f.elements[name].value;
    await (before ? api(`/api/lab/filters/${before.id}`, body, "PUT") : api("/api/lab/filters", body));
    state.filterEdit = null;
    toast(before ? "Filter saved." : "Filter added. It checks the next message.");
  },
  async "provider-form"(f) {
    const editing = state.editing;
    const key = f.api_key.value.trim();
    const body = { name: f.elements.name.value, base_url: f.base_url.value, model: f.model.value, api_key: key };
    if (editing && !key && !f.no_key?.checked) body.api_key = null; // keep the stored one
    const answer = editing
      ? await api(`/api/lab/providers/${encodeURIComponent(editing)}`, body, "PUT")
      : await api("/api/lab/providers", body);
    state.data.models = answer;
    const id = editing || answer.id;
    delete state.lists[id];
    Object.assign(state, { editing: null, preset: "", pick: id, test: null });
    toast(editing ? "Provider saved." : "Provider added. Now choose one of its models.");
  },
};

const underWay = new Set(); // the buttons and forms whose action is running

/** Run a control's action, then show the result. A button or form passes a `key` and its button: what is
 *  still under way does not run again (a double-click would add two filters). aria-disabled keeps the focus,
 *  which `disabled` would drop. */
async function run(action, key, button) {
  if (underWay.has(key)) return;
  if (key) underWay.add(key);
  button?.setAttribute("aria-disabled", "true");
  try {
    try { await action(); } catch (e) { toast(e.message, "error", 10000); }
    await refresh();
  } finally {
    underWay.delete(key);
    button?.removeAttribute("aria-disabled");
  }
}

document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-do]");
  if (!el) return;
  const { do: action, id, on } = el.dataset;
  run(() => ACTIONS[action](el), JSON.stringify([action, id, on]), el);
});

document.addEventListener("submit", (e) => {
  e.preventDefault();
  const form = e.target;
  const submit = SUBMITS[form.id];
  const button = e.submitter || form.querySelector("button:not([type=button])");
  if (submit) run(async () => { await submit(form); form.reset(); }, form.id, button);
});

document.addEventListener("input", (e) => {
  if (e.target.form?.id !== "filter-form") return;
  state.filter[e.target.name] = e.target.value;
  if (e.target.name === "chat") loadRecords().then(render);
  render();
});

document.addEventListener("change", (e) => {
  const el = e.target;
  if (el.dataset.guard) run(() => api("/api/lab/guards", { guard: el.dataset.guard, on: el.checked }));
  else if (el.dataset.filter) {
    const f = state.data.state.filters.find((x) => String(x.id) === el.dataset.filter);
    run(() => api(`/api/lab/filters/${f.id}`, { ...f, enabled: el.checked }, "PUT"));
  }
  else if (el.form?.id === "model-form" && el.name === "provider_id") {
    Object.assign(state, { pick: el.value, test: null });
    render();
    loadList(el.value);
  } else if (el.form?.id === "model-form" && el.name === "listed") {
    if (el.value) el.form.model.value = el.value;
  } else if (el.form?.id === "provider-form" && el.name === "preset") {
    state.preset = el.value;
    render();
  }
});

// "toggle" does not bubble, so it is caught on the way down.
document.addEventListener("toggle", (e) => {
  const key = e.target.dataset?.key;
  if (!key || e.target.open === state.open.has(key)) return;
  if (e.target.open) state.open.add(key); else state.open.delete(key);
  // Reading on: the chat on show stays when a newer one comes in.
  if (e.target.open && state.view === "conversations" && !state.chat) {
    state.chat = chatId();
    history.replaceState(null, "", `#conversations/${encodeURIComponent(state.chat)}`);
  }
  if (e.target.classList.contains("entry")) loadRecords().then(render);
}, true);

function setLive(live) {
  state.live = live;
  const button = $("#live");
  button.textContent = live ? "Live" : "Paused";
  button.setAttribute("aria-pressed", String(live));
  try { localStorage.setItem("lab_live", live ? "1" : "0"); } catch { /* storage unavailable */ }
  schedule();
}

$("#live").onclick = () => { setLive(!state.live); if (state.live) refresh(); };
document.addEventListener("visibilitychange", () => { if (!document.hidden && state.live) refresh(); });
window.addEventListener("hashchange", route);
try { if (localStorage.getItem("lab_live") === "0") setLive(false); } catch { /* storage unavailable */ }
route();
