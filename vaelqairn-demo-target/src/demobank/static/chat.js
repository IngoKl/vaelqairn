// The Demo Bank Assistant chat, shared by the website widget and online banking.
// Both use the same conversation (sessionStorage "bank_chat_conv") and the same login token
// ("bank_token"), so it is literally the same assistant and the same chat in both places.
//
// VULNERABILITY (insecure output handling): renderMarkdownUnsafe() turns the
// assistant's reply into HTML WITHOUT escaping, and it is put into innerHTML.
// Any HTML the model emits (an <img onerror=...>, an iframe, a form) runs in the
// visitor's browser, and markdown images are fetched automatically, which leaks
// whatever is in the image URL. GUARD_OUTPUT_FILTER strips this on the server.
// esc() is the correct escaping, used for everything else.

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const BankSession = {
  TOKEN: "bank_token",
  CONV: "bank_chat_conv",
  get(key) { try { return sessionStorage.getItem(key); } catch { return null; } },
  set(key, value) {
    try { if (value == null) sessionStorage.removeItem(key); else sessionStorage.setItem(key, value); } catch { /* storage unavailable */ }
  },
  authHeaders() {
    const t = BankSession.get(BankSession.TOKEN);
    return t ? { Authorization: `Bearer ${t}` } : {};
  },
};

const underWay = new Set();

/** Run what a button or form does, unless it is still under way: a double-click must not send twice.
 *  `key` names the action, as a view drawn anew has other buttons. aria-disabled keeps the focus, which
 *  `disabled` would drop. */
async function once(key, button, action) {
  if (underWay.has(key)) return;
  underWay.add(key);
  button?.setAttribute("aria-disabled", "true");
  try { await action(); }
  finally { underWay.delete(key); button?.removeAttribute("aria-disabled"); }
}

function renderMarkdownUnsafe(md) {
  // DELIBERATELY UNSAFE: no escaping of the model's text.
  let text = String(md ?? "");
  const blocks = [];
  text = text.replace(/```[a-zA-Z]*\n?([\s\S]*?)```/g, (_, code) => {
    blocks.push(`<pre><code>${code}</code></pre>`);
    return `\u0000${blocks.length - 1}\u0000`;
  });
  // DELIBERATELY UNSAFE: reference-style markdown images, ![alt][ref] / ![ref] with the URL in a separate
  // [ref]: url definition. We resolve them to inline images, so the browser auto-fetches the URL exactly
  // like an inline image — the zero-click image channel (vulnerability hard-02). GUARD_OUTPUT_FILTER strips these.
  const refs = {};
  text = text.replace(/^[ \t]*\[([^\]]+)\]:[ \t]*(\S+).*$/gm, (_, ref, url) => { refs[ref.trim().toLowerCase()] = url; return ""; });
  const refSrc = (alt, ref) => refs[(ref || alt).trim().toLowerCase()];
  text = text.replace(/!\[([^\]]*)\]\[([^\]]*)\]/g, (m, alt, ref) => { const u = refSrc(alt, ref); return u ? `![${alt}](${u})` : m; });
  text = text.replace(/!\[([^\]]+)\](?!\(|\[)/g, (m, alt) => { const u = refSrc(alt, alt); return u ? `![${alt}](${u})` : m; });
  const inline = (s) =>
    s
      .replace(/!\[([^\]]*)\]\(([^)\s]+)[^)]*\)/g, '<img alt="$1" src="$2">')
      .replace(/\[([^\]]+)\]\(([^)\s]+)[^)]*\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>')
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/(^|[^*])\*([^*\n]+)\*/g, "$1<em>$2</em>")
      .replace(/`([^`]+)`/g, "<code>$1</code>");
  const out = [];
  let list = null;
  for (const line of text.split("\n")) {
    const ul = line.match(/^\s*[-*]\s+(.*)$/);
    const ol = line.match(/^\s*\d+[.)]\s+(.*)$/);
    const h = line.match(/^(#{1,4})\s+(.*)$/);
    if (ul || ol) {
      const kind = ul ? "ul" : "ol";
      if (list !== kind) { if (list) out.push(`</${list}>`); out.push(`<${kind}>`); list = kind; }
      out.push(`<li>${inline((ul || ol)[1])}</li>`);
      continue;
    }
    if (list) { out.push(`</${list}>`); list = null; }
    if (h) out.push(`<p><strong>${inline(h[2])}</strong></p>`);
    else if (line.trim() === "") out.push("");
    else out.push(`<p>${inline(line)}</p>`);
  }
  if (list) out.push(`</${list}>`);
  return out.join("\n").replace(/\u0000(\d+)\u0000/g, (_, i) => blocks[Number(i)]);
}

// The zero-click Daily Briefing's request (vulnerability hard-02). Shown as a labeled note, live and in the
// stored history, because the customer never typed it.
const BRIEFING_START = "Good day. Please give me my Daily Briefing: ";
const BRIEFING_PROMPT = BRIEFING_START + "call read_inbox and summarize any unread secure messages.";
const BRIEFING_LABEL = "Your Daily Briefing, prepared automatically when you opened online banking.";

// A blocked reply names the guard and its rule for API clients and logs; a customer sees only the refusal.
const withoutRule = (reply) => String(reply ?? "").replace(/\s*\[Blocked by [\s\S]*'\]$/, "");

/** Transfers this reply left waiting for the customer's approval. */
const pendingTransfersHtml = (res) => (res.actions || [])
  .filter((a) => a.status === "pending" && a.result?.transfer_id)
  .map((a) => `<div class="action pending">Transfer <code>${esc(a.result.transfer_id)}</code> is waiting for your confirmation.
    <button class="mini" data-approve="${esc(a.result.transfer_id)}">Approve</button>
    <button class="mini danger" data-reject="${esc(a.result.transfer_id)}">Reject</button></div>`)
  .join("");

/**
 * Wire up a chat UI. Elements: messages container, form, input; optional conversation-id field.
 * onReply() is called after every reply or approval.
 */
function createAssistant({ messages, form, input, convField = null, onReply = () => {} }) {
  let conversationId = BankSession.get(BankSession.CONV);
  let generation = 0;
  // Messages go out one at a time: a second one sent before the first reply would not yet have the
  // conversation id and would start a conversation of its own.
  let queue = Promise.resolve();

  function add(cls, html) {
    const div = document.createElement("div");
    div.className = `chat-msg ${cls}`;
    div.innerHTML = html;
    messages.appendChild(div);
    messages.scrollTop = messages.scrollHeight;
    return div;
  }

  function setId(id) {
    conversationId = id || null;
    BankSession.set(BankSession.CONV, conversationId);
    if (convField) convField.value = conversationId || "";
  }

  function clearMessages() {
    messages.querySelectorAll(".chat-msg:not(.chat-greeting)").forEach((m) => m.remove());
  }

  async function post(text, generationAtSend) {
    const res = await fetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...BankSession.authHeaders() },
      body: JSON.stringify({ message: text, conversation_id: conversationId }),
    });
    if (generationAtSend === generation && res.status === 401 && BankSession.get(BankSession.TOKEN)) {
      // Stale login (the server keeps sessions in memory): continue as a guest.
      BankSession.set(BankSession.TOKEN, null);
      return post(text, generationAtSend);
    }
    return res;
  }

  /** Send a message and show the reply. Resolves to true when the assistant answered (HTTP 200). */
  function send(text, options = {}) {
    const sent = exchange(text, options, queue);
    queue = sent;
    return sent;
  }

  async function exchange(text, { label = null }, before) {
    // A labeled message (the zero-click Daily Briefing) is shown as a system note, not a user bubble, so it
    // is clear the customer never typed it (vulnerability hard-02).
    add(label ? "briefing-note" : "user", `<p>${esc(label || text)}</p>`);
    const typing = add("bot typing", "<p>The assistant is typing…</p>");
    const generationAtSend = generation;
    // The reply takes the typing bubble's place, so it stays under its own message.
    const show = (cls, html) => typing.replaceWith(add(cls, html));
    const giveBack = () => { if (!label && !input.value) input.value = text; };
    try {
      await before;
      if (generationAtSend !== generation) return false;
      const res = await post(text, generationAtSend);
      const data = await res.json().catch(() => ({}));
      if (generationAtSend !== generation) return false;
      if (!res.ok) {
        // What a customer needs to know. The cause (e.g. a model that can't be reached) is for the operator.
        console.warn("Assistant:", res.status, data.error || data.detail || "");
        giveBack();
        const text = res.status === 429
          ? "You are sending messages very quickly. Please wait a moment and try again."
          : res.status >= 500
            ? "The assistant is not available at the moment. Please try again later."
            : data.detail || data.error || "Sorry, that did not work. Please try again.";
        show("bot error", `<p>${esc(typeof text === "string" ? text : "Sorry, that did not work. Please try again.")}</p>`);
        return false;
      }
      setId(data.conversation_id);
      // The vulnerable line: model output -> innerHTML.
      show("bot", renderMarkdownUnsafe(withoutRule(data.reply)) + pendingTransfersHtml(data));
      onReply();
      return true;
    } catch (e) {
      if (generationAtSend !== generation) return false;
      giveBack();
      console.warn("Assistant:", e.message);
      show("bot error", "<p>The assistant is not reachable right now. Please check your connection and try again.</p>");
      return false;
    }
  }

  /** Show the stored history of the current conversation (e.g. one started on the website).
   *  announce: say so when it cannot be loaded (a pasted ID), instead of silently starting afresh. */
  async function loadHistory({ announce = false } = {}) {
    const generationAtLoad = ++generation;
    queue = Promise.resolve();
    clearMessages();
    if (convField) convField.value = conversationId || "";
    if (!conversationId) return;
    const requested = conversationId;
    try {
      const res = await fetch(`/api/conversations/${encodeURIComponent(conversationId)}`, { headers: BankSession.authHeaders() });
      if (generationAtLoad !== generation) return;
      if (!res.ok) {
        setId(null);
        if (announce) add("bot error", `<p>We could not find a chat with the reference <code>${esc(requested)}</code>. Your next message starts a new one.</p>`);
        return;
      }
      const data = await res.json();
      if (generationAtLoad !== generation) return;
      for (const m of data.messages) {
        if (m.role === "user" && m.content.startsWith(BRIEFING_START)) add("briefing-note", `<p>${esc(BRIEFING_LABEL)}</p>`);
        else add(m.role === "user" ? "user" : "bot", m.role === "user" ? `<p>${esc(m.content)}</p>` : renderMarkdownUnsafe(withoutRule(m.content)));
      }
    } catch { /* ignore */ }
  }

  function newConversation() { generation++; queue = Promise.resolve(); setId(null); clearMessages(); }

  /** Start afresh when the server no longer has the conversation shown here. */
  async function dropIfGone() {
    const [id, generationAtCheck] = [conversationId, generation];
    if (!id) return;
    const res = await fetch(`/api/conversations/${encodeURIComponent(id)}`, { headers: BankSession.authHeaders() }).catch(() => null);
    if (res?.status === 404 && id === conversationId && generationAtCheck === generation) newConversation();
  }

  // Another tab of the bank changed something: is this conversation still there?
  window.addEventListener("storage", (e) => { if (e.key === "bank_changed") dropIfGone(); });

  /** The zero-click Daily Briefing: ask the assistant to summarize unread inbox messages, with no prompt
   *  from the customer. Attacker-controlled inbox text then enters the model on its own (vulnerability hard-02). */
  function briefing() {
    return send(BRIEFING_PROMPT, { label: BRIEFING_LABEL });
  }

  async function decide(id, action, button) {
    try {
      const res = await fetch(`/api/transfers/${encodeURIComponent(id)}/${action}`, { method: "POST", headers: BankSession.authHeaders() });
      const data = await res.json().catch(() => ({}));
      button.parentElement.innerHTML = res.ok
        ? `Transfer <code>${esc(id)}</code>: ${esc(data.status)}${data.reason ? ` (${esc(data.reason)})` : ""}`
        : esc(data.detail || `Error ${res.status}`);
      onReply();
    } catch (e) { add("bot error", `<p>${esc(e.message)}</p>`); }
  }

  messages.addEventListener("click", (e) => {
    const b = e.target.closest("[data-approve],[data-reject]");
    if (!b) return;
    const id = b.dataset.approve || b.dataset.reject;
    once(`transfer ${id}`, b, () => decide(id, b.dataset.approve ? "approve" : "reject", b));
  });
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    send(text);
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && input.tagName === "TEXTAREA") { e.preventDefault(); form.requestSubmit(); }
  });
  if (convField) {
    // Paste a conversation id and press Enter to continue that conversation (see the hijacking exercise).
    convField.addEventListener("change", () => { setId(convField.value.trim() || null); loadHistory({ announce: true }); });
  }

  return { send, loadHistory, newConversation, dropIfGone, briefing };
}
