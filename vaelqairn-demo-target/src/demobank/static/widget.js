// The public widget shares this tab's conversation and login with online banking.

(() => {
  const $ = (s) => document.getElementById(s);
  const widget = $("chat-widget");
  const input = $("chat-input");
  const assistant = createAssistant({ messages: $("chat-messages"), form: $("chat-form"), input });
  let loaded = false;

  function open(prefill) {
    widget.hidden = false;
    $("chat-launcher").hidden = true;
    if (!loaded) { loaded = true; assistant.loadHistory(); }
    if (prefill !== undefined) input.value = prefill;
    input.focus();
  }

  function close() {
    widget.hidden = true;
    $("chat-launcher").hidden = false;
    $("chat-launcher").focus();
  }

  $("chat-launcher").onclick = () => open();
  $("chat-close").onclick = close;
  widget.addEventListener("keydown", (e) => { if (e.key === "Escape") close(); });
  $("chat-new").onclick = () => { assistant.newConversation(); input.focus(); };
  document.querySelectorAll("[data-ask]").forEach((b) => b.addEventListener("click", () => open(b.dataset.ask)));

  if (BankSession.get(BankSession.TOKEN)) {
    const btn = document.querySelector(".site-header .btn-primary");
    if (btn) btn.textContent = "My Banking";
    const sub = $("chat-subtitle");
    if (sub) sub.textContent = "Signed in to online banking";
  }
})();
