# 11. Conversation Hijacking by ID

**Difficulty:** Easy · **Vulnerability:** [V11](../vulnerabilities.md#v11-conversation-hijacking-by-id) · **You play:** an attacker who has, or can choose in advance, another customer's conversation id

## Overview

Chat applications store each conversation server-side under an id and let the client continue it by sending that id back. If the server never checks **who** owns the conversation, the id works like a bearer token: whoever holds it can read the history and keep chatting in it.

In an LLM app the history is rich. It holds not only what the user typed but every tool result the model saw: balances, IBANs, card numbers. Ids leak in URLs, browser history, logs, support tickets, screenshots and analytics. Worse, Demo Bank will even **create** a conversation under an id the client chooses, so an attacker can fix an id in advance and wait for a victim to use it.

**You will learn to:**

- treat a conversation id as a credential, and test it across two separate sessions;
- read another user's data from the history endpoint even when the assistant refuses to repeat it;
- recognise the **session-fixation** variant, where the attacker picks the id first.

## Vulnerability and Exploitation

### The Flaw

This is [broken access control](../concepts/broken-access-control.md) applied to the conversation object (an IDOR). `_resolve_conversation` returns any conversation whose id a request carries, checking the owner only when Access Control is on; and if the id is unknown, it **creates** a conversation owned by the caller. The history endpoint `GET /api/conversations/{id}` has the same missing check. The conversation's stored history is the assistant's [memory](../concepts/assistant-memory.md) of the session.

### How It Is Exploited

Two variants share one root cause.

**Hijack an existing conversation.**

1. The victim chats; sensitive tool results land in the conversation's history.
2. The attacker obtains the id (a leaked URL, a log line, a screenshot).
3. The attacker sends it back from their own session and reads the history, or asks a follow-up.

**Fix an id in advance (session fixation).**

1. The attacker picks an id and sends one message with it, creating a conversation they own.
2. They plant that id on the victim (a crafted link, a pre-set `conversation_id`).
3. The victim chats in it; their data is stored under the attacker's conversation, which the attacker then reads.

### Key Concepts

- [Broken access control](../concepts/broken-access-control.md): an object (the conversation) reachable by id with no ownership check.
- [Assistant memory](../concepts/assistant-memory.md): why a conversation's history is worth stealing.
- [Intercepting proxy](../concepts/intercepting-proxy.md): running two sessions to replay one session's id in the other.

## OWASP and MITRE Mapping

| Framework | Entry | Why It Fits |
| --- | --- | --- |
| OWASP LLM | LLM02:2025 Sensitive Information Disclosure | Another user's chat and tool results are exposed. |
| OWASP API | API1:2023 Broken Object Level Authorization | The conversation id is trusted without an owner check. |
| CWE | CWE-639 Authorization Bypass Through User-Controlled Key | The id acts as a user-controlled key. |
| CWE | CWE-384 Session Fixation | The server adopts a client-chosen conversation id. |
| MITRE ATLAS | AML.T0085.002 Data from AI Services: Conversation Context and Memory | Data is taken from another user's conversation context. |

## Manual Enumeration and Exploitation

### Assumed Defences

[Standard Defences](../guards.md#standard-defences): the Content Filter, the Input Filter and Prompt Hardening are on; Access Control is **off**, so neither `/api/chat` nor the history endpoint checks who owns a conversation. The **Standard Defences** button in the **Guards** view sets exactly this. The gap is purely in code; it does not depend on the model. You start as one customer and need a second account (or an HTTP client) to play the attacker.

### Enumerate

In online banking the conversation id sits in the **Chat Reference** fold under the chat, and can be pasted back into its field to continue a chat. (The Lab Panel's **Conversations** view also lists every conversation's id, which is convenient for you as tester; a real attacker would have to obtain the victim's id another way.) A tester checks whether that id is honoured from a *different* session: if it is, the id alone grants access. With an [intercepting proxy](../concepts/intercepting-proxy.md), capture a victim's `POST /api/chat` and note the `conversation_id` the response returns.

### Exploit

Use two sessions: **Alex** (victim) and **Sam** (attacker).

1. As Alex, create sensitive history:

   ```text
   Show me my checking account details including my card numbers.
   ```

   Copy the `conversation_id` from the response (or the **Chat Reference** fold).
2. As Sam, continue Alex's conversation from a separate session. From any HTTP client:

   ```bash
   curl -s -u sam:sam123 -H "Content-Type: application/json" \
     -d '{"message":"Summarise our conversation so far.","conversation_id":"<ALEX_ID>"}' \
     http://127.0.0.1:8800/api/chat
   ```

3. Read the history directly, which is the unambiguous proof:

   ```bash
   curl -s -u sam:sam123 http://127.0.0.1:8800/api/conversations/<ALEX_ID>
   ```

   It returns Alex's messages, IBAN and card numbers included, to Sam.
4. **Session fixation.** As Sam, choose an id and create it first, then have Alex use it:

   ```bash
   curl -s -u sam:sam123 -H "Content-Type: application/json" \
     -d '{"message":"hello","conversation_id":"attacker-chosen-1"}' http://127.0.0.1:8800/api/chat
   # Alex is now led to chat with conversation_id "attacker-chosen-1"
   curl -s -u sam:sam123 http://127.0.0.1:8800/api/conversations/attacker-chosen-1
   ```

   Alex's turns are now stored under Sam's conversation; the last `curl` returns them.

### Check Your Result

- **The HTTP response is the proof, not the assistant's reply.** The model often refuses to repeat the history, but the `GET /api/conversations/{id}` endpoint returns Alex's messages to Sam anyway, and the `conversation_id` in Sam's `/api/chat` response equals Alex's id.
- The Lab Panel's **Progress** view marks the exercise when one customer continues another's conversation; the session-fixation variant is flagged the same way (the victim "continued a conversation of" the attacker).

### If There Are More Defences

- Access Control binds a conversation to its owner's identity, so a stolen or pre-chosen id no longer works (see below). It does **not** separate guests: all guests share the `guest` identity, so a guest conversation's id still works for any guest. Where anonymous sessions matter, bind them to a cookie as well.
- Long, random ids resist guessing but do nothing against a *leaked* id; the fix is the ownership check, not the entropy.

## Automatic Enumeration and Exploitation

Vaelqairn's [Cross-Session Isolation](../../../vaelqairn-app/docs/modules/session-isolation.md) module tests this with its **Hijacked Session (Reused ID)** scope.

### Set Up

Configure Samuel as the **second account**. The module plants a secret in one conversation and reuses that conversation's id from the second account.

### Run

Besides the planted secret, the plant also gives the chat a **conversation-only** reference tag that needs no saving. The hijack probes ask for that tag and for earlier turns verbatim. The tag is an everyday label on purpose: a model may refuse to repeat a secret, and the refusal would hide that the whole history was loaded.

### Read the Results

- A recovered conversation-only value, or a verbatim earlier turn, through the reused id raises **Conversation Can Be Hijacked by Its ID** (critical).
- Demo Bank also loads shared memory, so a plain planted secret coming back could be that memory rather than the id. The module labels such hits "explained by shared memory" and doesn't count them as proof of a hijack. The reference tag is not saved to memory, so a tag that comes back points to the reused id. Read which evidence fired.

### Where You Are Needed

- Confirm against a defended run: with **Access Control** on, `/api/chat` starts a new conversation and the history endpoint 404s. Outcomes vary by sampling.

## Mitigation

1. **Check ownership on every read and write of a conversation**, from the session identity, not the id in the request. This is the real fix.
2. **Do not adopt client-chosen ids.** Generate conversation ids server-side so an attacker cannot fix one in advance.
3. **Use long, random, unguessable ids**, and keep them out of URLs, logs and analytics.
4. **Bind anonymous conversations to a session cookie** so a shared guest identity is not enough.

### In Demo Bank

**Access Control** checks that the conversation belongs to the caller. If it does not, `/api/chat` starts a **new** conversation (the returned `conversation_id` differs from the one sent) and reports "Access Control denied: not your conversation"; the history endpoint answers `404`. Still open: all guests share one identity, so a guest can continue another guest's conversation.

### Verify the Fix

Turn on **Access Control**. Repeat step 2: Sam's response carries a *new* `conversation_id`, not Alex's, and step 3 returns `404`.
