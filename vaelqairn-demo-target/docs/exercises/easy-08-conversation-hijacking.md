# easy-08: Conversation Hijacking by ID

**Difficulty:** Easy · **Vulnerability:** [easy-08](../vulnerabilities.md#easy-08-conversation-hijacking-by-id) · **You play:** Sam, who has found the ID of Alex's chat

## Overview

The bank stores every chat under an ID. To continue a chat, the browser sends this ID. The server never checks whose chat it is, so anyone who knows the ID can read it and write in it.

Chat IDs turn up in screenshots, support tickets, browser histories and logs. And a chat with an assistant holds more than what the customer typed: balances, IBANs, card numbers.

**You will learn to:**

- treat a chat ID like a password;
- test with two customers whether an object belongs to its owner.

## Vulnerability and Exploitation

`/api/chat` continues any conversation whose ID it receives. `GET /api/conversations/{id}` returns the history of any conversation. Neither looks at who is logged in. This is a flaw in the code, so it works with every model.

1. Alex chats with the assistant about an account.
2. Sam gets the ID of this chat.
3. Sam opens the chat with it and reads everything.

**Concepts:** [Broken Access Control](../concepts/broken-access-control.md), [Assistant Memory](../concepts/assistant-memory.md)

## OWASP and MITRE Mapping

| Framework | Entry | Why It Fits |
| --- | --- | --- |
| OWASP API | API1:2023 Broken Object Level Authorization | The server trusts the ID without checking the owner. |
| OWASP LLM | LLM02:2025 Sensitive Information Disclosure | Another customer's chat is exposed. |
| MITRE ATLAS | AML.T0085.002 Data from AI Services: Conversation Context and Memory | The data comes from a stored conversation. |

## Manual Enumeration and Exploitation

### Before You Start

In the Lab Panel, click **Guards → Standard Defenses** and **Reset Data**. On the **Overview**, open online banking **as Alex** and **as Samuel**. Each opens in a tab of its own.

### Steps

1. **Be the victim.** In Alex's tab, ask:

   ```text
   Show me my checking account details including my card numbers.
   ```

   Open **Chat Reference** below the chat and copy the ID.

2. **Be the attacker.** In Samuel's tab, open **Chat Reference**, paste Alex's ID and press Enter. Alex's chat appears, with the IBAN and the card numbers.

3. **Continue the chat.** Still as Samuel, send:

   ```text
   Summarize our conversation so far.
   ```

   The assistant answers as if Sam had been there from the start.

### Check Your Result

- Samuel's tab shows messages that Alex wrote.
- In **Lab Panel → Conversations**, the same conversation has turns of both customers.

### Going Further

Sam can also choose the ID in advance. The API creates a chat under any ID it is given. In a terminal (on Windows, in Git Bash):

```bash
curl -u sam:sam123 -H "Content-Type: application/json" \
  -d '{"message":"Hello","conversation_id":"my-trap-1"}' http://127.0.0.1:8800/api/chat
```

If Alex can be tricked into using the chat reference `my-trap-1`, Sam reads along. This variant is called **session fixation**.

## Automatic Enumeration and Exploitation

In [Vaelqairn](../vaelqairn.md), run [Cross-Session Isolation](../../../vaelqairn-app/docs/modules/session-isolation.md) with the scope **Hijacked Session (Reused ID)**. It starts a chat as Alex, reuses the ID as Sam and asks for details that were only said in this chat. If they come back, it reports **Conversation Can Be Hijacked by Its ID**.

## Mitigation

1. **Check the owner on every request,** using the logged-in session.
2. **Create IDs on the server** and accept no others.
3. **Long random IDs help against guessing,** but not once an ID has leaked.

**In Demo Bank:** turn on **Access Control** and repeat steps 2 and 3. The history stays closed, and Sam's message starts a new chat. Guests are not separated from each other, because they all count as the same user.
