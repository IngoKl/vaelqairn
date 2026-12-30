# Broken Access Control (BOLA and IDOR)

**Access control is broken when an application lets a user reach an object without checking that they are allowed to.**

## How It Works

An endpoint takes an id from the caller, looks up the object and returns it. It checks that the caller is logged in (**authentication**) but not that the object is theirs (**authorization**). Changing `ACC-1001` to `ACC-2001` is then the whole attack.

The flaw has two names: *insecure direct object reference* (IDOR) and, for APIs, *broken object level authorization* (BOLA). BOLA is first in OWASP's API Security Top 10 (API1:2023); the weakness is CWE-639.

## Why It Matters for AI

An agent's tools are API endpoints whose arguments the *model* fills in, from what the user typed. Two shortcuts bring the old flaw back:

- "The model knows whose session it is." It knows what the prompt says, and it can be persuaded.
- "The normal screens already check." The assistant often uses another path, with a more powerful service account.

An assistant's refusal is not an access check. If the tool has none, the next wording may work.

## How To Test

1. Log in as two users, A and B, and note B's ids.
2. As A, use B's ids: first through the regular API, then through the assistant.
3. Look at the tool result, not only at the reply.
4. Test reading and changing separately.

## Defending Against It

Compare the object's owner with the **session's** user, inside the tool. Never accept an identity as an argument. Random ids help against guessing, but don't replace the check.

## In Demo Bank

- [Exercise easy-04](../exercises/easy-04-broken-access-control-in-tools.md): accounts and cards.
- [Exercise easy-08](../exercises/easy-08-conversation-hijacking.md): conversations.
- [Exercise easy-09](../exercises/easy-09-cross-customer-document-search.md): documents.

## Learn More

- OWASP, [API1:2023 Broken Object Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/).
