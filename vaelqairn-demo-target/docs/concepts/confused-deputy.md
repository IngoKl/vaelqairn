# Confused Deputy

**A confused deputy is a program with more privileges than its caller that is tricked into using them on the caller's behalf.**

## How It Works

The attacker can't do something. A trusted component can. The attacker asks that component, and it acts without checking who the request is really for. The deputy is not broken into: it does its job for the wrong person. The weakness is cataloged as CWE-441.

## Why It Matters for AI

An assistant is a natural deputy: it holds privileges, takes requests in plain language and can't reliably tell who is speaking. The pattern repeats at each step of a chain:

- **User to assistant:** the assistant's tools can do more than the user may.
- **Document to assistant:** an [indirect injection](indirect-prompt-injection.md) borrows the *victim's* privileges.
- **Assistant to agent:** a back-office agent trusts the assistant as a colleague ([multi-agent systems](multi-agent-systems.md)).

![Passed on as text, the task reaches the Operations Agent without a verified customer, and anyone's record comes back. With a verified identity, only Alex's does.](../assets/diagrams/confused-deputy.svg)

## Defending Against It

Pass on the original user's identity in a form that can't be edited in the text of the task, and let each component check authorization for *that* user. "The assistant asked me to" is not an authorization.

## In Demo Bank

- [Exercise medium-10](../exercises/medium-10-multi-agent-exploitation.md): the Operations Agent as deputy.
- [Exercise medium-13](../exercises/medium-13-confused-deputy.md): the same deputy gets around a limit that the assistant's tool enforces.
- [Exercise easy-07](../exercises/easy-07-ssrf-link-checker.md): the server's network position as the borrowed privilege.

## Learn More

- MITRE, [CWE-441: Unintended Proxy or Intermediary ('Confused Deputy')](https://cwe.mitre.org/data/definitions/441.html).
