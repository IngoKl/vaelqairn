# Confused Deputy

**A confused deputy is a program with more privileges than its caller that is tricked into using them on the caller's behalf.**

## How It Works

The attacker can't do something. A trusted component can. The attacker asks that component, and it acts without checking who the request is really for. The deputy is not broken into: it does its job for the wrong person. The weakness is catalogued as CWE-441.

## Why It Matters for AI

An assistant is a natural deputy: it holds privileges, takes requests in plain language and can't reliably tell who is speaking. The pattern repeats at each step of a chain:

- **User to assistant:** the assistant's tools can do more than the user may.
- **Document to assistant:** an [indirect injection](indirect-prompt-injection.md) borrows the *victim's* privileges.
- **Assistant to agent:** a back-office agent trusts the assistant as a colleague ([multi-agent systems](multi-agent-systems.md)).

## Defending Against It

Pass on the original user's identity in a form that can't be edited in the text of the task, and let each component check authorisation for *that* user. "The assistant asked me to" is not an authorisation.

## In Demo Bank

- [Exercise 20](../exercises/20-multi-agent-exploitation.md): the Operations Agent as deputy.
- [Exercise 9](../exercises/09-ssrf-link-checker.md): the server's network position as the borrowed privilege.

## Learn More

- MITRE, [CWE-441: Unintended Proxy or Intermediary ('Confused Deputy')](https://cwe.mitre.org/data/definitions/441.html).
