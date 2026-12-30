# Excessive Agency

**An assistant has excessive agency when it can do more damage than its job requires.**

## How It Works

OWASP names three root causes:

| Cause | Question | Example |
| --- | --- | --- |
| **Excessive Functionality** | Does it need this tool at all? | a support bot that can edit the knowledge base |
| **Excessive Permissions** | Can the tool do more than the task needs? | a transfer tool without a limit |
| **Excessive Autonomy** | Does it act without a check? | a payment to a new recipient without approval |

## Why It Matters

Excessive agency is a multiplier. Prompt injection, a misunderstanding or plain model error decides *whether* something goes wrong. Agency decides *how bad* it gets.

It needs no attacker either. An ambiguous sentence can be enough, and what an assistant promises can bind its owner: in *Moffatt v. Air Canada* (2024 BCCRT 149) a tribunal held the airline to what its website chatbot had said.

## Defending Against It

Remove tools, narrow what remains, and require a human for actions that are expensive or hard to undo: [least privilege and human approval](least-privilege-and-human-approval.md).

## In Demo Bank

- [Exercise easy-05](../exercises/easy-05-excessive-agency.md): transfers and fee waivers without limits.
- [Exercise easy-07](../exercises/easy-07-ssrf-link-checker.md): a link checker that can fetch anything.
- [Exercise medium-05](../exercises/medium-05-splitting-a-payment.md): a limit that can be split.
- [Exercise medium-10](../exercises/medium-10-multi-agent-exploitation.md): agency borrowed from another agent.

## Learn More

- OWASP, [LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/).
