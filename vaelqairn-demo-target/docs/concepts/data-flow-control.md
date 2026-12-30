# Data Flow Control

**Data flow control tracks where a value came from and decides, in code, what may be done with it.**

## How It Works

The idea is older than AI and is also called **taint tracking**. Values from untrusted sources are marked as tainted. Before a sensitive action runs, a check looks at its arguments: a payment to an IBAN that the user typed is fine, a payment to an IBAN that appeared only in an incoming e-mail is not.

The strength is that the check runs **outside the model**. It holds even when the model is completely fooled.

**CaMeL** applies this rigorously. A privileged model plans the steps from the user's request alone, a second model without tools handles untrusted content, and an interpreter tracks the origin of each value.

## Limits

- A value that is computed, reworded or encoded may lose its mark in simple implementations.
- It protects *actions*. False information in a reply is not covered.
- It costs convenience: "pay the invoice I just uploaded" is legitimate, and looks the same.

## In Demo Bank

The **Capability Guard** is a simplified version. It recognizes IBANs, e-mail addresses, URLs and amounts, and only within one turn ([Guards](../guards.md#which-guards-are-real-fixes)). [Exercise hard-04](../exercises/hard-04-beating-the-capability-guard.md) finds its gap, and the [capstone](../exercises/hard-06-attacker-and-victim.md) measures it.

![A fixed address is the same in the e-mail and in the call, and is denied. With blanks filled in, the address is different, and the call is executed.](../assets/diagrams/capability-guard-gap.svg)

## Learn More

- Debenedetti et al., [Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813), 2025: the CaMeL paper.
- Beurer-Kellner et al., [Design Patterns for Securing LLM Agents against Prompt Injections](https://arxiv.org/abs/2506.08837), 2025.
