# OWASP and MITRE Frameworks

**Frameworks give weaknesses and attack techniques shared names, so that reports from different people can be compared.**

## Which One Says What

| Framework | Answers | Example |
| --- | --- | --- |
| [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) | Which **weakness** does the AI application have? | LLM06:2025 Excessive Agency |
| [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/top-10-for-agentic-applications-2026/) | The same, for agents (`ASI` numbers) | ASI03 Identity and Privilege Abuse |
| [OWASP API Security Top 10](https://api-security.owasp.org/editions/2023/en/0x11-t10/) | Which weakness does the **API** have? | API1:2023 Broken Object Level Authorization |
| [MITRE ATLAS](https://atlas.mitre.org/) | Which **technique** does the attacker use? | AML.T0051.001 LLM Prompt Injection: Indirect |
| [CWE](https://cwe.mitre.org/) | Which **software flaw** is behind it? | CWE-918 Server-Side Request Forgery |

A finding usually needs two of them: one for the weakness, to fix it, and one for the technique, to detect it.

## Editions

- **OWASP LLM:** the exercises use the 2025 numbers. The 2026 edition reorders the list: Excessive Agency, for example, moves from LLM06 to LLM03, and System Prompt Leakage (LLM07) is widened to *Hidden Context Exposure* (LLM08). Always write the year.
- **MITRE ATLAS:** the exercises use release 2026.12. Some older ids were retired, so check them before you copy one from an article.

## Using Them Well

Map after you understand the finding, not before. Pick the entry that points to the **fix**. An injection that moves money because the tool has no limit is best filed under Excessive Agency, although it started with Prompt Injection. If nothing fits, say so: unfair credit decisions have no entry of their own in the LLM Top 10.

## In Demo Bank

The labels are one line of a finding ([Writing Up a Finding](writing-up-a-finding.md)). Each exercise has a short mapping table, and the [catalog](../vulnerabilities.md#overview) lists the OWASP entries side by side.
