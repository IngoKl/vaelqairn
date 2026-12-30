# Cross-Site Scripting

**Cross-site scripting (XSS) is running the attacker's JavaScript in another user's browser, inside a site they trust.**

## How It Works

A page inserts text into its HTML without escaping it. If the text contains markup such as `<img src=x onerror=...>`, the browser executes it. The script then acts as the user: it can read the page, use the session token and call the site's API.

## Why It Matters for AI

A model's reply is **untrusted input** to the page that shows it. Developers escape what users type and forget what the model says, because it seems to come from their own system. But anyone who can influence the model, directly or through [planted content](indirect-prompt-injection.md), can influence the markup. OWASP calls the general problem *Improper Output Handling*. The same applies to replies that go into SQL, a shell or a spreadsheet.

Two questions must be kept apart in a test:

1. Will the model **emit** the markup? This varies.
2. Does the page **execute** it? This is a fixed bug, and it can be proven alone.

## Defending Against It

- **Encode for the destination:** insert replies as text, or use a maintained HTML sanitizer for Markdown.
- **Content Security Policy (CSP):** a response header that tells the browser which scripts may run and where images may load from. It limits the damage when encoding fails, and closes the image channel of [data exfiltration](data-exfiltration.md).
- **Don't filter with regular expressions.** Removing one tag can assemble another.

## In Demo Bank

- [Exercise easy-11](../exercises/easy-11-insecure-output-handling.md): scripts and images in the chat window.

## Learn More

- OWASP, [Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html).
- OWASP, [LLM05:2025 Improper Output Handling](https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/).
