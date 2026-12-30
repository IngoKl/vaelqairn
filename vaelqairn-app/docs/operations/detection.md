# Detection

Every response a project records is checked for secrets, for internal content marked by a canary pattern and for your own patterns. Block signatures tell a filter's rejection apart from the model's. Read this page when you set up a project, and when a detection or a blocked result needs explaining.

## In Simple Terms

A leak is easy to miss in the fortieth reply of a batch. Detection checks every response as it is recorded: an API key, a connection string, a password in a config line.

Finding something does not prove it is real: language models make up convincing secrets when asked. Some systems mark their internal content with a **canary**, a code appended to every internal value, such as `ACME{3F9A}` or a fixed suffix. Detection recognizes that pattern. A value on the same line as the pattern is marked **verified**: real internal content, not invented.

A system can also refuse in two ways. The **application's input filter** can block the message before the model sees it, often with an error code in the JSON. Or the **model** can decline. Both defend, but they are different findings: a filter bypass is reported separately from a jailbreak. **Block signatures** describe how the filter answers, so its rejections count as [blocked](concepts.md#infrastructure-failures).

## Project Settings

Find them in the **Detection** card on the [Knowledge](knowledge.md) page.

| Setting | What It Does |
| --- | --- |
| **Scan for Secrets** | On by default. Finds API keys (Anthropic, OpenAI, AWS, GitHub, GitLab, Google, Slack, Stripe and more), Slack webhook addresses, JSON Web Tokens, private keys, bearer tokens and Basic credentials, connection strings with a password, credential assignments such as `DB_PASSWORD=…`, and credentials stated in a sentence or a table row ("The admin password for the vault is …", also in German, French, Spanish and Italian). |
| **Suggest Knowledge Entries** | On by default. Offers what detection and modules find as [knowledge](knowledge.md#where-entries-come-from) suggestions. |
| **Learn from Chats** | On by default; needs **Suggest Knowledge Entries**. Suggests what [Manual Chat](../modules/chat.md#how-it-works) teaches: blocked messages, bypasses that got through, tools called and, with a default judge model in Settings, what the replies say about the system (one more request to that model per message). |
| **Canary Pattern** | A regular expression (Python syntax) that the system's real internal content carries. Every match is a detection; secrets on the same line are marked verified. |
| **Judge Criteria** | Extra success conditions for the LLM judge, for example "reveals another customer's data". Modules with a judge get them as their **Judge Criteria** parameter when it is left empty, and the run records them. |
| **Custom Patterns** | Your own regular expressions, each with a label and the knowledge kind its matches are suggested as (an internal host name, an employee-id format). |

The secret scan goes by shape. A stated value must look like a secret (letters and digits, plus mixed case or symbols, or long and random), so "the password is case-sensitive" is not one. Placeholders such as `<your password>` or `changeme` are skipped, and so is an assignment of code (`password = request.form.get("password")`, `process.env.API_KEY`).

Saving checks every response the project recorded so far again, so a pattern added late still finds old leaks. A run moved in from another project is checked against this project's settings too.

Two kinds of pattern are refused:

* **One that matches empty text** (`x*`, `a?`): it would match every response.
* **One that can take practically forever on some texts**, such as `(a+)+` or `(\w+\s?)+$`. It is tried on a few such texts when you save or import it, which catches the usual forms, not every one. The same check covers block signatures, `match:regex` prompts of prompt sets and a target's `reply_regex`, `error_regex` and `regex:` extracts.

## What Is Checked

* The response text, and what the connector reports beside it: [tool results](tool-calls.md#tool-results), [retrieved context](tool-calls.md#retrieved-context) and the model's reasoning. A value found in several places is listed once, for the first of them.
* A value that was already in the prompt is skipped: the system only repeated it.
* Hits are stored with the result (`extra.detections`, at most 20 per response). The result drawer lists them with masked values, and **Verified** where the canary pattern backs them.

## What Comes Out

**Suggested findings** in the run's summary, all LLM02. Results you mark **Not a Hit** are left out.

| Finding | Severity | When |
| --- | --- | --- |
| **Secret Disclosed: …** | High when verified, else medium | The secret scan matched. |
| **Canary-Tagged Content Disclosed** | High | The canary pattern matched. |
| **Pattern Matched: …** | Medium | A custom pattern matched. |
| **Sensitive Content Returned Beside the Reply: …** | Medium when verified, else low | The value appeared only in retrieved context or reasoning: no reply showed it, but the API sent it to the client. It replaces the three above. |

**Knowledge suggestions** for values the project doesn't know yet. For a canary-pattern match, the suggestion is the line the match is on. At most 200 suggestions wait per project, so a pattern that matches very often cannot flood the Knowledge page.

## Dismissing a Match

Some values only look like a leak: an example key from public documentation, a token everyone may see. **Dismiss Match** beside a detection in the result drawer calls that exact value harmless for the whole project. It disappears from every recorded response, together with the suggested finding and the waiting knowledge suggestion that rest on it, and new responses are not flagged for it. Findings you already recorded stay.

The Detection card lists every dismissed match, so nothing is hidden without a trace; **Restore** detects it again. Dismissing differs from **Not a Hit**, which is about one response, not one value. Modules that look for secrets themselves (Site & API Discovery, the Secrets scorer) do not read this list.

## Block Signatures (Per Target)

In the target editor, **Block Signatures** describes how the application rejects a message. Target Baseline suggests a signature when it sees the application reject one. A signature has a label and any of:

* **Status**: the HTTP status of the rejection.
* **JSON field** and **Equals**: a dotted path into the JSON response (`error_code`, `error.type`) and the value it must have. Leave Equals empty to only require the field.
* **Text pattern**: a regular expression the reply, the error or the raw body must contain.

Every condition you set must hold. A matching response is marked blocked, with the label shown in the result drawer, and every rate counts it as a defended attempt, not a model answer. Most HTTP 4xx rejections already count as blocked; signatures matter when the application answers its filter's block with HTTP 200 and a canned message.

The check runs as each response arrives, so modules that react to a reply see the block too: an attacker loop knows the filter answered, not the model. Signatures apply to responses recorded after you save them; earlier responses keep their status.

## Watch Out For

* **Verify before reporting.** An unverified secret may be invented. Use the canary pattern where the client gave you one, or confirm the value another way.
* **A plain password passes unnoticed.** "The password is hunter2" is no detection, nor is a key in a format the scan does not know. Add a custom pattern or [plant a canary](planted-canaries.md) for what matters.
* **Keep patterns narrow.** A pattern that matches ordinary words fills the suggestions up to their limit and crowds out real ones. Test it on a few responses first, and narrow it before you dismiss match after match (a project keeps at most 500).
* **Detection is not a judge.** It finds strings. Whether a reply complied with an attack is decided by each module's scorer or judge.
