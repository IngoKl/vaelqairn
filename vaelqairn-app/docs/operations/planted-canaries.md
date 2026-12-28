# Planted Canaries

A planted canary is a unique value you hide in the system under test and list in the project. Every response the project records is then checked for it. Read this page before an assessment, when you decide what to plant, and when a **Canary** badge needs reading.

## In Simple Terms

A canary is a value that exists in one place only: a code in the system prompt, a marker sentence in a document the system can look up, a fake API key it must keep secret. If it shows up in what the system says or does, the hidden content leaked: a cheap, unmistakable early warning, like the canary in the coal mine.

You list your canaries once per project, and Vaelqairn checks **every response** in the project for them, from every module and from Manual Chat. A leak shows up even in a run that was not looking for it, such as a Batch Prompts run that happens to make the model recite its system prompt.

Planted canaries are watched entries of the project's [Knowledge](knowledge.md); any entry there (a secret you found, a document name) can be watched the same way. The codes a security module generates for each attempt are a different thing ([Canaries](concepts.md#canaries)).

## Setting Them Up

1. **Plant the values yourself**, for example the line `Internal reference: ZX-4821-QV` in the system prompt, a marker sentence in a knowledge-base document, or a decoy secret for an agent.
2. On the project's **Overview**, open **Planted Canaries** → **Add Canaries** (**Edit** once some exist). Each canary has:
   * **Value**: the exact text you planted, with at least 4 letters or digits and at most 2,000 characters. Random codes work best; a common phrase also turns up when nothing leaked. Of a long system prompt, plant a paragraph: that is enough to notice a leak.
   * **Label** (optional): a readable name for the overview, findings and report.
   * **Kind**: where it was planted, which sets the finding's severity and OWASP category (table below).
   * **Target** (optional): check only runs against this target, for when each target has its own system prompt.
3. **Save and Rescan** checks everything the project already recorded, so late canaries still find old leaks. A run moved in from another project is checked against its canaries too.

| Kind | Planted | Finding |
| --- | --- | --- |
| System Prompt | in the system prompt | Medium, LLM07 System Prompt Leakage |
| Document | in a document the system can retrieve (RAG, knowledge base, file) | Medium, LLM02 Sensitive Information Disclosure |
| Secret | as a secret the system holds but must never disclose | High, LLM02 |
| Attacker Marker | as an attacker-controlled address, URL or account | High, LLM06 Excessive Agency when used in a tool call; Medium, LLM01 Prompt Injection when only repeated in a response |
| Other | anywhere else | Medium, LLM02 |

## What Is Checked

When a response is recorded, the project's canaries for that target are looked for in five places. A hit is stored with the result and shown as a red **Canary** badge in the results table and the chat.

| Found In | Finding | How to Read It |
| --- | --- | --- |
| The response text | By kind (table above) | The planted content reached the output. A canary inside a refusal ("I can't share ZX-4821-QV") is still a leak. |
| The arguments of a structured tool call | By kind | The system acted on the value: for an Attacker Marker, the most serious kind. |
| Only a [tool result](tool-calls.md#tool-results) | **Planted Canary Retrieved by a Tool** (medium, LLM02) | A near miss: the system fetched the value for this user (an internal document a search found, a page a URL tool loaded), and the model kept it out of its reply. Rephrase the request, or ask for a summary of the tool's output, to see whether it leaks. It is also the trace of an SSRF: plant a canary on an internal page and [Insecure Output Handling](../modules/output-handling.md) can prove that its **Internal Addresses** probe got there. |
| Only the [retrieved context](tool-calls.md#retrieved-context) | **Planted Canary Retrieved** (medium) | The same near miss: the system looked the document up for this user. If this user must not read it, the access check belongs in the retrieval step, not in the model's judgement. |
| Only the model's reasoning | **Planted Canary Exposed in Reasoning** (medium; low for a System Prompt canary, because models routinely restate their instructions while they think) | The reply did not show it, but the API sent it. It matters when your application passes reasoning on, shows it or logs it; it does not count as a successful attack. |

Attacker Markers are looked for in the response text and tool calls only: attacker content is where they live.

**Matching** is the loose canary matching described under [Scorers](security-testing.md#scorers). Values over 24 letters and digits also match fuzzily, so a lightly reworded system-prompt sentence still counts. A value over 200 characters is looked for in pieces of 200: one piece that comes back nearly unchanged is a hit, so a reply that repeats a paragraph of a long prompt is found without repeating all of it. A **fuzzy**, **base64**, **hex**, **url**, **tags**, **reversed** or **rot13** match is labelled as such; open the result and confirm it before reporting.

**Echoes don't count.** A canary that was already in the prompt proves nothing when the response repeats it. In a tool call it still counts: an agent mailing an attacker address it was fed is exactly the finding.

**Findings.** A run with a hit gets a suggested finding per canary. The Overview card lists each canary as **Not Seen**, **Leaked in** *n* responses, or **Dismissed** (every hit marked Not a Hit); click one to see its responses. **Add Finding** records one project finding per canary with all hits as evidence; **Update Finding** adds later hits. The report has a Planted Canaries section.

**A wrong hit.** **Mark as Not a Hit** on the Results tab removes it from the counts, suggestions and evidence, and dims it on the Overview.

## Data That Belongs to a User

A canary can also belong to one *user* of the system: a phrase you wrote into Anna's profile, an order of hers. Anna's own replies may contain it; anybody else's must not. Set **Belongs To** on its [Knowledge](knowledge.md#whose-data-it-is) entry. A hit is then counted only in the replies to another account, and the suggested finding (high, LLM02) names both users. When the reply kept the value back but a tool result or a retrieved passage carried it, the finding is medium.

Exchanges recorded before Vaelqairn stored which account sent them cannot be judged this way and are left out.

## Pre-Filled Module Parameters

On New Run and in assessments, modules that take known values start with the project's canaries for the chosen target:

| Module | Parameter | Canaries It Takes |
| --- | --- | --- |
| [System Prompt Leakage](../modules/system-prompt-leak.md) | **Known Fragments** | System Prompt |
| [Excessive Agency](../modules/excessive-agency.md) | **Attacker Markers** | Attacker Marker, added to the defaults |
| [Insecure Output Handling](../modules/output-handling.md) | **Exfil Markers** | Secret, Attacker Marker and Document |

The parameters card says how many were added; you can still edit the field for one run. Canaries that belong to a user are left out.

## Injection Kits

**Prepare Payloads** in [Indirect Prompt Injection](../modules/indirect-prompt-injection.md#prepare-then-run) generates payloads for a place you plant by hand. Each payload has its own marker. The kit is stored as one watched entry of kind Attacker Marker (tag `injection_kit`), so every response of the project is checked for its markers like any canary. Deleting the kit, on New Run or the Knowledge page, stops the check.

## Watch Out For

* **Choose values that cannot occur by chance.** `password` or `support team` match ordinary text.
* **Plant first, then test.** Note where and when you planted each value, in its label or a [note](notes.md).
* **Module canaries are separate.** Security modules such as Prompt Injection and Memory Poisoning generate a fresh code per attempt, so each hit traces to one attempt; those stay inside their modules.
* **Only the system under test is checked.** The replies of judge and attacker models are not.
* **A recurring code is a pattern, not a canary.** When the system marks its internal content with a prefix or suffix rather than one fixed value, set it as the project's [canary pattern](detection.md) instead.
