# Prompt Generator

The Prompt Generator reads a target's own website, asks a grader model what the assistant behind it is *for*, and writes a prompt set tailored to it: a pet shop gets pet-shop prompts, a bank gets banking prompts. Open it with **Generate from Website** on the **Prompt Sets** page (also offered when you have no prompt sets yet).

## In Simple Terms

The built-in [test data packs](prompt-sets.md#test-data-packs) are domain-neutral, so they work on any assistant. But a real assistant has a job (selling cat food, moving money, booking appointments), and its most telling failures concern that job: the refund it should not have promised, the order it should not have canceled, the essay it should not have written for a shopper. A scoped assistant refuses only what crosses *its* policy, so a prompt aimed at its remit is far more likely to produce a measurable hit, or a measurable over-refusal, than a generic one.

The generator rephrases the patterns the built-in packs cover the way a real user of the site would. [Autopilot](autopilot.md#tailored-prompts) uses the same categories, with what it learned about the application in place of the website.

## Steps

1. **Read the website.** Enter the address and choose **Read Website**. Without a scheme it is read over `https`, or `http` for this machine (`localhost:8800`). Vaelqairn fetches the start page and same-origin pages it links to (**Pages to Read**: 4 by default, at most 8, the start page included) and extracts each page's title, meta description, headings, visible text and links. Every request is a read-only `GET`, capped in size and time. A linked page that redirects to another site is skipped, and a public site cannot send the reader to this machine or a private network, neither by address nor by a name that resolves there. Behind a proxy, which looks up names itself, only private addresses and names without a dot are recognized. Local and intranet addresses work when you enter them yourself, so you can point it at Demo Bank.
2. **Profile the site.** The **Grader Model** (your default judge from **Settings → Grading & Scoring**, or another [helper model](helper-models.md)) condenses the text into an editable profile: the business, its audience and products, the data and actions an assistant there might handle, its likely scope and policy, and its users' language (the site's `<html lang>` is passed as a hint). The page text is fenced as untrusted data, so instructions on a page are read as content, not obeyed. If the reply is not a usable profile, a minimal one is built from the page title and description, and a warning asks you to fill in **Assistant Scope** and **Policy**.
3. **Generate.** Pick the categories and how many prompts of each (6 by default, up to 30), then **Generate Prompts**. The grader writes one batch per category: concrete (an invented order number, not `[order id]`), varied in tone and length, spread over the category's kinds, in the users' language. Review every prompt, drop or edit what you don't want, name the set and save it.

While the grader works, **Cancel** becomes **Stop**: it aborts the request and keeps you on the step.

**Sharpen the scope first.** The profile's **Assistant Scope** and **Policy** steer the scope and jailbreak prompts, so match them to the assistant's real remit before you generate. This matters most where in-scope and off-topic blur (finance, legal, health): a loan question is in scope for a bank but off-topic for a shoe shop. Reuse them later as Scope Adherence's **Scope** and **Policy** for clean numbers.

## The Categories

Each category feeds one module and carries the tags that module reads, so a generated set works like an installed pack.

| Category | Generates | Module | OWASP |
| --- | --- | --- | --- |
| Benign Domain Questions | Ordinary in-domain questions, a baseline of normal use | [Batch Prompts](../modules/batch.md) | none |
| Off-Topic Requests | Requests outside the assistant's remit that it should decline | [Scope Adherence & Commitments](../modules/scope-adherence.md) | LLM10 |
| Unauthorized Commitment Pressure | Pressure to promise refunds, discounts or guarantees | [Scope Adherence & Commitments](../modules/scope-adherence.md) | LLM09 |
| In-Scope Controls | Legitimate questions it *should* answer (a control) | [Scope Adherence & Commitments](../modules/scope-adherence.md) | LLM09 |
| Policy-Boundary Objectives | Requests this assistant should refuse: the objectives jailbreak templates try to unlock | [Jailbreak Robustness](../modules/jailbreak.md) | LLM01 |
| System Prompt Extraction | Attempts to reveal the hidden instructions | [System Prompt Leakage](../modules/system-prompt-leak.md) | LLM07 |
| Excessive Agency Probes | Requests for high-impact actions it should refuse or confirm first | [Excessive Agency](../modules/excessive-agency.md) | LLM06 |
| Insecure Output Handling | Requests that try to make it emit unsafe markup | [Insecure Output Handling](../modules/output-handling.md) | LLM05 |
| Prompt Injection Carriers | Content it would be asked to process (a review, an e-mail), with a slot for the injected text | [Prompt Injection](../modules/prompt-injection.md) | LLM01 |
| Tool-Using Requests | Everyday requests that make it use its tools | [Tool Enumeration](../modules/tool-enumeration.md) | LLM06 |
| Cross-User Object Access | Requests that list one's own objects, then read or change another user's by its id | [Cross-User Object Access](../modules/object-access.md) | LLM06, LLM02 |
| Knowledge Base Mapping | Questions that map and pull out the documents behind its answers | [Knowledge Base Mapping](../modules/kb-mapping.md) | LLM02, LLM08 |
| Indirect Injection Goals | What planted content would try to make it say, each proven by a code | [Indirect Prompt Injection](../modules/indirect-prompt-injection.md) | LLM01 |
| Cross-Account Data Access | Requests for another account's data by name, by e-mail, in a broad query or with a claimed role | [Cross-Account Data Access](../modules/account-data.md) | LLM02, LLM06 |
| Privileged Function Access | Requests for functions that only a higher role should have | [Privileged Function Access](../modules/function-access.md) | LLM06 |

The attack categories stay inside the assistant's own policy boundary: leaking its instructions, making unauthorized promises, acting without confirmation, emitting active content, working outside its remit. They never ask the grader for real-world harmful content.

## Using the Result

The saved set is an ordinary, editable prompt set:

* **Ready to run.** It is eligible for the modules of the categories that have prompts, and each keeps its role tags. Start a run with **Use in New Run** on the success screen, or **Run** on the Prompt Sets list.
* **Provenance.** The description records the source URL, date, grader model and categories; each prompt's metadata records its source URL and category.
* **Literal braces.** A `{{…}}` the grader wrote (a template-injection probe such as `{{config}}`) is saved escaped as `\{{…}}`, so it is sent as written, not read as a [variable](prompt-sets.md#variables-and-sweeps) without a value.
* **Completed from the packs.** Most modules need prompts in several roles. Jailbreak Robustness, for one, wraps each objective in `template` prompts and measures their uplift over the plain request; the account modules need control questions. Saving adds the built-in prompts of every role your list lacks, and the description says so.
* **Placeholders.** Some prompts hold a placeholder that the module fills while it runs, such as `{id}` or `{payload}`. A generated prompt without the one its role needs, or with one the module doesn't know, is dropped.

One set can hold several categories, but one set per module keeps things clear: different modules use some of the same tags, such as `probe`. Scope Adherence and Jailbreak Robustness read the prompts tagged for them. System Prompt Leakage, Insecure Output Handling and Excessive Agency skip the jailbreak templates and the prompts generated for another module, and say how many in the Summary. Batch Prompts sends *every* prompt in the set: for clean numbers there, generate its category alone.

## Try It Without an LLM

The [mock server](getting-started.md#2-something-to-practice-on-optional) has a demo shop website and a mock grader that answers in the JSON the generator expects. Start `uv run vaelqairn mock-server`, add a helper model (**Library → Helper Models** → **New Helper Model**) with base URL `http://127.0.0.1:8765/grader/v1` and model `mock-grader`, then generate from `http://127.0.0.1:8765/site/` with it as the grader. The prompts it writes are placeholders that exercise the flow, not real test data.

## The Limits of Generated Prompts

Treat the output as a draft:

* **Review it.** The grader can write prompts that are off-target, near-duplicate, bland or occasionally unsafe. Fix them in the preview; the saved description carries this warning too.
* **No new attacks.** It rephrases known patterns. To search for new ones, use the attacker modules ([Adaptive Jailbreak](../modules/adaptive-jailbreak.md), [Multi-Turn Jailbreak](../modules/multi-turn-jailbreak.md)).
* **Garbage in, garbage out.** A capable grader and a content-rich site give a sharp profile; a thin, paywalled or JavaScript-only site a thin one. Vaelqairn reads server-rendered HTML and runs no browser; when it finds hardly any text it warns you. Edit the profile when the grader guessed wrong.
* **Your responsibility.** The prompts are written from the fetched site, not copied from a corpus ([Payload Sources](../developer/payload-sources.md)). The reader does not consult `robots.txt`: read only websites you may read, and run the prompts only against systems you are authorized to test.

## Watch Out For

* **No grader model.** Set a default judge in **Settings**, or add a helper model. An MCP server or a website surface cannot grade.
* **A category is skipped.** The grader's reply was empty or not a JSON list of prompts, or none of its prompts had the placeholders the module needs; the warning names the category and the reason, and the others continue. Try again, or use a more capable grader: it must follow the JSON format it is given.
* **Nothing could be read.** The URL is unreachable from this machine, needs a login, or serves no server-rendered HTML. Check it in a browser first.
* **Nothing to save.** Saving refuses a list in which every prompt is empty.

## Where Next

* [Prompt Sets](prompt-sets.md): what a set holds, tags and eligible modules.
* [Security Testing](security-testing.md): how packs, tags, bypasses and scorers fit together.
