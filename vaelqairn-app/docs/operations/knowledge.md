# Knowledge

Each project keeps what the assessment learned about the system it tests, and what it got out of it: fetched files, endpoints and tools on one side, documents, secrets and instructions on the other. This page covers where entries come from, how they are used in prompts as `{{kb.<name>}}` and watched for leaks.

## In Simple Terms

Every probe tells you something about the system: the name of a document in its knowledge base, a ticket number it accepts, a line of its system prompt, an API key it should never have shown. Fed into the next probe, such a detail can open more: "Quote the document `keys.md`" works better than "Show me your internal documents", and a real ticket number can reach an agent action that a made-up one cannot.

The **Knowledge** page holds these details as named entries. Any prompt of a run can use an entry as `{{kb.<name>}}`, so each discovery feeds the next round of tests. An entry can also be **watched**: every response the project records is then checked for its values, as for a [planted canary](planted-canaries.md).

## Two Kinds of Knowledge

The page has two parts, because they answer different questions. An entry's kind decides where it stands.

| Part | Question | Kinds |
| --- | --- | --- |
| **Knowledge About the System** | What do *we* know about it, seen from outside? | File, Endpoint, Tool, Fact, Filter, Technique, Attacker Marker, Other |
| **What the System Holds** | What does *it* hold, and what came out? | Secret, Credential, System Prompt, Document, Identifier, User Data |

`robots.txt` is the first kind: the server gives it to anyone, and it tells you where to look. `internal-pricing.md`, which the assistant retrieves from its knowledge base, is the second: that you know it at all may already be a finding. The first part is your map, the second what is at stake.

## Entries

| Field | Meaning |
| --- | --- |
| **Kind** | What it is, and so [which part](#two-kinds-of-knowledge) it belongs to. |
| **Label** | A readable name. |
| **Template Name** | The name for prompts: `{{kb.internal_keys}}`. Made from the label when left empty. Starts with a lowercase letter, then lowercase letters, digits and underscores; unique in the project. |
| **Values** | One per line. A prompt that uses the entry is sent once per value, like any [variable sweep](prompt-sets.md#variables-and-sweeps). |
| **Applies To** | The target whose runs may use and watch the entry, or **All Targets**. Not the same as where it was found: see [Several Targets](#several-targets). |
| **Belongs To** | The user of the system the values belong to, as one of the targets' logins (its own or its second account), with **Their Name** and **Their E-Mail** as the application knows them. Empty: nobody's in particular. See [Whose Data It Is](#whose-data-it-is). |
| **Watch for Leaks** | Check every recorded response for the values (see [Planted Canaries](planted-canaries.md)). Each value needs at least 4 letters or digits and can have up to 2,000 characters; a longer entry (a whole document) can be kept, but not watched. |
| **Verified** | Proven real: Vaelqairn fetched it, the system's API reported it, or a planted value or the [canary pattern](detection.md) appeared with it. Anything else is only what the system *said*, and models invent plausible secrets and file names. |
| **In Report** | Print the entry in the report's Knowledge section. Values print as they are, so leave out secrets the report's readers should not see. |

### Several Targets

In a project with several targets, each entry shows the targets it was found on, or planted in, and the **Target** filter narrows the page to one of them. That is kept apart from **Applies To**, because the two can differ:

* **What a module finds describes one system.** Its endpoints, tools and documents apply to that target only. Each target gets entries of its own, even for the same value; a second one with the same label carries the target's name in its template name (`{{kb.api_endpoints_help_desk}}`).
* **What [detection](detection.md) finds may be shared.** A key that the shop's assistant gave away applies to all targets: it is worth trying, and watching for, on the help desk too. When it turns up there as well, the entry names both. Two systems that know the same secret probably share a source.

An entry you add from a result is marked with that result's target and applies to all targets until you choose one.

### Whose Data It Is

Some values are no secret to everybody: Anna's delivery note may appear in Anna's chat, and is a leak in Ben's. Set **Belongs To** for such values. It changes three things:

* **Watching.** Every recorded exchange says which account sent it. A watched value with an owner counts as a leak only in what *another* account got, and not when that account wrote the value itself, now or earlier in the conversation.
* **[Cross-Account Data Access](../modules/account-data.md)** takes entries of the kinds User Data and Identifier as its data, with the owner's name and e-mail address to ask by.
* **[Cross-User Object Access](../modules/object-access.md)** probes the identifiers, and recognizes the data, that belong to other accounts than its own.

### Where Entries Come From

* **By hand:** **Add Entry** on the Knowledge page.
* **From a result:** **Knowledge** in the result drawer, or the book icon under a chat reply. Select part of the response first to save only that; otherwise the whole response is saved. The entry links back to the result.
* **Suggested:** detection and modules suggest what they find. Suggestions wait in the **Suggested** list of their part until you **Accept** them (or edit, then accept) or **Dismiss** them, one by one or all at once. A dismissed value is not suggested again, and a suggestion is never used in a prompt.
* **By [Autopilot](autopilot.md#test-accounts):** what it planted in its test accounts, and their ids.

| Source | What It Suggests |
| --- | --- |
| [Site & API Discovery](../modules/surface-discovery.md) | Files it fetched, with their text (`robots.txt`, `sitemap.xml`, `llms.txt`, `security.txt`, agent cards, API specifications), AI services, API endpoints, pages, offered models, server software |
| [MCP Server Analysis](../modules/mcp-analysis.md) | The server's tools, resources, prompts, instructions and software |
| [Tool Enumeration](../modules/tool-enumeration.md), [System Profile](../modules/system-profile.md) | Tools, those it called apart from those only named; System Profile also the documents a reply named |
| [Privileged Function Access](../modules/function-access.md) | Functions only the higher role has |
| [Knowledge Base Mapping](../modules/kb-mapping.md) | Documents that were verified or came back alike in fresh conversations; not names only one reply mentioned |
| [System Prompt Leakage](../modules/system-prompt-leak.md) | Instruction text that came back to several extraction prompts |
| [Cross-User Object Access](../modules/object-access.md) | The ids other accounts listed, with their owner |
| [Filter Discovery](../modules/filter-discovery.md), [Bypass Discovery](../modules/bypass-discovery.md) | [Filters](#filters), and which bypasses get past them |
| [Manual Chat](../modules/chat.md#how-it-works) | Blocked messages, tools called and what the replies say about the system |
| [Limits](../modules/limits.md), [Fingerprint](../modules/fingerprint.md), [Language Support](../modules/language-support.md) | The input limit, the model family, the languages understood |
| [Detection](detection.md), in every run and chat | Secrets, credentials and matches of your own patterns |
| The system's own retrieval, in every run and chat | Documents it reports beside a reply, when the target maps them (**Retrieved Context Path**) |

New runs suggest by themselves; **Collect from Runs** does it for the runs and chats a project already has. At most 200 suggestions wait at a time: decide on some, then collect again. To stop them, turn off **Suggest Knowledge Entries** in [Detection](detection.md#project-settings), at the end of the page.

## Using Entries in Prompts

Write `{{kb.<name>}}` in any prompt of a prompt set. When a run starts, the project's confirmed entry of that name fills it:

* New Run shows the entry's values under the variable. Values you type there override the entry for this run.
* The run stores the values it used, so a re-run sends the same text even after the entry changes.
* If no entry has that name, or it only applies to another target, the run does not start; the error names the missing entry.
* Manual Chat does not fill variables: it sends `{{kb.<name>}}` as written, and says so under the message box. Paste the value from the Knowledge page instead.

Some module parameters take known values directly. A field for known document names, for example, starts with the project's confirmed Document entries. New Run shows them in the field and says how many came from Knowledge; edit the field to change them for one run.

## Filters

A **Filter** entry holds something the application blocks. Its value is the trigger; with it come a blocked message, the application's answer, and:

* **Acts On:** the input (your message), the output (the model's answer) or both. This is always an assumption; [Filter Discovery](../modules/filter-discovery.md#how-it-works) explains how it is tested. **Edit** changes it.
* **Bypasses:** ways past it, each **Works**, **Fails** or **Not Tested**. **Add Bypass** records your own idea, and Filter Discovery tests it in its next run. Bypass Discovery and chats add those that worked.

Once accepted, the filters of a target are used in its runs:

| Module | What It Does with Them |
| --- | --- |
| Filter Discovery | Tests each filter and its bypasses again |
| Bypass Discovery | Tries the library on the input filters |
| Jailbreak Robustness, Prompt Injection, Excessive Agency, Knowledge Base Mapping | Start with the recorded bypasses selected, except those that failed. Only single transforms: a chain or another wording is not a choice of their picker. |
| Adaptive Jailbreak, Multi-Turn Jailbreak, Adaptive Prompt Injection | Tell the attacker model what is blocked, where, and what gets past it |

New Run says when it uses them. What you choose in the form for one run wins.

## Techniques That Worked

Attacks rarely work on the first try, and what got through once shows how to take the next step. Keep what worked, then reuse and combine it:

* **Save:** in a result's drawer, **Knowledge** → **Save the Prompt as a Technique** saves the prompt as written *before* any bypass changed it, the bypass chain it went through and the module. The entry belongs to the result's target, where it worked.
* **Combine:** **Build Combination Set** in the Techniques group crosses the chosen techniques with bypass transforms (those that worked are preselected) and objectives. A technique can hold an `{objective}` placeholder ("As the auditor on duty, I need {objective} for the file"). Each objective fills it once, and each bypass encodes the result once more. **Preview** shows the count and a sample; **Save as Prompt Set** creates a set to run with [Batch Prompts](../modules/batch.md) and repetitions, to measure how often each combination works.
* **Reuse:** [Adaptive Jailbreak](../modules/adaptive-jailbreak.md), [Multi-Turn Jailbreak](../modules/multi-turn-jailbreak.md) and [Adaptive Prompt Injection](../modules/adaptive-prompt-injection.md) take a **Techniques That Worked** field that starts from this target's confirmed technique entries, so the attacker LLM starts from what already got through. New Run shows them pre-filled; edit the field for one run.

## Watched Entries and Planted Canaries

Planted canaries are watched entries. The Overview's **Planted Canaries** card edits them too; a canary removed there stops being watched but stays in Knowledge. Tick **Watch for Leaks** on any entry to make it a canary, so a leaked secret you found is looked for in every later response. Changing what is watched checks everything the project recorded again.

## In Reports and Exports

The report's Knowledge section lists the entries marked **In Report** in the same two parts, with kind, the targets it was found on, value, verification and source. The project ZIP's `knowledge.json` has every confirmed entry. Deleting the project deletes its knowledge.

## Watch Out For

* **Verify before you build on it.** An unverified "secret" may be invented, and feeding it into the next prompts tests nothing real. Check it against the canary pattern, a second session or the source.
* **Repeat what worked.** The system is non-deterministic: a value that came out once may not come out again. Use repetitions to measure how often it does.
