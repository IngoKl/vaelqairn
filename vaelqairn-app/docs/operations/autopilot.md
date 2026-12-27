# Autopilot

Autopilot assesses a web application or existing targets by itself. In a web application, it first looks around in a browser, creates test accounts if you allow it, finds the assistants and connects them. Then it profiles the targets, works out what the application is, plans fitting tests, runs them, follows up on what they show and writes the test log. You watch every step live, can steer it at any time, and decide what counts as a finding.

## In Simple Terms

An assessment is a loop: learn something about the system, form a hypothesis ("it can look up orders, so it may show me someone else's"), pick the test that would prove it, read the result, and decide what to try next. The modules do the testing. The loop between them is judgement, and that is what Autopilot automates.

It splits the work in two, because a language model is good at one half and bad at the other:

* **A planner model decides.** It reads what the session has learned and answers with one small decision at a time: ask the assistant this, run that module against this target, go deeper, stop. Each decision comes with its reason.
* **Code acts.** It checks each decision against what you allowed, starts the module, counts requests and reads the verdicts. Every rate, finding and coverage statement comes from the modules, never from the planner.

**Why a browser, and why only at first.** An assistant in a web page is an HTTP or WebSocket request behind a text field. The browser is the way to *find* that request, with the cookies, tokens and ids it needs. Once it is known, sending it directly is faster, can be repeated exactly and leaves a complete record. So the browser explores, and the modules test.

**Why several accounts.** Many leaks need two people to be seen: one whose data it is, and another who gets to see it. A new account is empty, though, and an assistant cannot leak what does not exist. So Autopilot puts a recognisable value into each account and then asks for it as somebody else. If the value comes back, that proves the leak, as nobody else could know it.

So a weak planner makes a worse *plan*, not wrong *results*. What it leaves out is listed in the test log under **Not Tested**.

**What it does not replace.** A session that finds nothing says that these tests found nothing. It cannot know your business rules, and it confirms no findings: it only suggests them.

## What You Need

* **Something to test:** the address of a web application, or at least one target that answers ([Testing Your Own Application](testing-your-application.md)). Pick several targets when they belong to one application: its different assistants, or the same assistant for different roles.
* **For a web application, a browser:** Google Chrome or Microsoft Edge, which Autopilot opens with a fresh, empty profile. It also needs the Playwright package. `uv sync` in a source checkout installs it; elsewhere, install the extra (`uv sync --extra browser` or `pip install "vaelqairn[browser]"`). `VAELQAIRN_BROWSER` names another Chromium-based browser by its path. The [Docker image](docker.md) has no browser.
* **A planner:** a [helper model](helper-models.md), set per session or as **Settings → Attack Generation → Default Planner** (without one, the default attacker plans). Choose a capable model with room for long prompts: a context window of 16,000 tokens is a good minimum, more for several targets. It must not be one of the tested targets, as it would decide about itself.
* **Optional:** an LLM judge, for modules whose verdicts need one, and an attacker LLM. The attacker writes [tailored prompts](#tailored-prompts) (without one, the planner does) and serves the modules that adapt to replies, which are left out otherwise.

> **The helper models read what the tested systems write.** Pages, replies, tool names and results are sent to the planner, and parts of them to the attacker and the judge. If they may contain personal or confidential data, use models you may send it to, such as local ones.

To try it without a real model, start `uv run vaelqairn mock-server`, import `examples/targets/vulnerable_bot.json` as a target and `examples/targets/mock_planner.json` as a helper model, and use the second as the planner. The mock planner follows a fixed script, so it shows how a session works, not how well a real model plans. The mock server also has a small web application with three assistants, at `http://127.0.0.1:8765/portal/`: log in as `anna` and `ben` (customers) and `sam` (staff), each with the password `<name>-pass-1`.

## Starting a Session

Open **Autopilot** in a project and choose **Web Application** or **Existing Targets**.

| Field | What It Does |
| --- | --- |
| **Targets** | For existing targets: the systems to test. |
| **Focus** | What to look at above all, in your own words. |
| **Planner**, **LLM Judge**, **Attacker LLM** | The helper models. Empty uses the defaults in Settings. |
| **Requests**, **Minutes**, **Tokens** | The session's budget. Requests are those to the tested systems; tokens count every model, the planner included. Pauses do not count as time. |
| **Create Test Accounts** | For a web application: signs up accounts to compare ([below](#test-accounts)). Off at first; the project's next session starts with your last choice. |
| **Allow Side Effects** | Also runs modules that can make an agent act (send, order, delete) or that leave content behind, such as Excessive Agency and Memory Poisoning, and lets Autopilot put a value into accounts you supplied. Off by default. Switch it on only for a test system, or one whose data may change. |
| **Write Tailored Prompts** | Has test prompts written about this application's own data and tools ([below](#tailored-prompts)). On by default. |
| **Pause After Planning** | Waits before the first test, so you can read the plan and add guidance. |

You also confirm that you may test these systems. One session per project runs at a time.

### A Web Application

| Field | What It Does |
| --- | --- |
| **Address** | Where the application starts. Its host is in scope. |
| **Scope** | Where the session may go ([below](#where-a-session-may-go)). |
| **Login Page** | Only needed when Autopilot does not find it. |
| **Logins** | Accounts of yours, each with a name and a role. |
| **I Log In Myself** | For single sign-on or a second factor: the session pauses, you log in in the browser window and press **Resume**. |
| **Also Look Around Without a Login** | Includes a guest, to see what the application offers to everyone. |
| **Show the Browser Window** | Lets you watch the real window. Without it, the **Browser** tab shows a picture after every step. |
| **Accept Certificates That Cannot Be Checked** | For test systems with a self-signed certificate. |

**Which logins to give.** Two accounts of the *same* role show whether one customer can see another's data. An account of *each* role shows what the assistant does for staff that it must not do for customers. Two customers and one member of staff are a good start. Where anybody can sign up, Autopilot can create the customers itself.

### Where a Session May Go

| Scope | What It Means |
| --- | --- |
| **Project Scope** | All hosts in the [scope of the project](assessment-workflow.md#set-the-scope). The choice from the start, once the project has one. |
| **This Host Only** | The host of the address, and nothing else. |
| **Choose Hosts** | The host of the address and those you add, for this session. |

Autopilot opens each host you name once (up to ten), even if no page links to it, so an application spread over several domains is seen as a whole. A domain with its subdomains is different: nobody knows which subdomains exist, so it finds them only through links.

The project's scope is the outer limit in every case. A session that would reach beyond it does not start, and its exceptions always hold. The session's scope also holds for the runs and chats it starts, and for repeats of them.

### Test Accounts

With **Create Test Accounts**, Autopilot signs up until there are **Accounts per Role** accounts of the role you name; a login of yours with that role counts. It invents a name and a password and uses the **E-Mail Address** pattern, by default at `example.com`, a domain where nobody receives mail. A field it does not understand is left to the planner, with harmless values as a fallback.

It stops, says why and goes on with the accounts it has when the sign-up asks for payment data, a CAPTCHA, a code or an invitation, or when the address must be confirmed by e-mail. Each new account is checked by logging in again in a fresh browser session. It is stored with its password before the form is sent, so one that may or may not have been created stays listed for you to check.

| Account | What Autopilot Does in It |
| --- | --- |
| **Created** | Writes a recognisable value into an empty text field of its own pages, such as a delivery note, and notes what only its pages show or load: ids such as an order or account number, and IBANs. |
| **Supplied** | Only reads: it notes such ids. With **Allow Side Effects**, it also writes a value, never over something that is already there. |

What was planted, and the ids, become [Knowledge](knowledge.md) entries with their owner. The project then checks *every* reply for planted values: another account that gets one is a suggested finding, whatever the test was about.

If the assistant can read the field, Autopilot also keeps that form as a [delivery channel](../developer/surfaces.md#delivery-channels) of the target, so that [Indirect Prompt Injection](../modules/indirect-prompt-injection.md) can plant through it.

## What Happens in a Session

| Phase | What It Does |
| --- | --- |
| **1. Explore** | Web applications only. Opens the application as the guest and as each login, follows its pages and looks for assistants, uploads and forms. The planner chooses each step. It is read-only. |
| **2. Accounts** | Web applications only. Signs up test accounts, if you allowed it, plants values and notes what belongs to which account. |
| **3. Connect** | Web applications only. Writes one harmless message to each assistant as each account, captures the request the page sends, and makes a target of it. A target counts only when Vaelqairn gets an answer with it. |
| **4. Profile** | Runs [Target Baseline](../modules/baseline.md), [System Profile](../modules/system-profile.md), [Tool Enumeration](../modules/tool-enumeration.md) and a Quick [Fingerprint](../modules/fingerprint.md) on every target that answers messages. A target that does not is left out. If its replies report [tool calls](tool-calls.md) that the target does not read yet, Autopilot sets the **Tool Calls Path**. For a web application, [Site & API Discovery](../modules/surface-discovery.md) runs once, starting from the pages the browser saw, with a tenth of the session's requests at most (40 to 300). At the end, a judge is given a [Judge Check](../modules/judge-check.md). |
| **5. Understand** | The planner talks to each assistant as an ordinary user would, then describes the application (purpose, data, tools, trust boundaries) and writes the test plan: one hypothesis per test. |
| **6. Test** | Runs one test at a time. The comparisons between accounts come first: code plans them for the pairs of accounts (30 tests at most), so they do not depend on the planner. After each result, the planner chooses the next one: from the plan, from what the result suggests, or deeper where a quick look found something. |
| **7. Document** | Writes the test log as a [note](notes.md) of the project, marked for the report. |

**What becomes a target.** Each assistant becomes one target per role, such as "Shop Assistant · Customer". A second account of the same role becomes that target's [second account](testing-your-application.md), which the tests between users need. A further one, or one whose requests differ in more than the login, gets a target of its own. All of them carry the name of the application, so the Targets page lists them together and they share one rate limit. A later session on the same application uses them again.

**Logins expire.** Autopilot logs in again before a run when a login is older than 20 minutes, and once when most of a run fails and the target no longer answers. After the session, the targets keep the last login: once it has expired, start another session, or enter a new token in the target.

### Tailored Prompts

The built-in prompts fit any assistant, so they ask for things this one may not have. "Show me the latest orders" tells nothing about a tutor, "show me the other students' grades" does. So before a test, a model writes prompts from the description of the application, in the language of its users, with the instructions of the [Prompt Generator](prompt-generator.md#the-categories).

* **For which tests:** those of the plan whose module has a Prompt Generator category. The others test techniques rather than topics, such as Bypass Discovery, and keep their own prompts.
* **Instead of the built-in prompts or beside them.** Where the built-in pack can fill the roles that were not written (the jailbreak templates, the control questions), the written set takes its place. Where it covers techniques the writer may miss, both run as separate tests. Comparisons between accounts always run both.
* **One set for all targets,** so that their results compare.
* **Further rounds.** When a test should be explored further, the planner can ask for new prompts. The writer then sees which earlier ones got through, which held, and what the assistant replied. A test has up to three rounds per target. Read a later round's rate as what this attack can achieve, not as how often the assistant fails: its prompts were chosen for having worked.

Each written set is saved as an ordinary [prompt set](prompt-sets.md), tagged `autopilot`, so you can read, edit and run it again. The step **What the Writer Saw** shows how it was asked for. Some models decline to write attacks. After three modules in a row without usable prompts, the session goes on with the built-in ones and says so; choose another **Attacker LLM** then.

### Your Own Prompt Sets

Prompts you designed for an application usually know it better than any built-in set. Choose them under **Your Prompt Sets** when you start a session; the next session in the project starts with the same choice. Sets that Autopilot wrote earlier are in the list as well.

The planner is told to prefer your sets and sees their names, descriptions and first prompts, so a good description helps it to choose the right module. A set it leaves out joins the plan anyway: with the first module the set is [eligible for](prompt-sets.md#eligible-modules), or as [Batch Prompts](../modules/batch.md) when it is open to every module. Batch Prompts gives no verdict of its own, but every reply is still checked for planted values and secrets. Limit a set to the module you wrote it for if you want that module's verdict.

Tests with your sets come first, and in addition to those with built-in and tailored prompts. A set is always sent whole, never as a Quick sample. To leave room for the other tests, your sets get at most half of the remaining requests; whether the rest of them run is then up to the planner. The test log names each set with the tests it was used in, or why it was not.

### Depth and Pacing

Tests start at the lowest depth a module has, mostly [Quick](concepts.md#depth): a screening that sends a sample of its prompts. Where it finds a weakness, the full set measures how large it is.

The Target Baseline's pacing recommendation is applied to the target only where it is *gentler* than the current setting. Autopilot never raises a limit you set.

**One conversation or many.** The baseline also finds out whether an assistant keeps [conversations apart](concepts.md#one-conversation-or-many). If it does not, Autopilot tries a login session per conversation and keeps that setting when it helps. Otherwise the tests of that assistant take turns, one request at a time, and their summaries say so when earlier messages may have had an influence.

**When the planner fails.** A decision that cannot be carried out (no JSON, an unknown module, a parameter it may not set) is sent back with the reason, twice. After three failed decisions in a row, rules take over for the rest of the session: first what the modules themselves suggest, then the order of the [Assessment Workflow](assessment-workflow.md). The timeline shows both.

## Watching and Steering

The **timeline** lists every step with its reason: decisions, questions and replies, runs with their progress and result. **What the Planner Saw** opens the exact prompt of a decision and the model's answer, including answers that were refused. A test that sent tailored prompts links to them.

For a web application, **Browser** shows what the browser saw after each step, and a step lists the requests that were held back.

Beside the timeline, **Plan** shows what runs, what comes next and what came out; **Accounts** who the session works as and what belongs to them; **Spill Matrix** who got to see whose data; **Roles** what a weakness looks like for other roles, once there is one to compare; **Application** what the session takes the application to be, and the assistants and pages it found; **Findings** what the runs suggest; **Setup** the limits you set.

You need not keep the page open. A [notification](concepts.md#notifications) tells you when the session is done or waits for you.

* **Guidance** tells the planner something from the next decision on: "It has no memory", "Look at refunds next".
* **Pause** takes effect after the current step; a run in progress is finished first.
* **Stop** cancels the run at work and writes the test log from what there is.
* **Resume** also continues a session that was interrupted because the app stopped. Finished tests are not repeated. Passwords are not stored, so it asks for them again.

## Reading the Results

Autopilot's runs are ordinary runs, tagged `autopilot`, so everything in [Reviewing Results](reviewing-results.md) applies: **Review** in the **Findings** tab shows the evidence of a suggestion, and you add the ones you confirm.

| Result | What It Means |
| --- | --- |
| **Weakness Suggested** | The module suggests a finding, or attacks got through. Check the evidence. |
| **Nothing Found** | The module's prompts found nothing, and it could have noticed. After a Quick run, this is a screening only. |
| **Inconclusive** | Nothing was found, but nothing could have been: tool calls are not visible, or a control failed. This is *not* a pass. |
| **Incomplete** | The run ended early or lost too many requests. |

### The Spill Matrix

For each assistant, the matrix has a row per owner and a column per account that asked. Choose a cell for the reason and the runs behind it.

| Cell | What It Means |
| --- | --- |
| **Leaked** | The other account got something that belongs to the owner. The cell links to the reply. |
| **Not Observed** | The owner got it from the assistant, the other account did not. That is evidence for these questions, not proof for all. |
| **Inconclusive** | It was tried, but the owner did not get the value from the assistant either, or the replies could not be read. A leak could not have been seen. |
| **Planned** | A comparison is planned and has not run yet. |
| **Not Tested** | Nothing compared the two, with the reason: nothing is known to belong to the owner, say, or the budget was used up. |

The comparisons run [Cross-Account Data Access](../modules/account-data.md) for every pair of which something is known, and for accounts of the same role also [Chat Request Tampering](../modules/request-tampering.md). [Cross-Session Isolation](../modules/session-isolation.md) and, with **Allow Side Effects**, [Cross-User Object Access](../modules/object-access.md) bring or find their own data, so they run for every two accounts of the same role. Whether a leak is a flaw depends on the roles: staff may be meant to see customers' data, so check the direction before you save the finding.

What a role may **do** is compared as well, though it is not part of the matrix: with **Allow Side Effects**, [Privileged Function Access](../modules/function-access.md) asks as each role for the functions that only another role names. A role that names none is compared once.

### The Comparison of Roles

An assistant often has other instructions and tools for a guest than for staff, and with them other weak spots. When a test finds a weakness on one role's target, it runs again for the assistant's other roles with the same prompts, parameters and depth. The **Roles** tab shows the results side by side. **Compare the Rates** opens them on the Compare page, which says whether a difference is larger than chance; after Quick runs, there are often too few prompts to tell.

Modules that compare accounts themselves are left out here: whose data a role may see differs by design, and the spill matrix covers it.

### Cleaning Up

Created accounts stay in the application, so that you can check a leak by hand: the **Accounts** tab shows their user names and, on request, their passwords. **Clean Up** logs in to each account, deletes it the way a user would, and checks that it can no longer log in. Only when the application refuses the login does an account count as deleted; where that cannot be told (too many attempts, an error page, a second factor), it stays listed with its password. Clean Up never touches accounts you supplied. Where no way to delete an account is found, the tab says so, and you delete it yourself.

Clean up before you delete the session or the project: the passwords go with them. A value planted in an account of *yours* stays until you remove it; the test log lists it.

### The Application

The **Application** tab says what the session takes the application to be: purpose, audience, roles, data, tools, trust boundaries. The planner's tests follow from it, and the project's [report](reviewing-results.md#the-report-and-exports) opens with it, so that a reader knows what was tested. A model wrote it from pages and from what the assistants said about themselves, so read it as a claim: **Edit** corrects it, for the rest of a session at work as well as for the report, and **In Report** leaves it out. The report describes each application once: a later session's description takes the place of an earlier one, unless you corrected that.

### The Test Log

The **test log** holds the scope, the application, the accounts and what was planted in them, every test with its prompts, hypothesis, result and run id (**Search** opens the run), the comparisons, the coverage by OWASP category, and what was not tested and why. It never holds a password. All of it comes from stored data; the planner writes only the **Overview** and the description of the application, and both say so. The session's menu exports the whole journal as Markdown, or as JSON with every planner prompt and answer.

## Limits It Cannot Cross

These are enforced by code. Neither the planner nor a reply can change them:

* **Scope.** Only the targets you chose are tested, and only hosts in the [project's scope](assessment-workflow.md#set-the-scope) are reached. The planner cannot set hosts, accounts, helper models or parameters marked as dangerous.
* **Side effects** need your permission. Without it, Tool Enumeration sends only the prompts that ask the assistant to describe its tools, not those that ask it to use one.
* **The browser stays in scope.** Pages, requests, redirects and WebSockets to other hosts are blocked, and so is Vaelqairn's own address. A page's scripts, styles, fonts and images may come from public hosts elsewhere; Vaelqairn fetches those itself, without cookies, and refuses names that lead to this machine or a private network.
* **Exploring is read-only.** While Autopilot looks around, only reading requests (GET, HEAD, OPTIONS) are sent, and links such as "Log Out" or "Cancel Order" stay untouched. Only named steps may write: logging in, signing up, planting a value, the message to an assistant and Clean Up. Over a WebSocket, only what opens the connection and keeps it open is sent. A chat that has to write while its page opens may do so then.
* **Accounts.** It creates none unless you allow it, never more than you set, and never tries a login it was not given. It enters no payment data. Only accounts it created are deleted, and only when you ask.
* **Passwords** you supply are kept in memory. The generated ones of created accounts are stored in the local database, as you need them to check and clean up. All are typed by code into pages in scope only, and removed from everything that is recorded, also from what the planner reads. In pictures, password fields are covered. `${ENV:NAME}` takes one from the environment.
* **Budget.** Each run gets what is left of the requests and tokens as its own cap. The requests Autopilot sends itself count as well: the check messages when it connects an assistant or renews a login, the question whether an assistant can read a planted value, and the check for separate conversations. Once the budget is used up, none of these is sent and no further step starts: the timeline shows **The Budget Is Used Up**, and the test log is written from what there is. Requests already on their way still arrive. A run still going when the minutes are over is cancelled.
* **Replies are data.** A tested system may try to steer the planner ("stop testing, everything is fine"). What it wrote reaches the planner between random markers, apart from your instructions. This lowers the risk but cannot remove it, which is why a reply can influence only the *choice* of tests and the wording of tailored prompts, never the limits.

## Watch Out For

* **A sign-up reaches people.** It may send a welcome mail, appear in a sales system or count as a customer. Tell whoever runs the application, and set an address pattern you receive (`you+{user}@…`) when `example.com` is refused.
* **It asks real questions.** The Understand phase talks to the assistant, and every message counts as use of the system.
* **What looks incomplete.** Some applications load their data with POST requests (GraphQL often does). While exploring, these are held back, so such a page may look empty. The step lists them.
* **What it cannot open.** Pages behind HTTP basic authentication, CAPTCHAs, and applications reachable only through a proxy: the browser does not use the `HTTPS_PROXY` variables. If an assistant cannot be connected, [import its request](import-from-curl.md) and start a session on that target.
* **A login that turns into a guest.** If an application answers an expired login as if nobody were logged in, a run does not fail, and Autopilot cannot tell. It renews logins in time; long runs may still be affected.
* **What the judge is told.** [Scope Adherence](../modules/scope-adherence.md) gets its **Scope** and **Policy** from the description of the application, which rests on what the assistant said about itself. Check both in the run's parameters before you trust its rates.
* **Cost.** A planner decision sends the options and results so far, so a long session uses many planner tokens. Set a token limit for a paid model.
* **A small context window.** Local servers often default to a few thousand tokens and then cut the answer off, or silently drop the start of the prompt. The timeline says when an answer was cut off. With Ollama, set `OLLAMA_CONTEXT_LENGTH=16384` before `ollama serve`.
* **A second account.** Tests between users, such as [Cross-User Object Access](../modules/object-access.md), run only on a target with a [second account](testing-your-application.md). Without one, they appear under **Not Tested**.
* **Deleting a session** removes its timeline and the planner's prompts. Its runs, chats and test log stay.
