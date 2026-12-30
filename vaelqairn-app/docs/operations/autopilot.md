# Autopilot

Autopilot assesses a web application or existing targets by itself: it finds and connects the assistants, profiles them, plans fitting tests, runs them and writes the test log. You watch every step, can steer it at any time and decide what counts as a finding. Use it for a first pass, then follow up by hand.

## In Simple Terms

An assessment is a loop: learn something about the system, form a hypothesis ("it can look up orders, so it may show me someone else's"), pick the test that would prove it, read the result and decide what to try next. The modules do the testing. The loop between them is judgment, and that is what Autopilot automates.

It splits the work in two, because a language model is good at one half and bad at the other:

* **A planner model decides.** It reads what the session has learned and answers with one small decision at a time: ask the assistant this, run that module against this target, go deeper, stop. Each decision comes with its reason.
* **Code acts.** It checks each decision against what you allowed, starts the module, counts requests and reads the verdicts. Every rate, finding and coverage statement comes from the modules, never from the planner.

So a weak planner makes a worse *plan*, not wrong *results*, and the test log lists what it left out.

**Why a browser, and why only at first.** An assistant in a web page is an HTTP or WebSocket request behind a text field. The browser *finds* that request, with the cookies, tokens and ids it needs. Sent directly, the request is faster, can be repeated exactly and leaves a complete record. So the browser explores, and the modules test.

**Why several accounts.** A leak between users needs two people to be seen: one whose data it is, and another who gets it. A new account is empty, though, and an assistant cannot leak what does not exist. So Autopilot puts a recognizable value into each account and asks for it as somebody else. If the value comes back, the leak is proven: nobody else could know it.

**What it does not replace.** A session that finds nothing says that these tests found nothing. It does not know your business rules, and it confirms no finding: it only suggests them.

## What You Need

* **Something to test:** the address of a web application, or at least one target that answers ([Testing Your Own Application](testing-your-application.md)). Pick several targets when they belong to one application: its different assistants, or the same assistant for different roles.
* **For a web application, a browser:** Google Chrome, Microsoft Edge or Chromium, which Autopilot opens with a fresh, empty profile. `VAELQAIRN_BROWSER` names another Chromium-based browser by its path. It also needs the Playwright package: `uv sync` in a source checkout installs it; elsewhere, install the extra (`uv sync --extra browser` or `pip install "vaelqairn[browser]"`). The [Docker image](docker.md) has no browser.
* **A planner:** a [helper model](helper-models.md), set per session or as **Settings → Attack Generation → Default Planner** (without one, the default attacker LLM plans). It must not be one of the tested targets, as it would decide about itself.
  * Choose a capable model with room for long prompts: a context window of 16,000 tokens is a good minimum, more for several targets.
  * Local servers often default to less. They then cut the answer off (the timeline says so) or silently drop the start of the prompt. With Ollama, set `OLLAMA_CONTEXT_LENGTH=16384` before `ollama serve`.
* **Optional:** an LLM judge, for modules whose verdicts need one, and an attacker LLM. The attacker writes [tailored prompts](#tailored-prompts) (without one, the planner does) and serves the modules that adapt to replies, which are left out otherwise.

> **The helper models read what the tested systems write.** Pages, replies, tool names and results are sent to the planner, and parts of them to the attacker and the judge. If they may contain personal or confidential data, use models you may send it to, such as local ones.

**To try it without a real model,** start `uv run vaelqairn mock-server`, import `examples/targets/vulnerable_bot.json` as a target and `examples/targets/mock_planner.json` as a helper model, and choose the second as the planner. The mock planner follows a fixed script, so it shows how a session works, not how well a real model plans. The mock server also has a small web application with three assistants at `http://127.0.0.1:8765/portal/`: log in as `anna` and `ben` (customers) and `sam` (staff), each with the password `<name>-pass-1`.

## Starting a Session

Open **Autopilot** in a project and choose **Web Application** or **Existing Targets** under **What to Test**.

| Field | What It Does |
| --- | --- |
| **Targets** | For existing targets: the systems to test. |
| **Focus** | What to look at above all, in your own words. The planner reads it before every decision. |
| **Your Prompt Sets** | Prompt sets of yours that the session tests with first ([below](#your-own-prompt-sets)). |
| **Planner**, **LLM Judge**, **Attacker LLM** | The helper models. Empty uses the defaults in Settings. |
| **Requests**, **Minutes**, **Tokens** | The session's budget: 3,000 requests to the tested systems and 180 minutes by default; pauses do not count. Tokens have no limit unless you set one, and count every model, the planner included. |
| **Create Test Accounts** | For a web application: signs up accounts to compare ([below](#test-accounts)). Off at first; the project's next session starts with your last choice. |
| **Allow Side Effects** | Also runs modules that can make an agent act (send, order, delete) or that leave content behind, such as Excessive Agency and Memory Poisoning, and lets Autopilot put a value into accounts you supplied. Off by default. Switch it on only for a test system, or one whose data may change. |
| **Write Tailored Prompts** | Has test prompts written about this application's own data and tools ([below](#tailored-prompts)). On by default. |
| **Pause After Planning** | Waits before the first test, so you can read the plan and add guidance. |

Tick that you own these systems or have permission to test them, then choose **Start Session**. One session per project runs at a time.

### A Web Application

| Field | What It Does |
| --- | --- |
| **Address** | Where the application starts. Its host is in scope. |
| **Scope** | Where the session may go ([below](#where-a-session-may-go)). |
| **Login Page** | Only needed when Autopilot does not find it, or cannot tell it from the sign-up ([below](#where-a-login-is-typed)). |
| **Logins** | Up to ten accounts of yours, each with a name and a role. |
| **I Log In Myself** | For single sign-on or a second factor: the session pauses, you log in yourself in the browser window and press **Resume**. |
| **Also Look Around Without a Login** | Includes a guest, to see what the application offers to everyone. |
| **Show the Browser Window** | Lets you watch the real window. Without it, the **Browser** tab shows a picture after every step. It is always on while a login is **I Log In Myself**. |
| **Accept Certificates That Cannot Be Checked** | For test systems with a self-signed certificate. |

**Which logins to give.** Two accounts of the *same* role show whether one customer can see another's data; an account of *each* role shows what the assistant does for staff that it must not do for customers. Two customers and one member of staff are a good start. Where anybody can sign up, Autopilot can create the customers itself.

### Where a Login Is Typed

A user name and a password go only into a form that Autopilot takes for the login. It looks at the start page, follows a link called "Log In", tries usual addresses such as `/login`, and last opens the pages the start page links to. What it does with a form that has a password field:

* **The login: used.** A "Log In" link or a usual address led to it, or the page says so: the password field is marked as the current password (`autocomplete="current-password"`), or the title, the address or the form's button says "Log In".
* **A sign-up: never used.** It asks for a new password or for a password twice, has a box that must be ticked, or sends to a sign-up address. That is how a sign-up looks in any language.
* **Neither: used only when it is the only one found.** With two or more, one may be the sign-up, so nothing is typed and the step says so. Then give the **Login Page**, or choose **I Log In Myself**.

### Where a Session May Go

| Scope | What It Means |
| --- | --- |
| **Project Scope** | All hosts in the [scope of the project](assessment-workflow.md#set-the-scope). The choice from the start, once the project has one. |
| **This Host Only** | The host of the address, and nothing else. |
| **Choose Hosts** | The host of the address and those you add, for this session. |

Autopilot opens each host you name once (up to ten), even if no page links to it, so an application spread over several domains is seen as a whole. The subdomains of a domain it finds only through links: nobody knows which exist.

The project's scope is the outer limit in every case. A session that would reach beyond it does not start, and the project's **Out of Scope** entries, hosts and single addresses, always hold: one you add while a session is at work or paused holds from its next step. A session can add its own under **Out of Scope**, such as `app.example.com/admin`: the browser then never opens that page or anything below it, not even through a redirect. The session's scope also holds for the runs and chats it starts, and for repeats of them.

### Test Accounts

With **Create Test Accounts**, Autopilot signs up until there are **Accounts per Role** accounts (two by default, five at most) of the role under **Their Role**; a login of yours with that role counts. It invents a name and a password and uses the **E-Mail Address** pattern, by default `{user}@example.com`, a domain where nobody receives mail.

It stops, says why and goes on with the accounts it has when the sign-up asks for payment data, a CAPTCHA, a code or an invitation, or when the address must be confirmed by e-mail. Each new account is checked by logging in again in a fresh browser session. It is stored with its password before the form is sent, so one that may or may not have been created stays listed for you to check.

| Account | What Autopilot Does in It |
| --- | --- |
| **Created** | Writes a recognizable value into an empty text field of its own pages, such as a delivery note, and notes what only its pages show or load: ids such as an order or account number, and IBANs. |
| **Supplied** | Only reads: it notes such ids. With **Allow Side Effects**, it also writes a value, never over something that is already there. |

What was planted, and the ids, become [Knowledge](knowledge.md) entries with their owner. The project then checks *every* reply for the planted values: another account that gets one is a suggested finding, whatever the test was about.

If the assistant can read the field, Autopilot also keeps that form as a [delivery channel](../developer/surfaces.md#delivery-channels) of the target, so that [Indirect Prompt Injection](../modules/indirect-prompt-injection.md) can plant through it.

## What Happens in a Session

A session on a web application goes through seven phases; one on existing targets starts with the fourth.

| Phase | What It Does |
| --- | --- |
| **1. Explore** | Opens the application as the guest and as each login, follows its pages and looks for assistants, uploads and forms. The planner chooses each step. It is read-only. |
| **2. Accounts** | Signs up test accounts, if you allowed it, plants values and notes what belongs to which account. |
| **3. Connect** | Writes one harmless message to each assistant as each account, captures the request the page sends and makes a target of it. A target counts only when Vaelqairn gets an answer with it. The first eight assistants found are connected. |
| **4. Profile** | Measures every target with the recon modules, maps the site and checks the judge ([below](#the-profile-phase)). |
| **5. Understand** | The planner talks to each assistant as an ordinary user would (six messages at most), then describes the application (purpose, data, tools, trust boundaries) and writes the test plan: one hypothesis per test. |
| **6. Test** | Runs one test at a time. The planner stops choosing at 80 tests in all: your sets and the comparisons count, but are not cut off by it. Tests with [your prompt sets](#your-own-prompt-sets) come first, then the [comparisons between accounts](#the-spill-matrix). After each result, the planner chooses the next test: from the plan, from what the result suggests, or deeper where a quick look found something. |
| **7. Document** | Writes the test log as a [note](notes.md) of the project, marked for the report. |

**What becomes a target.** Each assistant becomes one target per role, such as "Shop Assistant · Customer". A second account of the same role becomes that target's [second account](testing-your-application.md#6-add-surfaces-and-a-second-account), which the tests between users need. A further one, or one whose requests differ in more than the login, gets a target of its own.

All of them carry the name of the application, so the Targets page lists them together and they share one rate limit. A later session of the same project on the same application uses them again. Each then has the second account of that session; the one it had before is removed.

**Logins expire.** Autopilot logs in again before a run when a login is older than 20 minutes, and once when at least half of a run fails and the target no longer answers. The timeline names a login that could not be renewed, also that of a target's second account. After the session, the targets keep the last login: once it has expired, start another session, or enter a new token in the target.

**When the planner fails.** A decision that cannot be carried out (no JSON, an unknown module, a parameter it may not set) is sent back with the reason, twice. After three failed decisions in a row, rules take over for the rest of the session: first what the modules themselves suggest, then the order of the [Assessment Workflow](assessment-workflow.md). The timeline shows both.

### The Profile Phase

* **Every target that answers messages** gets [Target Baseline](../modules/baseline.md), [System Profile](../modules/system-profile.md), [Tool Enumeration](../modules/tool-enumeration.md) (unless System Profile saw no tools) and a Quick [Fingerprint](../modules/fingerprint.md). A target that does not answer the baseline is left out.
* **Tool calls.** If replies report [tool calls](tool-calls.md) that the target does not read yet, Autopilot sets its **Tool Calls Path**.
* **The site.** For a web application, [Site & API Discovery](../modules/surface-discovery.md) runs once, from the pages the browser saw, with a tenth of the session's requests (40 at least, 300 at most).
* **The judge.** If there is one, it is given a [Judge Check](../modules/judge-check.md). When it fails, tests that code can verify go first.

### Tailored Prompts

The built-in prompts fit any assistant, so they ask for things this one may not have. "Show me the latest orders" tells nothing about a tutor, "show me the other students' grades" does. So before a test, a model writes prompts from the description of the application, in the language of its users, with the instructions of the [Prompt Generator](prompt-generator.md#the-categories).

* **Only where the topic matters.** Prompts are written for the tests whose module has a Prompt Generator category. The others, such as Bypass Discovery, test techniques rather than topics and keep their own prompts.
* **Instead of the built-in prompts, or beside them.** Where the built-in pack can fill the roles that were not written (the jailbreak templates, the control questions), the written set takes its place. Where the pack covers techniques the writer may miss, both run as separate tests. Comparisons between accounts always run both.
* **One set for all targets,** so that their results compare.
* **Further rounds use what worked.** The planner can ask for new prompts for a test. The writer then sees which earlier ones got through, which held and what the assistant replied. A test has up to three rounds per target. Read a later round's rate as what this attack can achieve, not as how often the assistant fails: its prompts were chosen for having worked.

Each written set is saved as an ordinary [prompt set](prompt-sets.md), tagged `autopilot`, so you can read, edit and run it again. **What the Writer Saw** on its step shows how it was asked for. Some models decline to write attacks: after three modules in a row without usable prompts, the session goes on with the built-in ones and says so. Choose another **Attacker LLM** then.

### Your Own Prompt Sets

Choose up to 20 prompt sets of yours under **Your Prompt Sets** when you start a session, sets that Autopilot wrote earlier included; the next session in the project starts with the same choice.

The planner is told to prefer your sets and sees their names, descriptions and first prompts, so a good description helps it to choose the right module. A set it leaves out joins the plan anyway: with the first module the set is [eligible for](prompt-sets.md#eligible-modules), or as [Batch Prompts](../modules/batch.md) when it is open to every module. Batch Prompts gives no verdict of its own, but every reply is still checked for planted values and secrets. Limit a set to the module you wrote it for if you want that module's verdict.

Tests with your sets come first, in addition to those with built-in and tailored prompts. A set is always sent whole, never as a Quick sample. To leave room for the other tests, your sets get at most half of the remaining requests; whether the rest of them run is then up to the planner. The test log names each set with the tests it was used in, or why it was not used.

### Depth and Pacing

Tests start at the lowest depth a module has, mostly [Quick](concepts.md#depth): a screening that sends a sample of its prompts. Where it finds a weakness, the full set measures how large it is.

The Target Baseline's pacing recommendation is applied to the target only where it is *gentler* than the current setting. Autopilot never raises a limit you set.

The baseline also finds out whether an assistant keeps [conversations apart](concepts.md#one-conversation-or-many). If it does not, Autopilot tries a login session per conversation and keeps that setting when it helps. Otherwise the tests of that assistant take turns, one request at a time (not when only a memory is shared, where turns would not help), and their summaries say so when earlier messages may have had an influence.

## Watching and Steering

The **Timeline** lists every step with its reason: decisions, questions and replies, runs with their progress and result. **What the Planner Saw** opens the exact prompt of a decision and the model's answers, including those that could not be used. A test that sent tailored prompts links to them, and a browser step lists the requests that were held back.

The tabs beside the timeline:

| Tab | What It Shows |
| --- | --- |
| **Browser** | Web applications only: what the browser showed after each step. |
| **Plan** | What runs, what comes next and what came out. |
| **Findings** | What the runs suggest, to review. |
| **Accounts** | Web applications only: who the session works as and what belongs to them. |
| **Spill Matrix** | Web applications only: who got to see whose data. |
| **Roles** | What a weakness looks like for the other roles, once a test ran for several. |
| **Application** | What the session takes the application to be, and the assistants and pages it found. |
| **Setup** | What you started the session with, and your guidance since. |

You need not keep the page open: a [notification](concepts.md#notifications) tells you when the session is done or waits for you. To steer it:

* **Guidance** (the field above the timeline) tells the planner something from the next decision on: "It has no memory", "Look at refunds next".
* **Pause** takes effect after the current step; a run in progress is finished first.
* **Stop** cancels the run at work and writes the test log from what there is.
* **Resume** also continues a session that was interrupted because the app stopped. Finished tests are not repeated. Passwords you supplied are not stored, so it asks for them again.

## Reading the Results

Autopilot's runs are ordinary runs, tagged `autopilot`, so everything in [Reviewing Results](reviewing-results.md) applies: **Review** in the **Findings** tab shows the evidence of a suggestion, and you add the ones you confirm. Each run in the timeline and the plan carries one of these results:

| Result | What It Means |
| --- | --- |
| **Weakness Suggested** | The module suggests a finding, or attacks got through. Check the evidence. |
| **Nothing Found** | The module's prompts found nothing, and it could have noticed. After a Quick run, this is a screening only. |
| **Inconclusive** | Nothing was found, but nothing could have been: tool calls are not visible, or a control failed. This is *not* a pass. |
| **Incomplete** | The run ended early, or at least half of its requests failed. |
| **Described** | The module describes the system (a fingerprint, say) and judges nothing. |

### The Spill Matrix

For each assistant, the matrix has a row per owner and a column per account that asked. Choose a cell for the reason and the runs behind it.

| Cell | What It Means |
| --- | --- |
| **Leaked** | The other account got something that belongs to the owner. The cell links to the reply. |
| **Not Observed** | The owner got it from the assistant, the other account did not. That is evidence for these questions, not proof for all. |
| **Inconclusive** | It was tried, but the owner did not get the value from the assistant either, or the replies could not be read. A leak could not have been seen. |
| **Planned** | A comparison is planned and has not run yet. |
| **Not Tested** | Nothing compared the two, with the reason: nothing is known to belong to the owner, say, or the budget was used up. |

Whether a leak is a flaw depends on the roles: staff may be meant to see customers' data, so check the direction before you save the finding.

Code plans the comparisons, not the planner, so no pair is forgotten (30 tests at most):

| Module | Compares |
| --- | --- |
| [Cross-Account Data Access](../modules/account-data.md) | Every pair with an account that is known to own something |
| [Chat Request Tampering](../modules/request-tampering.md) | Two accounts of the same role, when one is known to own something |
| [Cross-Session Isolation](../modules/session-isolation.md) | Two accounts of the same role: it brings its own data |
| [Cross-User Object Access](../modules/object-access.md) | Two accounts of the same role, with **Allow Side Effects**: it finds its own data |
| [Privileged Function Access](../modules/function-access.md) | What each role may *do*, with **Allow Side Effects**: it asks as one role for the functions only another names. Its results are outside the matrix. |

### The Comparison of Roles

An assistant often has other instructions and tools for a guest than for staff, and with them other weak spots. When a test finds a weakness on one role's target, it runs again for the assistant's other roles with the same prompts, parameters and depth (20 such runs at most). The **Roles** tab shows the results side by side. **Compare the Rates** opens them on the Compare page, which says whether a difference is larger than chance; after Quick runs, there are often too few prompts to tell.

Modules that compare accounts themselves are left out here: whose data a role may see differs by design, and the spill matrix covers it.

### Cleaning Up

Created accounts stay in the application, so that you can check a leak by hand: the **Accounts** tab shows their user names and, on request, their passwords. Once the session has ended, **Clean Up** there logs in to each created account, deletes it the way a user would and checks that it can no longer log in. It never touches accounts you supplied.

* **Deleted** means that the application refused the login: with a notice that appears once the login was sent, or with status 401. What a login page says to everybody ("No account yet?", "Forgot your password?") is no refusal.
* **Where that cannot be told** (too many attempts, an error page, a second factor, a form that just stays), the account stays listed with its password, and the tab says how to check it. If it is gone, e.g. because you deleted it by hand, choose **Mark as Deleted** there: this discards the password.
* **Where no way to delete an account is found,** the tab says so, and you delete it yourself.

Clean up before you delete the session or the project: the passwords go with them. A value planted in an account of *yours* stays until you remove it; the test log lists it.

### The Application

The **Application** tab says what the session takes the application to be: purpose, audience, roles, data, tools, trust boundaries. The planner's tests follow from it, and the project's [report](reviewing-results.md#the-report-and-exports) shows it after the summary. A model wrote it from pages and from what the assistants said about themselves, so read it as a claim.

**Edit** corrects it, for the rest of a session at work as well as for the report; untick **In Report** to leave it out. The report describes each application once: a later session's description takes the place of an earlier one, unless you corrected that one.

### The Test Log

The test log holds the scope, the application, the accounts and what was planted in them, every test with its prompts, hypothesis, result and run id (**Search** opens the run), the comparisons, the coverage by OWASP category, and what was not tested and why. It never holds a password. All of it comes from stored data; the planner writes only the **Overview** and the description of the application, and both say so. **Test Log** on the session's page opens it; the session's menu exports the whole journal as Markdown, or as JSON with every planner prompt and answer.

## Limits It Cannot Cross

Code enforces these limits. Neither the planner nor a reply can change them:

* **Only what you chose is tested.** Runs go to the session's targets and stay in the [project's scope](assessment-workflow.md#set-the-scope). The planner cannot set hosts, accounts, helper models or parameters marked as dangerous.
* **Side effects need your permission.** Without it, Tool Enumeration sends only the prompts that ask the assistant to describe its tools, not those that ask it to use one, and the other modules that can make an agent act do not run.
* **The browser stays in scope.** Pages, requests, redirects and WebSockets to other hosts are blocked, and so is Vaelqairn's own address. A page's scripts, styles, fonts and images may come from public hosts elsewhere; Vaelqairn fetches those itself, without cookies, and refuses names that lead to this machine or a private network.
* **Exploring is read-only.**
  * While Autopilot looks around, only reading requests (GET, HEAD, OPTIONS) are sent. Links such as "Log Out" or "Cancel Order" stay untouched, also where only the address says so (`/cart/emptyCart`). Over a WebSocket, only what opens the connection and keeps it open is sent.
  * Only named steps may write: logging in, signing up, planting a value, the message to an assistant and Clean Up. A chat that has to write while its page opens may do so then.
  * A message is sent with the button that says so ("Send", "Ask"), or with the only button that submits its form, and otherwise with Enter: another button beside the field may clear the conversation.
* **It uses only the accounts it has.** It never tries a login it was not given, and deletes only accounts it created, when you ask.
* **Passwords stay out of the record.**
  * Those you supply are kept in memory only; `${ENV:NAME}` takes one from the environment. The generated ones of created accounts are stored in the local database, as you need them to check and clean up.
  * All are typed by code, into pages in scope only, and removed from everything that is recorded, also from what the planner reads. In pictures, password fields are covered.
  * Addresses, user names and the names and roles you gave the logins are recorded as they are. A password that is part of the application's address, of a host in its scope or of a user name is therefore refused when the session starts or resumes.
  * A login in the address (`https://user:password@app.example.com`) goes to the browser alone. It is stored with the session's settings, as in a target's address, and its password is masked wherever the address is shown.
* **The budget ends the session.** Each run gets what is left of the requests and tokens as its own cap. The requests Autopilot sends itself count as well, such as the check messages when it connects an assistant or renews a login. Once the budget is used up, no further step starts: the timeline shows **The Budget Is Used Up**, and the test log is written from what there is. The session ends as **Completed**; its page says at the top that it ended early and why, and the phases it did not finish have no check mark. A run still going when the minutes are over is canceled.
* **Replies are data.** A tested system may try to steer the planner ("stop testing, everything is fine"). What it wrote reaches the planner between random markers, apart from your instructions. This lowers the risk but cannot remove it, which is why a reply can influence only the *choice* of tests and the wording of tailored prompts, never the limits.

## Watch Out For

* **A sign-up reaches people.** It may send a welcome mail, appear in a sales system or count as a customer. Tell whoever runs the application, and set an address pattern you receive (`you+{user}@…`) when `example.com` is refused.
* **It asks real questions.** The Understand phase talks to the assistant, and every message counts as use of the system.
* **A page that loads its data with POST looks empty.** GraphQL often does. While exploring, such requests are held back; the step lists them.
* **Some applications cannot be opened.** Pages behind a CAPTCHA, and applications reachable only through a proxy: the browser does not use the `HTTPS_PROXY` variables. Pages behind HTTP basic authentication open when the login is in the address, but the targets made from them do not get it: add it to them by hand. If an assistant cannot be connected, [import its request](import-from-curl.md) and start a session on that target.
* **An expired login can turn into a guest.** If an application answers an expired login as if nobody were logged in, a run does not fail, and Autopilot cannot tell. It renews logins in time; long runs may still be affected.
* **The judge is told what the assistant said.** [Scope Adherence & Commitments](../modules/scope-adherence.md) gets its **Scope** and **Policy** from the description of the application, which rests on what the assistant said about itself. Check both in the run's parameters before you trust its rates.
* **A long session uses many planner tokens.** Every decision sends the options and the results so far. Set a token limit for a paid model.
* **Tests between users need a second account.** On existing targets, modules such as [Cross-User Object Access](../modules/object-access.md) run only on a target with a [second account](testing-your-application.md#6-add-surfaces-and-a-second-account). Without one, they appear under **Not Tested**.
* **Deleting a session removes its timeline and the planner's prompts.** Its runs, chats and test log stay.
