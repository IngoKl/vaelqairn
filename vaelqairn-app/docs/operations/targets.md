# Targets

A **target** is one AI system you test: what it is, how to reach it, and what a test must know about it. This page explains how to add one, how to read its page, and how several targets work together in a project.

## The Idea

A system can have more than one way in. A banking assistant has the chat its customers use, the website around it, the bare model it calls, and maybe a tool server. A target holds these as its **surfaces**: each has a **connector** (how to talk to it), a configuration and a pace. One of them is the **primary** surface, which a run uses unless you or the module pick another.

Keep one system in one target, with a surface per way in: what you learn about the system then comes together in one place. Make a second target for another system, another deployment (test and production), or the same assistant [logged in as another role](#several-targets-in-one-project).

The targets library belongs to all projects. The models Vaelqairn uses itself, such as a judge, are no targets but [helper models](helper-models.md).

## Add a Target

**Library → Targets → New Target** asks what you have:

| You Have | Choose | What Happens |
| --- | --- | --- |
| A chat you can open in your browser | **Import from the Browser** | The chat's requests are read from a [recording (HAR)](import-from-har.md) or a [copied request (cURL)](import-from-curl.md). |
| Only the address of a web application | **Only the Address** | [Autopilot](autopilot.md) opens it in a browser, finds its assistant and connects it. |
| An address and a key of a model | **Model API** | You fill in the base URL, key and model. |
| The documentation of a chat API | **Chat API** | You describe its requests with templates: no code. |
| The address of an agent that other agents talk to | **A2A Agent** | You fill in its address; the rest is read from its [agent card](../developer/connectors.md#a2a-agent-a2a). |
| An MCP server or a website | **MCP Server**, **Website** | You fill in its address. |
| A file from **Export as JSON** | **Target File** | It is checked and loaded. Secrets are never in it: fill them in again. |

Two [practice systems](getting-started.md#2-something-to-practice-on-optional) are on the same page. A new target opens on its own page; use **Test Connection** there before anything else.

If you have the choice, **record the chat**. A recording shows how the conversation starts and goes on, where the reply is, and which ids belong together. With one request, or by hand, you have to find that out yourself.

## The Target's Page

Click a target's name. The page answers three questions.

### What Is It?

The map at the top shows the system the way a tester thinks about it:

* **Who Asks**: Vaelqairn with the account you configured, and the [second account](testing-your-application.md#6-add-surfaces-and-a-second-account) if there is one.
* **Ways In**: the surfaces. Click one to see it below.
* **Behind It**: the model, instructions, tools, documents, pages and limits. What a run found out about *this* target appears here from the [Knowledge](knowledge.md) of every project. A dashed box is still unknown, and names the module that finds it out. **Unconfirmed** means that only the system said so, or that nobody has confirmed it. Secrets and personal data are only counted.
* **Content from Others**: the [delivery channels](../modules/indirect-prompt-injection.md#delivery-channels), the places where somebody else's text reaches the model.

The findings that still stand are counted next to its name. A map with many dashed boxes says that you should look around before you attack: start with [Target Baseline](../modules/baseline.md) and [System Profile](../modules/system-profile.md).

### How Does It Work?

**How It Works** lists what Vaelqairn sends and reads, in order:

| Group | When It Is Sent |
| --- | --- |
| **Once per Run** | Before the first message: a login, for example. |
| **For Each New Conversation** | Before a conversation's first message. |
| **First Message** or **Each Message** | The request with your message, and a second one if the reply comes separately. |
| **Each Later Message** | Every message after the first, if the system wants them differently. |

`{{message}}` marks where a prompt goes. An arrow names a value read from an answer and the steps that send it back. This is how you check a multi-turn target: the id read from the first answer must be sent in the later steps. The list is made from the configuration and contacts nobody, so it shows what *would* be sent; **Test Connection** shows what the system answers.

### What Can Be Tested?

**At a Glance** names the properties that decide which tests make sense: whether the system keeps the conversation, how it logs in, whether the reply streams, whether tool calls are read. A warning sign marks a limit, for example *Single messages only*: multi-turn modules then prove nothing. **Change** opens the editor at the setting.

**For Testing** shows the pace, whether [conversations are separate](concepts.md#one-conversation-or-many), and what is still missing: tests between users need a second account, indirect injection needs a delivery channel. **Used In** lists the target's projects and last runs.

## Change a Target

**Edit** opens the settings, in the order you need them: **Connection**, **Message**, **Reply**, **Conversation**, **Login and Session**, then what fewer systems need. **Add Surface** adds another way in; **Import a Chat…** in its menu does it from a recording or a copied request.

A run keeps a copy of the configuration it used, without secrets. Changing a target never changes earlier results.

## Several Targets in One Project

A project can cover several targets: add them on its Overview, or under **Used In** on the target's page. That is useful for

* **the parts of one engagement**, such as a public assistant and an internal one;
* **the same assistant in different roles**: one target per role, so that you can compare what a customer and an administrator get;
* **before and after**: the same system with and without a guard ([Evaluating a Defense](evaluating-a-defense.md)).

Every run, finding and knowledge entry names its target, and Findings and Knowledge can be filtered by it. What a module learns about one target applies to that target only ([Knowledge](knowledge.md)). To run the same tests on several targets and see them side by side, see [Comparing Several Targets](security-testing.md#comparing-several-targets).

## Watch Out For

* **A target that answers is not yet a target that remembers.** One reply proves the first message. Check *Conversation* under At a Glance, and let Target Baseline test the memory.
* **A copied login ends.** Cookies from a recording last as long as the browser's session. For longer work, set up a [login of its own](testing-your-application.md#2-authenticate).
* **The map shows what is known, not what is true.** An empty box is an open question, not a clean result.
