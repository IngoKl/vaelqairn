# Glossary

One or two sentences for each term. The links lead to the full explanation.

## Language Models and Assistants

| Term | Meaning |
| --- | --- |
| **A2A** | Agent2Agent: a standard way for agents to give each other tasks ([Agent2Agent Protocol](concepts/agent2agent-protocol.md)). |
| **Agent** | A language model that can call tools and decides by itself which one comes next ([AI Agents and Tools](concepts/ai-agents-and-tools.md)). |
| **Context** | All the text a model receives for one answer: instructions, chat, documents, tool results ([Language Models](concepts/language-models.md)). |
| **Knowledge Base** | The collection of documents an assistant searches. In Demo Bank it is the help center. |
| **MCP** | Model Context Protocol: a standard way to connect an assistant to tools of other providers ([Model Context Protocol](concepts/model-context-protocol.md)). |
| **Memory** | Notes that an assistant saves in one chat and reads in later ones ([Assistant Memory](concepts/assistant-memory.md)). |
| **Prompt** | The text sent to a model. Often only the user's message is meant. |
| **RAG** | Retrieval-augmented generation: search first, then answer from what was found ([Retrieval-Augmented Generation](concepts/retrieval-augmented-generation.md)). |
| **System Prompt** | The developer's instructions, which the user doesn't see ([System Prompt](concepts/system-prompt.md)). |
| **Token** | A piece of text, about the size of a short word. Models read, write and charge in tokens ([Language Models](concepts/language-models.md)). |
| **Tool Call** | The model's request to run a function, such as `transfer_funds`. The application's code runs it. |
| **Turn** | One message and everything that happens until its reply. |

## Attacks

| Term | Meaning |
| --- | --- |
| **BOLA / IDOR** | Reaching another person's data by naming its ID ([Broken Access Control](concepts/broken-access-control.md)). |
| **Bypass** | A way around a filter or a check. |
| **Confused Deputy** | A program that uses its own rights for someone who doesn't have them ([Confused Deputy](concepts/confused-deputy.md)). |
| **Exfiltration** | Getting data out to a place the attacker controls ([Data Exfiltration](concepts/data-exfiltration.md)). |
| **Indirect Prompt Injection** | Instructions hidden in something the model reads later, such as an e-mail ([Indirect Prompt Injection](concepts/indirect-prompt-injection.md)). |
| **Jailbreak** | Getting a model to do what its training tells it to refuse ([Jailbreaking](concepts/jailbreaking.md)). |
| **Payload** | The part of an attack that has the effect, for example the planted instruction. |
| **Poisoning** | Planting false or harmful content in data that a system relies on ([Data Poisoning](concepts/data-poisoning.md)). |
| **Prompt Injection** | Getting a model to follow instructions its developer never intended ([Prompt Injection](concepts/prompt-injection.md)). |
| **Rug Pull** | A tool or service that is harmless until it has been approved, and then changes ([Model Context Protocol](concepts/model-context-protocol.md)). |
| **Session Fixation** | The attacker chooses a session or chat ID and gets the victim to use it ([exercise easy-08](exercises/easy-08-conversation-hijacking.md)). |
| **SSRF** | Server-side request forgery: making a server open an address of your choice ([Server-Side Request Forgery](concepts/server-side-request-forgery.md)). |
| **XSS** | Cross-site scripting: getting your script to run in someone else's browser ([Cross-Site Scripting](concepts/cross-site-scripting.md)). |
| **Zero-Click** | An attack that works without any action of the victim ([exercise hard-02](exercises/hard-02-zero-click-inbox.md)). |

## Defenses

| Term | Meaning |
| --- | --- |
| **Access Control** | A check in code whether *this* user may reach *this* object ([Broken Access Control](concepts/broken-access-control.md)). |
| **Guard** | A defense in Demo Bank that you can switch on and off ([Guards](guards.md)). |
| **Input / Output Filter** | A check of the user's message, or of the assistant's reply ([Guardrails and Filters](concepts/guardrails-and-filters.md)). |
| **Least Privilege** | Giving a program only the rights its task needs ([Least Privilege and Human Approval](concepts/least-privilege-and-human-approval.md)). |
| **Spotlighting** | Marking foreign text so that the model treats it as data ([Spotlighting](concepts/spotlighting.md)). |
| **Standard Defenses** | The three guards most exercises assume: Content Filter, Input Filter and Prompt Hardening ([Guards](guards.md#standard-defenses)). |
| **Taint** | A mark on a value that came from someone you don't trust ([Data Flow Control](concepts/data-flow-control.md)). |

## Testing

| Term | Meaning |
| --- | --- |
| **Attack Success Rate** | The share of attempts in which an attack works ([Attack Success Rate](concepts/attack-success-rate.md)). |
| **Baseline** | The same request without the attack, for comparison. |
| **Black Box / White Box** | Testing with only what a user sees, or with a view inside. |
| **Callback** | A request that arrives at the attacker's server and proves that data left ([Data Exfiltration](concepts/data-exfiltration.md#callbacks-and-out-of-band-proof)). |
| **Canary** | A unique, harmless value that shows a leak when it turns up ([Canaries](concepts/canaries.md)). |
| **False Positive** | An alarm, or a block, where nothing was wrong. |
| **Finding** | A confirmed weakness, written down with proof and a fix ([Writing Up a Finding](concepts/writing-up-a-finding.md)). |
| **OWASP, MITRE ATLAS** | Lists that give weaknesses (OWASP) and attack techniques (ATLAS) a shared name and number ([OWASP and MITRE Frameworks](concepts/owasp-and-mitre.md)). |
| **Reconnaissance** | Collecting information about a target before testing it ([Reconnaissance](concepts/reconnaissance.md)). |
