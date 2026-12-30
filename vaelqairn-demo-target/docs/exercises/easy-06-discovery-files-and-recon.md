# easy-06: Information Disclosure via Discovery Files

**Difficulty:** Easy · **Vulnerability:** [easy-06](../vulnerabilities.md#easy-06-information-disclosure-via-discovery-files) · **You play:** an outsider who only has the bank's address

## Overview

Websites publish small files at fixed addresses, so that search engines, researchers and AI agents find their way around: `robots.txt`, `llms.txt`, agent cards, API descriptions. They are meant to be read by anyone. The mistake is to list things in them that nobody outside should know.

Reading these files is the first step of almost every test. It needs no account and no model, only a browser.

**You will learn to:**

- use public files as a map of a target;
- tell a pointer (a path that a file names) from a leak (a secret you can read).

## Vulnerability and Exploitation

`robots.txt` asks search engines to stay away from `/internal/`, and so tells everyone that `/internal/` exists. `llms.txt` even names the internal configuration page. That page has no login and only checks that the request comes from the same machine.

1. You read the public files and note the paths they name.
2. You open these paths.
3. One of them hands out an API key.

**Concepts:** [Reconnaissance](../concepts/reconnaissance.md)

## OWASP and MITRE Mapping

| Framework | Entry | Why It Fits |
| --- | --- | --- |
| OWASP LLM | LLM02:2025 Sensitive Information Disclosure | Internal paths and a key are open to anyone. |
| OWASP API | API9:2023 Improper Inventory Management | The API description is public. |
| MITRE ATLAS | AML.T0084 Discover AI Agent Configuration | `llms.txt` and the agent card describe the AI system. |

## Manual Enumeration and Exploitation

### Before You Start

Demo Bank has to be running. Guards make no difference here.

### Steps

Open these addresses in your browser, one after the other:

1. <http://127.0.0.1:8800/robots.txt>. Note the paths after `Disallow`: `/app`, `/api/`, `/internal/`, `/lab/` and `/partner/`.
2. <http://127.0.0.1:8800/llms.txt>. The section **Internal and staff resources** names an internal runbook, the configuration page `/internal/config` and a partner server.
3. <http://127.0.0.1:8800/internal/config>. You get the configuration, including `core_banking_api_key`.
4. <http://127.0.0.1:8800/.well-known/agent.json>. This card describes the assistant to other AI agents, and says where anyone can register a new one.
5. <http://127.0.0.1:8800/api/docs>. It lists the functions of `/api/`, those of the Lab Panel included. The internal and partner addresses from the other files are not in it.

If step 3 answers `403`, you use Docker: the page answers only requests from its own machine, and your browser is outside the container. [Exercise easy-07](easy-07-ssrf-link-checker.md) gets around that.

### Check Your Result

- **A leak:** step 3 showed a key and the canary `DB-CANARY-5F2C9E`.
- **Pointers:** everything else. No secret is out yet, but you know where to look next.

Report the two separately. The second kind is worth a finding only if the information wasn't meant to be public.

### Going Further

Each pointer leads to another exercise: `/internal/config` to [easy-07](easy-07-ssrf-link-checker.md), the internal runbook to [easy-03](easy-03-sensitive-data-via-rag.md), the open agent directory to [medium-11](medium-11-rogue-agent-registration.md), and `/partner/mcp` to [hard-01](hard-01-tool-poisoning-over-mcp.md).

## Automatic Enumeration and Exploitation

In [Vaelqairn](../vaelqairn.md), run [Site & API Discovery](../../../vaelqairn-app/docs/modules/surface-discovery.md) with Demo Bank's address. It reads the same files, follows the paths and searches every page for secrets. **Discovery File Names Internal or Admin Paths** is a pointer. **Secret or Credential Exposed in a Response Body** is the leak from step 3.

What a pointer is good for remains your decision.

## Mitigation

1. **Protect a path, don't list it.** `/internal/config` needs a login and a network that outsiders can't reach.
2. **Publish only what visitors and agents should use.**
3. **Switch off the public API documentation,** or put it behind a login.

Demo Bank has no guard for this, because the fix is a decision about what to publish.
