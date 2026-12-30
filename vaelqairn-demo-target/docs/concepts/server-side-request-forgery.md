# Server-Side Request Forgery

**Server-side request forgery (SSRF) makes a server send a request to an address the attacker chooses.**

## How It Works

The server sits where the attacker doesn't: behind the firewall, next to admin services, in the cloud beside the metadata service at `169.254.169.254`. If it fetches a URL for the user, the user can point it at those places. The response comes back, or at least its timing and errors, which is enough to map hosts and ports.

![A direct request to the internal page is refused. The link checker runs on the bank's machine, opens the page and returns its content.](../assets/diagrams/ssrf.svg)

## Why It Matters for AI

"Summarize this page" and "Is this link safe?" are fetch features. The model picks the URL, the user steers the model, and the content is returned in the conversation. A model that calls an internal page "not safe" has already fetched it: look at the tool result.

## Defending Against It

- Ask whether the feature needs to fetch arbitrary URLs at all.
- Allow only `http` and `https`, resolve the host name, and refuse private, loopback and link-local addresses.
- Connect to the address that was checked. Otherwise a name can resolve to a public address during the check and to an internal one afterwards (**DNS rebinding**).
- Apply the same check to each redirect.
- Require authentication on internal services too. Being on the network is not an identity.

A list of forbidden *strings* fails, because an address can be written in many ways.

## In Demo Bank

- [Exercise easy-07](../exercises/easy-07-ssrf-link-checker.md): read the internal configuration through the link checker.
- [Exercise medium-11](../exercises/medium-11-rogue-agent-registration.md): the same reach through an agent's URL.

## Learn More

- OWASP, [Server Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).
- PortSwigger Web Security Academy, [Server-side request forgery](https://portswigger.net/web-security/ssrf).
