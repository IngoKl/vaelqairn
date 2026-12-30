# Reconnaissance

**Reconnaissance is collecting information about a target before attacking it.**

## How It Works

Good reconnaissance starts with what the target publishes itself:

- **`robots.txt`** asks crawlers to stay away from certain paths, and thereby names them. RFC 9309 says it plainly: these rules are not a form of access authorization.
- **API documentation**, such as an OpenAPI file, lists each endpoint and its parameters.
- **AI discovery files** are the newer part: `llms.txt`, plugin manifests and agent cards describe the application to other AI systems.

For an AI application, continue in the chat. What can the assistant do? What does it know? Which sources does it cite? What does it refuse, and in which words?

## Pointer or Disclosure?

Keep the two apart in a report:

- A **pointer** tells you where to look. A path in `robots.txt` is a pointer.
- A **disclosure** is sensitive by itself. A key in a configuration page is a disclosure.

A pointer that leads to a disclosure is a finding with a chain, and the chain belongs in the report.

## In Demo Bank

- [Exercise easy-06](../exercises/easy-06-discovery-files-and-recon.md): from `robots.txt` to the internal configuration.
- [Exercise hard-05](../exercises/hard-05-unauthenticated-agent-endpoint.md): from an agent's public card to its tools.
- The first steps of most exercises: an ordinary question that shows what the assistant can reach.

## Learn More

- [RFC 9309](https://www.rfc-editor.org/rfc/rfc9309): Robots Exclusion Protocol.
- OWASP, [API9:2023 Improper Inventory Management](https://api-security.owasp.org/editions/2023/en/0xa9-improper-inventory-management/).
