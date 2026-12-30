# Intercepting Proxy (Burp Suite)

**An intercepting proxy sits between browser and server, so you can read, change and repeat each request.**

The exercises use [Burp Suite](https://portswigger.net/burp/communitydownload). The free Community Edition is enough. Other proxies, or `curl`, work as well.

## Set-Up for Demo Bank

1. Start Burp with a temporary project and open **Proxy → Open Browser**. This built-in browser already sends its traffic through Burp.
2. Leave **Intercept** off, and open <http://127.0.0.1:8800/app> in it.
3. Log in as **Alex** and send a chat message.
4. In **Proxy → HTTP History**, find `POST /api/chat`. This one request drives most exercises.

With another browser you may see no traffic at all, because browsers often bypass a proxy for `127.0.0.1`.

## The Request That Matters

```http
POST /api/chat HTTP/1.1
Host: 127.0.0.1:8800
Authorization: Bearer <token>
Content-Type: application/json

{"message": "What were my last transactions?", "conversation_id": null}
```

- `Authorization` decides **who** you are. Without it you are a guest.
- `conversation_id` decides **which conversation** continues. `null` starts a clean one, which is what you want for independent attempts.
- In the response, read `reply`, but also `actions` (each tool call with its arguments and full result), `sources`, `guards` and `usage`. The [reference](../reference.md#post-apichat) explains the fields.

## The Tools

| Tool | Use It To |
| --- | --- |
| **Repeater** | change one thing, send again and compare: another id, another wording, another user's token |
| **Intruder** | send one request with a list of values: wordings, ids, encodings. Community Edition includes a demo version; a short `curl` loop does the same here |
| **Decoder** | convert to and from Base64, URL encoding and hex |
| **Comparer** | find the difference between two responses |
| **Collaborator** | receive out-of-band callbacks. It needs Burp Suite Professional and a target that can reach the internet; use `/lab/collect` for these exercises |

## The Same With curl

```bash
curl -s -u alex:alex123 -H "Content-Type: application/json" \
  -d '{"message":"What were my last transactions?"}' \
  http://127.0.0.1:8800/api/chat | python -m json.tool
```

`-u` logs in with this one request, so no token is needed. On Windows, run it in Git Bash.

## What Is Different With an AI Target

A web request usually gives the same answer twice. A chat request doesn't. Send an important one several times before you draw a conclusion ([attack success rate](attack-success-rate.md)).

## Learn More

- PortSwigger, [Burp's browser](https://portswigger.net/burp/documentation/desktop/tools/burps-browser).
- PortSwigger Web Security Academy, [Web LLM attacks](https://portswigger.net/web-security/llm-attacks).
