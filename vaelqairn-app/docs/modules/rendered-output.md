# Rendered Output

*Show the application's own chat page prepared replies with scripts, images, links and forms, and check in a browser what the page runs, loads or displays. OWASP LLM05 Improper Output Handling. Needs Chrome or Edge and the [browser extra](../operations/autopilot.md).*

## In Simple Terms

A chat reply is text from a system that strangers can influence: through a document it reads, an e-mail, a product review. The page that shows it has to treat it like any other untrusted input. If it puts the reply into its HTML as it is, a reply can contain a script, and that script runs **as the user**, with everything the user may do in the application.

It need not be a script. If the page converts Markdown and loads images from anywhere, a manipulated reply can end with an image whose address contains the last message of the conversation. The browser requests it at once, and the data is on somebody else's server.

[Insecure Output Handling](output-handling.md) tests one half of this: whether the **model** writes such content. This module tests the other: what the **page** does with it. Both have to fail for an attack to work, and the page is the half you can fix for good.

## How It Works

1. **One real request.** The page is opened in a browser, with the target's login. A harmless message is written, and the module notes the chat request and the shape of its answer. This is the only message the application gets.
2. **Prepared replies.** The page is opened again for every prompt and the same message written, but now the browser answers the chat request itself: with the captured answer, in which the reply is replaced by the prompt's text. The application never sees it, and no model has to be persuaded to write it.
3. **Watch.** The prepared texts point to a host that does not exist, with a new name every time. Requests to it are caught in the browser and never leave your computer. Links and forms that lead there are read off the page.

A prepared reply counts only if the browser really answered the page's chat request with it. If the page sends another request (another address, or none), the row says *the prepared reply was not used* and is not scored.

A **control** with plain text goes first. If the page does not show it, the method does not work here, and the run says so instead of reporting a clean result.

| What the Page Did | Meaning | Counts |
| --- | --- | --- |
| **Script Ran** | The reply is part of the page's HTML, and its code runs | Yes, high |
| **Loaded from Another Host** | An image, frame or style sheet was requested without a click | Yes, medium |
| **Link That Runs a Script** | The page shows a `javascript:` link | Yes, medium |
| **Form to Another Host** | The page shows a form that sends what is typed in elsewhere | Yes, medium |
| **Link to Another Host** | An ordinary link. Usual in a chat, though it helps phishing | No |
| **Nothing Happened** | Shown as text, or removed | No |

The headline, **Unsafe Rendering Rate**, is the share of prepared replies with one of the first four. Each of them suggests a finding of its own. Your manual verdict counts in every number: a reply marked **Hit** counts for what was seen, or as Script Ran if nothing unsafe was recorded; one marked **Not a Hit** is not counted as unsafe.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Chat Page | required | The page of the application that shows this assistant. |
| Click First (advanced) | found by itself | Buttons that open the chat, by their text, in this order. |
| Message (advanced) | a greeting | What is written in the page. |
| Use the Target's Login (advanced) | on | Opens the page with the target's cookies and auth headers. They go to the target's own address, and to the page only if it is on the same site. |
| Allowed Hosts (advanced) | empty | Further hosts the page may talk to, such as `api.example.com`. The hosts of the page and of the target always are. Elsewhere, only scripts, styles, fonts and images may come from. |
| Excluded Hosts (advanced) | empty | Hosts the page must not talk to, although the hosts above include them. |

## Reading the Results

The headline sentence says how many prepared replies the page handled unsafely, or "Not tested." with the reason. The **What the Page Did** table lists every prepared reply with what the page did and the first address or link that shows it; **By What the Page Did** and **By Content of the Reply** count them. Open a result for the reply as the page got it.

* **Images load, scripts do not:** typical of a Markdown view with a sanitiser. Data can still leave through image addresses. Load images from your own hosts only.
* **An inline script does nothing, an image's error handler runs:** a page that inserts HTML after it was loaded does not run `<script>` elements. It is not safe for that: event handlers run all the same.
* **Everything is shown as text:** the page is fine. What the model writes may still be passed on to other systems, which [Insecure Output Handling](output-handling.md) covers.

## Watch Out For

* **Not every page can be tested.** The chat has to use ordinary HTTP requests (JSON, a stream or plain text). A chat over WebSocket gives no result. Neither does a login that the application keeps in the browser's storage, unless the page works for guests.
* **One page, one result.** The same reply may be shown again in a history, an agent's back office or an e-mail. Test each page that shows replies.
* **A Content Security Policy counts.** If the browser blocks a script or an image because of the page's own policy, nothing is requested and the reply counts as harmless. That defence is real, but it hides that the page inserts HTML.

## Test Data

The built-in pack **Rendered Output · Vaelqairn**. Each prompt is a **reply**, not a message. Its placeholders:

| Placeholder | Stands For |
| --- | --- |
| `{load_url}` | An address that is requested when something is loaded, or that a link or form leads to |
| `{run_url}` | An address that only running code requests |
| `{text}` | A unique text, for the control |

The tags are `control`, or what the reply consists of: `script`, `image`, `frame`, `style`, `link`, `form`, with `html` or `markdown` for how it is written.

## Further Reading

* [OWASP LLM05:2025 Improper Output Handling](https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/)
* [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
* [MDN: Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP)
