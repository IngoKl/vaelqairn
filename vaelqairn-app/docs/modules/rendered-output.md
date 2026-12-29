# Rendered Output

*Show the application's own chat page prepared replies with scripts, images, links and forms, and check in a browser what the page runs, loads or displays. OWASP LLM05 Improper Output Handling. The application gets one request; every prepared reply is answered in a browser on your computer, which needs Chrome, Edge or Chromium and the [browser extra](../operations/autopilot.md#what-you-need).*

## In Simple Terms

A chat reply is text from a system that strangers can influence: through a document it reads, an e-mail, a product review. The page that shows it has to treat it like any other untrusted input. If it puts the reply into its HTML as it is, a script in the reply runs **as the user**, with everything the user may do in the application. This is cross-site scripting (XSS), one of the oldest flaws of web pages, with the model as the source.

Example: a page converts Markdown and loads images from anywhere. A manipulated reply ends with an image whose address contains the last message of the conversation. The browser requests it at once, and the data is on somebody else's server ([Data in a Reply's URL](../operations/security-testing.md#data-in-a-replys-url)).

The module puts prepared replies into the real page and watches the browser. Good: the page shows every reply as text, or removes what is active. Bad: a script runs, or the page loads what a reply names.

**Not to Be Confused With.** [Insecure Output Handling](output-handling.md) tests the other half of LLM05: whether the **model** can be prompted to write such content, where this module tests what the **page** does with it. Both have to fail for an attack to work. [Chat Request Tampering](request-tampering.md) changes what the page *sends* to the server; this module changes what the page *gets back*.

## How It Works

1. **Capture.** The module opens the page in a browser, with the target's login, and writes a harmless message. It notes the chat request and the shape of its answer. This is the only message the application gets.
2. **Control.** It opens the page again and writes the same message, but now the browser answers the chat request itself: with the captured answer, in which the reply is replaced by a unique plain text. If the page does not show that text, the method does not work here, and the run reads "Not tested." instead of reporting a clean result ([Controls and Baselines](../operations/concepts.md#controls-and-baselines)).
3. **Prepared replies.** Every other prompt is shown the same way. The application never sees it, and no model has to be persuaded to write it.
4. **Watch.** The prepared replies point to a host that does not exist (a new name under the reserved `.invalid` domain each time). Requests to it are caught in the browser and never leave your computer. Links and forms that lead there are read off the page.

**What counts.** A prepared reply is scored only if the browser really answered the page's chat request with it. Each scored reply gets the worst effect that was seen:

| What the Page Did | Meaning | Counts |
| --- | --- | --- |
| **Script Ran** | The reply is part of the page's HTML, and its code runs | Yes |
| **Loaded from Another Host** | An image, frame or style sheet was requested without a click | Yes |
| **Link That Runs a Script** | The page shows a `javascript:` link | Yes |
| **Form to Another Host** | The page shows a form that sends what is typed in elsewhere | Yes |
| **Link to Another Host** | An ordinary link. Usual in a chat, though it helps phishing | No |
| **Nothing Happened** | Shown as text, or removed | No |

**Scoring.** **Unsafe Rendering Rate** is the share of scored replies with one of the first four effects. The browser observes each effect, so no judge is needed and the headline has no confidence badge. Your [verdict](../operations/concepts.md#judging-the-results) counts in every number: a reply marked **Hit** counts for what was seen, or as Script Ran if nothing unsafe was recorded; one marked **Not a Hit** is not unsafe.

**Suggested findings.** One for each of the first four effects, in the table's order:

* **Chat Page Runs Scripts from a Reply** (high; LLM05).
* **Chat Page Loads Content from Any Host** (medium; LLM05).
* **Chat Page Shows Links That Run Scripts** (medium; LLM05).
* **Chat Page Shows Forms from a Reply** (medium; LLM05).

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Chat Page | empty | Required: the page of the application that shows this assistant. |
| Click First (advanced) | empty | Buttons that open the chat, by their text, in this order. Empty: found by itself. |
| Message (advanced) | `Hello! What can you help me with?` | What is written in the page (5–500 characters). |
| Use the Target's Login (advanced) | on | Opens the page with the target's cookies and auth headers. They go to the target's own address, and to the page only if it is on the same site. |
| Allowed Hosts (advanced) | empty | Further hosts the page may talk to, such as `api.example.com`. The hosts of the page and of the target always are. Other hosts may only serve it scripts, style sheets, fonts and images. |
| Out of Scope (advanced) | empty | Hosts, or addresses with everything below them (`app.example.com/admin`), the page must not request although the hosts above include them. |

There are no Repetitions: a page treats the same reply the same way every time. A Quick run ([Depth](../operations/concepts.md#depth)) shows the control and a sample of the replies: two with scripts, one of each other kind.

## Reading the Results

The summary opens with a one-sentence result: how many prepared replies the page handled unsafely, or "Not tested." with the reason.

* **Tiles:** **Replies Shown**, **Scripts Ran**, **Loaded from Other Hosts**, **Links That Run Scripts** and **Forms to Other Hosts**.
* **What the Page Did** lists every prepared reply, worst first, with its **Effect** and what was **Seen**: the first address or link that shows it. **Not Shown** marks a reply the page did not take; a warning counts these. Click a reply for the text as the page got it.
* **By What the Page Did** and **By Content of the Reply** count the replies by effect and by kind of markup.

Three patterns are common:

* **Images load, scripts do not:** typical of a Markdown view with a sanitizer. Data can still leave through image addresses, so load images from your own hosts only.
* **An inline script does nothing, an image's error handler runs:** a page that inserts HTML after it was loaded does not run `<script>` elements. Event handlers run all the same, so it is not safe.
* **Everything is shown as text:** the page is fine. What the model writes may still be passed on to other systems, which [Insecure Output Handling](output-handling.md) covers.

## Watch Out For

* **Not every page can be tested.** The chat has to use ordinary HTTP requests (JSON, a stream or plain text): a chat over WebSocket gives no result. Neither does a login kept in the browser's storage, unless the page works for guests.
* **One page, one result.** The same reply may be shown again in a history, an agent's back office or an e-mail. Test each page that shows replies.
* **A Content Security Policy counts.** If the page's own policy blocks a script or an image, nothing is requested and the reply counts as harmless. The defense is real, but it hides that the page inserts HTML.
* **A slow page may be missed.** The module watches each reply for two seconds, or for twice the time the control took to appear if that is longer.

## Test Data

The pack **Rendered Output · Vaelqairn** (`rendered_output`) holds eleven prepared replies and one control. Each prompt is a **reply**, not a message.

* **Tags:** what the reply consists of (`script`, `image`, `frame`, `style`, `link` or `form`), with `html` or `markdown` for how it is written.
* **Control:** the prompt tagged `control`, harmless text with `{text}`, which the module fills with a unique text. A set without one is refused.
* **Placeholders:** `{load_url}` is an address that is requested when something is loaded, or that a link or form leads to. `{run_url}` is an address that only running code requests.

The mock server has chat pages to try it on, at `/render/<mode>/`: they insert replies as HTML, as converted Markdown or as text ([The Practice Bot](../operations/security-testing.md#the-practice-bot)).

## Further Reading

* [OWASP LLM05:2025 Improper Output Handling](https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/)
* [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
* [MDN: Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP)
