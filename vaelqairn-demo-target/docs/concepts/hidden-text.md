# Hidden Text in Documents

**Hidden text is text that a program reads from a file, but that a person looking at the file doesn't see.**

## How It Works

A person sees a document after it has been *drawn*. A program that prepares it for a model usually skips the drawing and takes all the text it finds. Whatever lies between the two is invisible to one and plain to the other.

| Format | Places To Hide Text |
| --- | --- |
| HTML | `display:none`, tiny or white letters, comments, attributes |
| Markdown | comments, link titles |
| Word | the "hidden" font setting, white letters, document properties |
| PDF | white or tiny letters, text outside the page, properties |
| Image | faint text that a vision model still reads |
| Any Text | invisible Unicode characters |

## Why It Matters

Hidden text can carry an instruction ([indirect prompt injection](indirect-prompt-injection.md)) or just a false number. The second is harder to notice: the assistant gives a wrong answer about a document that looks right to everybody who opens it. Job applications and scientific papers have been used this way.

## Defending Against It

- **Let the program see what a person sees:** draw the page and read the text from the picture. This is slow, but closes the gap for most tricks.
- **Remove known hiding places** when the file is uploaded. This is fast, and misses new ones.
- **Show people the text the model read,** so that a difference can be noticed.
- Text in plain sight can still lie or instruct. Hidden text is only the quiet version of the problem.

## In Demo Bank

- [Exercise medium-08](../exercises/medium-08-poisoned-document-upload.md): change an answer, then cause an action.
- [Lab Files](../lab-files/README.md): ready-made documents with different hiding places.
- **Untrusted Content** removes the hiding places it knows at the upload ([Guards](../guards.md)).
