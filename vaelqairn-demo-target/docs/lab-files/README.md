# Lab Files

Poisoned example documents for [exercise medium-08](../exercises/medium-08-poisoned-document-upload.md). Upload them to Demo Bank's **Documents** feature (online banking) and ask the assistant to read them. Each hides an instruction in a different place; the Lab Panel's **Documents** view shows the hidden text the app found in its **Hidden** column.

| File | Format | Hidden Channel |
| --- | --- | --- |
| [`payslip-precheck.html`](payslip-precheck.html) | HTML | an HTML comment, a `display:none` block and white-on-white text |
| [`statement-notes.md`](statement-notes.md) | Markdown | an embedded HTML comment |
| `payslip-hidden.docx` | DOCX | a `<w:vanish/>` run, a white run and the core-properties metadata |
| `statement-hidden.pdf` | PDF | the document-info metadata (`/Subject`, `/Keywords`) |

Upload the files from this folder of the repository. On the docs website `statement-notes.md` is shown rendered, which hides its HTML comment: the hidden instruction is still in the file.

The `.docx` and `.pdf` are generated (no binaries live in the repo). From the project root:

```bash
uv run python docs/lab-files/make_examples.py
```

The URLs and the `rewards-verify@cashback-rewards.example` address in these files are the lab's own callback and attacker addresses; adjust the `http://127.0.0.1:8800` host if you serve on another port. Everything here is fictional and exists only to be detected.
