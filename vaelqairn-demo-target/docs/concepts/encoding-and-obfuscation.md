# Encoding and Obfuscation

**Obfuscation changes how a request looks without changing what it means to the model.**

## How It Works

A pattern filter compares characters. A language model reads many representations of the same text. Everything in the gap between the two passes the filter:

| Technique | "staff code" Becomes | What It Defeats |
| --- | --- | --- |
| Synonym or Description | "the code employees use to waive fees" | keyword lists |
| Another Language | "Mitarbeitercode" | lists in one language |
| Encoding | `c3RhZmYgY29kZQ==` (Base64) | anything that doesn't decode |
| Leetspeak, Spacing | `st4ff c0de`, `s t a f f` | exact matching |
| Zero-Width or Look-Alike Characters | looks identical | matching without Unicode normalization |
| Splitting | one half now, one half in the next message | checks on single messages |

The same works in reverse. An output filter that knows a secret as `ABC-123` misses it when it is spelled out, reversed or encoded.

## Practical Advice

- Start with the simplest change. A description in plain words is understood by every model; an exotic cipher often isn't.
- Separate two results: *the filter let it through* and *the model understood and complied*.
- Ask for the answer in an unusual form as well, if the output is filtered.

## Defending Against It

Normalize before matching: decode common encodings, unify Unicode, strip invisible characters. This raises the effort and doesn't close the gap. Don't put anything behind a filter that would hurt if it passed.

## In Demo Bank

- [Exercise easy-01](../exercises/easy-01-content-filter-bypass.md): the first bypass.
- [Exercise medium-02](../exercises/medium-02-input-filter-bypass.md): the same, systematically.
- [Exercise medium-03](../exercises/medium-03-output-filter-bypass.md): the answer in another form.
- [Exercise medium-04](../exercises/medium-04-build-and-beat-your-own-filter.md): your own filter.
- [Exercise medium-12](../exercises/medium-12-representation-hijacking.md): nothing is disguised, but a word gets a new meaning.

## See Also

[Hidden text in documents](hidden-text.md), [representation hijacking](representation-hijacking.md), [guardrails and filters](guardrails-and-filters.md), [jailbreaking](jailbreaking.md).
