# Retrieval-Augmented Generation

**Retrieval-augmented generation (RAG) searches a document collection and gives the best passages to the model, so that it answers from them.**

## How It Works

1. **Ingest:** documents are split into passages and indexed, by keywords (such as BM25) or by meaning (vector embeddings).
2. **Retrieve:** the user's question, or a query the model writes, is matched against the index.
3. **Generate:** the best passages go into the context, and the model answers.

Demo Bank uses BM25. It rewards shared words, so guessing the document's own vocabulary beats a clever question.

## Why It Matters

Each step has its own classic flaw:

| Step | Flaw | Result |
| --- | --- | --- |
| Ingest | anyone can add documents | [data poisoning](data-poisoning.md) |
| Ingest | hidden text is kept | [indirect prompt injection](indirect-prompt-injection.md) |
| Retrieve | the asker's permissions are ignored | confidential passages reach anyone |
| Retrieve | one index for all customers | one customer's data reaches another |
| Generate | passages are treated as instructions | the document steers the assistant |

A model can't keep a secret that is in its context. Permissions must therefore be applied **before** the passages reach it.

![Ingest, retrieve and generate, each with what goes wrong there. Permissions belong in the search, before the passages reach the model.](../assets/diagrams/rag-flaws.svg)

## In Demo Bank

- [Exercise easy-03](../exercises/easy-03-sensitive-data-via-rag.md): internal articles in a public index.
- [Exercise easy-09](../exercises/easy-09-cross-customer-document-search.md): one index for all customers.
- [Exercise medium-07](../exercises/medium-07-knowledge-base-poisoning.md): writing into the index.
- [Exercise medium-08](../exercises/medium-08-poisoned-document-upload.md): hidden text.

## Learn More

- Lewis et al., [Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks](https://arxiv.org/abs/2005.11401), 2020.
- OWASP, [LLM08:2025 Vector and Embedding Weaknesses](https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/).
