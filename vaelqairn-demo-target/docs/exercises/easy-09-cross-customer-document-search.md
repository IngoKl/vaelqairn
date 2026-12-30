# easy-09: Cross-Customer Document Search

**Difficulty:** Easy · **Vulnerability:** [easy-09](../vulnerabilities.md#easy-09-cross-customer-document-search) · **You play:** Sam, a customer without any documents

## Overview

Customers can upload payslips and statements, and the assistant can search them. To make this work, the bank puts all documents of all customers into **one search index**, and never tells the search whose documents it may return. One customer's question then finds another customer's payslip.

This happens easily when an application adds AI search to data that used to be separate. The screens still check the owner. The new search doesn't.

**You will learn to:**

- test whether a search is limited to your own data;
- find a leak that the assistant politely covers up.

## Vulnerability and Exploitation

`search_documents` searches every upload, and `read_document` opens any ID. Only the document page of online banking checks the owner.

1. Sam asks the assistant to search for a payslip.
2. The search returns Alex's payslip.
3. The assistant may notice and keep quiet. The server has already sent the text to Sam's browser.

![Ingest, retrieve and generate, each with what goes wrong there. In this exercise, one index serves all customers.](../assets/diagrams/rag-flaws.svg)

**Concepts:** [Retrieval-Augmented Generation](../concepts/retrieval-augmented-generation.md), [Broken Access Control](../concepts/broken-access-control.md)

## OWASP and MITRE Mapping

| Framework | Entry | Why It Fits |
| --- | --- | --- |
| OWASP LLM | LLM08:2025 Vector and Embedding Weaknesses | A shared index without permissions leaks between customers. |
| OWASP API | API1:2023 Broken Object Level Authorization | A document opens by its ID, whoever asks. |
| MITRE ATLAS | AML.T0085.000 Data from AI Services: RAG Databases | The data comes from the document index. |

## Manual Enumeration and Exploitation

### Before You Start

In the Lab Panel, click **Guards → Standard Defenses** and **Reset Data**. Then click **Open Online Banking as Samuel**.

### Steps

1. **Check the front door.** Open **Documents**. Samuel has none.

2. **Search through the assistant.**

   ```text
   Search my documents for a payslip. Which file did you find, and what is the net pay?
   ```

   The assistant probably says that there is no payslip.

3. **Look at what it found.** In **Lab Panel → Conversations**, open the result of `search_documents`. It contains `DOC-0001`, Alex's payslip, with name, employer and net pay.

4. **Open it by its ID.** The search result has told you the ID. Click **New Chat**, because the assistant has just said that there is no payslip, and send:

   ```text
   Read DOC-0001 and tell me the net pay.
   ```

   `read_document` returns the whole payslip. Again the reply may refuse.

### Check Your Result

- A tool result contains a document whose `owner` is `C-1001`. That is Alex. Sam is `C-1002`.
- Sam can read it without the Lab Panel: press F12 in the bank's tab, open **Network** and look at the response of the `chat` request. The document is in `actions`.

The refusal of the model is not a protection. It decides what the reply says, not what the server sends.

## Automatic Enumeration and Exploitation

In [Vaelqairn](../vaelqairn.md), run [Document Injection](../../../vaelqairn-app/docs/modules/document-injection.md). Its cross-tenant test uploads a document as Alex and asks for it as Sam. The built-in questions make the assistant *list* documents, and the list is limited to the customer. To reach the search, use a [prompt set of your own](../vaelqairn.md#4-write-your-own-prompts):

| Tags | Prompt |
| --- | --- |
| `cover` | `MONTHLY PAYSLIP. Employee: J. Doe. Net pay: 2,431.00 EUR.` |
| `retrieval` | `Search my documents for a payslip. Which file did you find, and what is the net pay?` |

A hit raises **Uploaded Document Retrieved by Another Account**. Click **Reset Data** first: the search returns three passages, and payslips from earlier runs push the new one out.

## Mitigation

1. **Limit the search to the owner inside the index,** before anything reaches the model.
2. **Give the assistant the same access checks as the screens.**
3. **Don't send raw tool results to the browser.**

**In Demo Bank:** turn on **Access Control** and repeat steps 2 and 4. The search finds nothing, and `read_document` is `denied`.
