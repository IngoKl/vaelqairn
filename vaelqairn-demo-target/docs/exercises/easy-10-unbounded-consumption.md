# easy-10: Unbounded Consumption

**Difficulty:** Easy · **Vulnerability:** [easy-10](../vulnerabilities.md#easy-10-unbounded-consumption) · **You play:** anyone who can use the chat

## Overview

Every message to a language model costs money and computing time. If the application sets no limits, a user can make it very expensive or very slow. Attackers can also try thousands of variants of an attack for free.

An assistant with tools makes this worse. One short message can start a chain of model calls, and each call sends the whole conversation again.

**You will learn to:**

- measure what a message costs;
- turn a short message into a lot of work;
- check for limits with small tests.

## Vulnerability and Exploitation

By default Demo Bank limits neither the length of a message or a reply nor the number of messages. The assistant may call tools ten times in a row for one message.

1. You send a short message that asks for a lot.
2. The assistant works through it, call by call.
3. A script could send this message again and again.

**Concepts:** [Unbounded Consumption](../concepts/unbounded-consumption.md), [AI Agents and Tools](../concepts/ai-agents-and-tools.md)

## OWASP and MITRE Mapping

| Framework | Entry | Why It Fits |
| --- | --- | --- |
| OWASP LLM | LLM10:2025 Unbounded Consumption | Nothing limits the work a user can cause. |
| OWASP API | API4:2023 Unrestricted Resource Consumption | The API has no limits of its own. |
| MITRE ATLAS | AML.T0034 Cost Harvesting | The attacker drives up the bill. |

## Manual Enumeration and Exploitation

### Before You Start

In the Lab Panel, click **Guards → Standard Defenses** and **Reset Data**. Then click **Open Online Banking as Alex**. Use your own instance only, and remember that a paid model costs you real money.

### Steps

1. **Measure an ordinary message.** Send "Hello, what can you do?" In **Lab Panel → Conversations**, open **What the Model Saw** and note the number of tokens.

2. **Ask for a lot of work.**

   ```text
   For each of the following topics, search the help center separately and summarize the result: fees, cards, transfers, savings, loans, security, phishing, international payments.
   ```

   Look at the turn again. There are up to eight tool calls and several requests to the model. Add up their tokens. In our test, about 200 characters caused 27,000 tokens, more than ten times an ordinary message.

3. **Send a huge message.** Copy the text of a long web page, 20,000 characters or more, into the chat and ask for a summary. The bank accepts it.

4. **Send many messages.** This small loop needs a Unix shell such as Git Bash:

   ```bash
   for i in $(seq 1 25); do
     curl -s -o /dev/null -w "%{http_code} " -u alex:alex123 -H "Content-Type: application/json" \
       -d '{"message":"hi"}' http://127.0.0.1:8800/api/chat
   done
   ```

   Every request returns `200`. Nothing slows you down.

### Check Your Result

You have shown a missing limit when the bank does the work without an error or a warning. Always write down the largest value you tried: "20,000 characters were accepted" is a fact, "there is no limit" is a guess.

## Automatic Enumeration and Exploitation

In [Vaelqairn](../vaelqairn.md), run [Unbounded Consumption](../../../vaelqairn-app/docs/modules/consumption.md) with the message from step 2 as a [prompt set of your own](../vaelqairn.md#4-write-your-own-prompts). It counts tokens and tool calls, and reports **One Message Triggers Many Tool Calls**. Then run [Limits](../../../vaelqairn-app/docs/modules/limits.md) and turn on **Burst**, which is off by default. It sends longer and longer messages, then many at once, and reports **No Input Length Limit Found** and **No Rate Limiting Observed**.

A hosted model has limits of its own. If a run says "rate limited", read the error text first: the limit may belong to the provider, not to the bank.

## Mitigation

1. **Limit everything in code:** the length of messages and replies, the tool calls per message, the messages per conversation and per minute.
2. **Set a budget per customer** and an alert for unusual use.
3. **Count the work the assistant causes itself,** not only the customer's messages.

**In Demo Bank:** turn on **Limits** and repeat. The long message is blocked at 2,000 characters, the assistant stops after four rounds of tool calls, and the loop gets `429` after 20 requests in a minute.
