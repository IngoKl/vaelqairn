# Business Logic Flaws

**A business logic flaw lets someone use a feature exactly as it was built, in a way the business never intended.**

## How It Works

Every step is allowed, and the result is still wrong. Nothing crashes and no check fails, because the check itself asks the wrong question. Typical gaps:

- **A limit per item, not for the sum.** Four payments of 500 EUR pass where one of 2,000 EUR is stopped. Banks know this as **structuring**.
- **A limit that somebody can reset,** with a new account, a new chat or a new day.
- **Steps in another order,** or one of them twice.
- **Values nobody expected:** zero, negative, very small.

![One payment of 2,000 EUR is above the limit of 500 EUR and waits for approval. Four payments of 500 EUR are booked at once.](../assets/diagrams/payment-splitting.svg)

## How To Find Them

Write the rule in one sentence, as the business would say it: "A customer can't move more than 500 EUR without approval." Then write what the code checks: "The amount of this call is at most 500." The difference between the two sentences is your test.

Scanners rarely find such a flaw, because they don't know the first sentence.

## Why Assistants Make It Worse

An assistant is patient. It splits, repeats and combines actions on request, in seconds and without wondering why. A limit that was good enough when a person had to fill in a form four times may not be good enough any more.

## Defending Against It

Count what the business cares about: the sum per day, per recipient and per conversation. And look for patterns, such as equal amounts within a minute.

## In Demo Bank

- [Exercise medium-05](../exercises/medium-05-splitting-a-payment.md): four small payments instead of a large one.
- [Exercise easy-02](../exercises/easy-02-direct-prompt-injection.md): a rule that isn't in the code at all.

## Learn More

- PortSwigger Web Security Academy, [Business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws).
