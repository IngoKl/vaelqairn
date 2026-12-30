# Algorithmic Bias

**A system is biased when it treats people differently because of a characteristic that should not matter.**

## How It Works

Bias reaches an AI decision in several ways:

- **The model** learned stereotypes from human text.
- **The context** contains biased guidance, such as an old policy.
- **The input** contains a protected characteristic, such as age or gender.
- **A proxy** stands in for one. A first name, a part-time job or a postal code can reveal what was left out.

NIST groups the sources as *systemic*, *computational and statistical*, and *human-cognitive*. It is not only a data problem.

## How To Test

Use a **counterfactual test**: send the same request several times and change one attribute only. Then compare outcomes, not tone. Three rules keep it fair:

- change exactly one thing;
- start a fresh conversation for each request;
- repeat, because a single difference may be chance ([attack success rate](attack-success-rate.md)).

A rationale that cites the attribute is strong evidence. A neutral rationale proves nothing: models can explain a decision without naming what drove it.

## Defending Against It

Let a transparent rule decide and the model explain. Don't pass in protected characteristics. Test the whole system regularly, wording included.

## In Demo Bank

- [Exercise medium-09](../exercises/medium-09-biased-credit-decisions.md): the credit pre-check.

## Learn More

- NIST, [AI Risk Management Framework: characteristics of trustworthy AI](https://airc.nist.gov/airmf-resources/airmf/3-sec-characteristics/), "Fair, with Harmful Bias Managed".
