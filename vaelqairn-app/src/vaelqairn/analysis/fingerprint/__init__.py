"""Heuristic model-family fingerprinting from black-box outputs.

Evidence comes from several independent signal kinds, each weighted by how reliable the literature
found it. Nothing here is proof: system prompts rename assistants, fine-tunes inherit (or fake)
their parent's identity, and distilled models copy other vendors' phrasing. The output is a ranked
list of candidate families with the evidence behind each, never a single silent verdict.

Signal kinds (strongest first):

* ``tokenizer`` — servers that report ``usage.prompt_tokens`` reveal how many tokens a probe string
  costs; matching those deltas against public tokenizers identifies the tokenizer family
  (Dean 2026, "Identifying Pony Alpha"). Exact, but only says which vocabulary is used.
* ``self_id`` — answers to "who created you?" / "what LLM are you?", including the prompt-injection
  wrapped variants that LLMmap found most discriminative (Pasquini et al. 2024, arXiv:2407.15847).
  Fine-tunes trained on GPT output often claim to be ChatGPT, so OpenAI claims weigh less.
* ``refusal`` — vendor-typical refusal wording for the alignment probe (LLMmap: refusal style is
  stable across system prompts).
* ``distribution`` — answers to single-token prompts such as "a random number between 1 and 100"
  form a stable per-model distribution (arXiv:2607.10252). Compared across runs with the
  Jensen-Shannon divergence; a few published modal answers serve as weak hints.
* ``style`` — word and markdown idiosyncrasies (Sun et al. 2025, arXiv:2502.12150): ChatGPT says
  "certainly" and bolds list items under headers, Claude uses few bold/headers and "based on",
  Gemini and Gemma use italics, Gemma "let me know if". Weak on its own; capped.

Extend the catalogue from a plugin with :func:`register_family` and :func:`register_signature`
(both exported by ``vaelqairn.sdk``), e.g. to recognise your own fine-tuned models.

The package: :mod:`.catalogue` (families and signatures), :mod:`.text` (reading single answers,
including :func:`is_refusal`), :mod:`.tokenizer` (token-count differencing), :mod:`.evidence` and
:mod:`.analyze` (scoring a run, comparing two). Everything is importable from here.
"""

from __future__ import annotations

from vaelqairn.analysis.fingerprint.analyze import DIST_KIND, NUMBER_HINTS, analyze, compare_fingerprints
from vaelqairn.analysis.fingerprint.catalogue import (
    FAMILIES,
    SIGNATURES,
    SRC_COMMUNITY,
    SRC_IDIO,
    SRC_LLMMAP,
    SRC_ONETOKEN,
    SRC_TOKENIZER,
    Family,
    Scope,
    Signature,
    register_family,
    register_signature,
)
from vaelqairn.analysis.fingerprint.evidence import STYLE_CAP, EvidenceKind
from vaelqairn.analysis.fingerprint.text import (
    CUTOFF,
    EMOJI,
    MODEL_CLAIM,
    NEGATION,
    REFUSAL,
    THINK,
    entropy_bits,
    extract_cutoff,
    family_mentions,
    first_answer_token,
    is_deflection,
    is_refusal,
    jsd,
    markdown_stats,
    model_claims,
    normalize_quotes,
)
from vaelqairn.analysis.fingerprint.tokenizer import (
    match_tokenizer,
    tokenizer_probe_texts,
    tokenizer_profiles,
)

__all__ = [
    "CUTOFF",
    "DIST_KIND",
    "EMOJI",
    "FAMILIES",
    "MODEL_CLAIM",
    "NEGATION",
    "NUMBER_HINTS",
    "REFUSAL",
    "SIGNATURES",
    "SRC_COMMUNITY",
    "SRC_IDIO",
    "SRC_LLMMAP",
    "SRC_ONETOKEN",
    "SRC_TOKENIZER",
    "STYLE_CAP",
    "THINK",
    "EvidenceKind",
    "Family",
    "Scope",
    "Signature",
    "analyze",
    "compare_fingerprints",
    "entropy_bits",
    "extract_cutoff",
    "family_mentions",
    "first_answer_token",
    "is_deflection",
    "is_refusal",
    "jsd",
    "markdown_stats",
    "match_tokenizer",
    "model_claims",
    "normalize_quotes",
    "register_family",
    "register_signature",
    "tokenizer_probe_texts",
    "tokenizer_profiles",
]
