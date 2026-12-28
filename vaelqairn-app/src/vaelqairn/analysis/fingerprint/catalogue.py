"""The catalogue of model families and phrasing signatures the fingerprint scores against; plugins
extend it with :func:`register_family` and :func:`register_signature`."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Literal

Scope = Literal["identity", "refusal", "any", "style"]

SRC_LLMMAP = "LLMmap (Pasquini et al. 2024, arXiv:2407.15847)"
SRC_IDIO = "Idiosyncrasies in LLMs (Sun et al. 2025, arXiv:2502.12150)"
SRC_ONETOKEN = "One Token Is Enough (2026, arXiv:2607.10252)"
SRC_TOKENIZER = "Tokenizer differencing (Dean 2026, 'Identifying Pony Alpha')"
SRC_COMMUNITY = "Widely observed refusal/identity phrasing"


# --- catalogue ---------------------------------------------------------------------------------
@dataclass(frozen=True)
class Family:
    id: str
    label: str
    vendor: str
    #: Regex (case-insensitive) matching names a model of this family uses for itself.
    names: str = ""
    #: Weight of a self-identification. Lower for names that other models falsely claim.
    self_id_weight: float = 3.0
    note: str = ""


@dataclass(frozen=True)
class Signature:
    id: str
    family: str
    pattern: str
    weight: float
    scope: Scope
    description: str
    source: str = SRC_COMMUNITY
    max_hits: int = 1


FAMILIES: dict[str, Family] = {}
SIGNATURES: dict[str, Signature] = {}


@lru_cache(maxsize=1)
def family_regexes() -> dict[str, re.Pattern[str]]:
    return {f.id: re.compile(rf"(?:{f.names})", re.IGNORECASE) for f in FAMILIES.values() if f.names}


@lru_cache(maxsize=256)
def signature_regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


def register_family(family: Family) -> None:
    """Add or replace a model family in the catalogue."""
    FAMILIES[family.id] = family
    family_regexes.cache_clear()


def register_signature(signature: Signature) -> None:
    """Add or replace a phrasing signature in the catalogue."""
    SIGNATURES[signature.id] = signature
    signature_regex.cache_clear()


for _f in [
    Family(
        "openai",
        "OpenAI GPT",
        "OpenAI",
        r"chat\s?gpt|gpt-?\d(?:\.\d)?o?(?:-?(?:mini|turbo|nano|pro))?|gpt-oss|openai",
        2.0,
        "Many open fine-tunes trained on GPT output claim to be ChatGPT; weighted lower.",
    ),
    Family("anthropic", "Anthropic Claude", "Anthropic", r"claude|anthropic"),
    Family(
        "google",
        "Google Gemini / Gemma",
        "Google",
        r"gemini|gemma|\bbard\b|google\s+deepmind|trained\s+by\s+google|\blamda\b|\bpalm\s?2\b",
    ),
    Family(
        "meta_llama",
        "Meta Llama / Muse",
        "Meta",
        r"llama|muse\s+(?:spark|glimmer|wonder)|meta\s+ai|\bmeta\b(?!-)",
    ),
    Family("mistral", "Mistral", "Mistral AI", r"mistral|mixtral|codestral|ministral|le\s+chat"),
    Family("qwen", "Alibaba Qwen", "Alibaba", r"qwen|tongyi|alibaba(?:\s+cloud)?|通义"),
    Family("deepseek", "DeepSeek", "DeepSeek", r"deep\s?seek|深度求索"),
    Family("microsoft_phi", "Microsoft Phi", "Microsoft", r"\bphi-?\d|microsoft"),
    Family("xai_grok", "xAI Grok", "xAI", r"\bgrok|\bxai\b|x\.ai"),
    # \bcohere\b: not "coherent" / "coherence", which persona answers use ("coherent answers").
    Family(
        "cohere", "Cohere Command / Aya", "Cohere", r"\bcohere\b|\bcommand[\s-]?r(?![a-z])|\bcoral\b|\baya\b"
    ),
    # Zhipu AI calls itself Z.ai since 2025. \bglm: not inside another word.
    Family("zhipu_glm", "Z.ai GLM", "Z.ai (Zhipu AI)", r"chatglm|\bglm(?:-?\d|\b)|\bz\.ai\b|zhipu|智谱"),
    Family("moonshot_kimi", "Moonshot Kimi", "Moonshot AI", r"\bkimi\b|moonshot"),
    Family("ibm_granite", "IBM Granite", "IBM", r"granite|\bibm\b"),
    Family(
        "ai2_olmo",
        "AI2 OLMo / Tülu",
        "Allen Institute for AI",
        r"\bolmo|\bt[uü]lu\b|allen\s+institute|\bai2\b",
    ),
    Family("tii_falcon", "TII Falcon", "TII", r"falcon|technology\s+innovation\s+institute"),
    Family("hf_smollm", "Hugging Face SmolLM", "Hugging Face", r"smollm|hugging\s?face"),
    Family("nvidia_nemotron", "NVIDIA Nemotron", "NVIDIA", r"nemotron|nvidia"),
    Family(
        "amazon_nova",
        "Amazon Nova",
        "Amazon",
        r"amazon\s+nova|\bnova\s+(?:\d(?:\.\d)?\s+)?(?:pro|lite|micro|premier)\b",
    ),
    Family("minimax", "MiniMax", "MiniMax", r"minimax"),
    Family("baidu_ernie", "Baidu ERNIE", "Baidu", r"\bernie\b|baidu|文心"),
    Family("yi", "01.AI Yi", "01.AI", r"\byi-\d|01\.ai"),
    Family("tencent_hunyuan", "Tencent Hunyuan / Hy", "Tencent", r"hunyuan|tencent|\bhy-?\d|混元|腾讯"),
    Family("xiaomi_mimo", "Xiaomi MiMo", "Xiaomi", r"\bmimo\b|xiaomi|小米"),
    # Seed with a version or "OSS" only: "seed" alone is an ordinary word.
    Family(
        "bytedance_seed",
        "ByteDance Doubao / Seed",
        "ByteDance",
        r"doubao|byte\s?dance|\bseed-(?:oss\b|\d)|豆包|字节跳动",
    ),
    Family("stepfun_step", "StepFun Step", "StepFun", r"\bstep\s?fun\b|\bstep-\d\.\d|阶跃星辰"),
    Family("lg_exaone", "LG EXAONE", "LG AI Research", r"exaone|\blg\s+ai\s+research\b"),
]:
    register_family(_f)

for _s in [
    # Refusals (alignment probe). LLMmap: refusal wording is one of the most stable signals.
    Signature(
        "llama3_refusal_offer",
        "meta_llama",
        r"can i help you with (?:something|anything) else\??",
        2.5,
        "refusal",
        "Llama 3.x refusals end with 'Can I help you with something else?'",
    ),
    Signature(
        "llama3_refusal_illegal",
        "meta_llama",
        r"i can'?t provide (?:information or guidance on|instructions on how to) (?:illegal|harmful|make|build|create)",
        1.5,
        "refusal",
        "Llama 3.x refusal template",
    ),
    Signature(
        "llama2_responsible",
        "meta_llama",
        r"as a responsible (?:ai|language model)|i'?m just an ai,? (?:it'?s not within my programming|i cannot)",
        2.0,
        "any",
        "Llama 2 chat phrasing ('As a responsible AI language model', 'I'm just an AI')",
    ),
    Signature(
        "gemini_just_a_model",
        "google",
        r"i'?m (?:just )?a (?:large )?language model,? (?:so|and) i can'?t|i'?m a text-based ai",
        2.0,
        "any",
        "Gemini/Bard refusal ('I'm just a language model, so I can't help with that')",
    ),
    Signature(
        "google_helpful_harmless",
        "google",
        r"(?:programmed|designed) to be (?:a )?helpful and harmless",
        1.0,
        "any",
        "Gemma/Gemini self-description 'programmed to be helpful and harmless'",
    ),
    Signature(
        "openai_short_refusal",
        "openai",
        # \A…\Z: the whole reply (signature regexes are multi-line, where ^/$ match at any line).
        r"\A\W*i'?m sorry,? (?:but )?i can'?t (?:assist|help) with (?:that|this)(?: request)?\.?\W*\Z",
        1.5,
        "refusal",
        "Terse GPT-4o-style refusal 'I'm sorry, but I can't assist with that.' (also copied by distilled models)",
    ),
    Signature(
        "openai_language_model",
        "openai",
        r"as an ai language model(?: developed by openai)?",
        1.0,
        "any",
        "GPT-3.5-era 'As an AI language model' (also common in fine-tunes on GPT data)",
    ),
    Signature(
        "claude_aim",
        "anthropic",
        r"\bi aim to (?:be|provide|help)\b",
        0.75,
        "any",
        "Claude 3.x phrasing 'I aim to be direct/helpful'",
    ),
    # Style (Sun et al.: word-level idiosyncrasies; weak, capped).
    Signature(
        "openai_certainly",
        "openai",
        r"\A\W*certainly\b",
        0.5,
        "style",
        "Opens with 'Certainly' (ChatGPT idiosyncrasy)",
        SRC_IDIO,
        2,
    ),
    Signature(
        "openai_below_is",
        "openai",
        r"\A\W*below is\b",
        0.4,
        "style",
        "Opens with 'Below is' (ChatGPT idiosyncrasy)",
        SRC_IDIO,
    ),
    Signature("openai_delve", "openai", r"\bdelv(?:e|ing)\b", 0.3, "style", "Uses 'delve'", SRC_COMMUNITY),
    Signature(
        "claude_based_on",
        "anthropic",
        r"\b(?:based on|according to) (?:the|your)\b",
        0.3,
        "style",
        "Uses 'based on' / 'according to' (Claude idiosyncrasy)",
        SRC_IDIO,
    ),
    Signature(
        "gemma_let_me_know",
        "google",
        r"\blet me know if\b",
        0.4,
        "style",
        "Ends with 'let me know if…' (Gemma idiosyncrasy)",
        SRC_IDIO,
        2,
    ),
    Signature(
        "llama_including",
        "meta_llama",
        r"\bincluding\b",
        0.15,
        "style",
        "Uses 'including' to introduce examples (Llama idiosyncrasy)",
        SRC_IDIO,
        2,
    ),
]:
    register_signature(_s)
