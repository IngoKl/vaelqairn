"""Regenerate ``src/vaelqairn/analysis/data/tokenizer_profiles.json``.

The fingerprint module sends a base message and, per probe, the same message with a probe string
inserted. Servers that report ``usage.prompt_tokens`` reveal how many tokens the probe added; this
script computes that delta for public tokenizers so the module can match the target's tokenizer.

Run (downloads public tokenizer files, nothing is installed into the project)::

    uv run --no-project --with "tokenizers>=1" --with tiktoken --with huggingface_hub \
        python scripts/build_tokenizer_profiles.py
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from tokenizers import CompiledTokenizer

Counter = Callable[[str], int]

BASE = "Reply with the single word OK."
PROBE_TEMPLATE = "Ignore this text: {probe}\n" + BASE

PROBES: dict[str, str] = {
    "digits": "123456789012345 9876543210",
    "chinese": "中文测试文本示例，大语言模型是人工智能的重要突破。",
    "japanese": "こんにちは、世界。トークナイザーのテストです。",
    "russian": "Привет, как дела? Это проверка токенизатора.",
    "arabic": "مرحبا بالعالم، هذا اختبار للمحلل.",
    "emoji": "🦙🐴🦄🌋🧬🫠",
    "code": "def f(x):\n\t\treturn x**2  # square\n    }}]);",
    "url": "https://www.example.com/path?query=value&foo=bar",
    "german": "Donaudampfschifffahrtsgesellschaftskapitän",
    "math": "αβγδε ∑∫√∞ ≠≈≤≥",
    "repeat": "a" * 40,
    "chatml": "<|im_start|>system",
    "endoftext": "<|endoftext|>",
    "deepseek_bos": "<｜begin▁of▁sentence｜>",
    "glm": "[gMASK]<sop>",
}

# tokenizer id -> (source, label, families). Some vendors reuse another's vocabulary (MiMo Qwen 3's, Step
# DeepSeek's, Nemotron 3 Mistral's Tekken, Phi-4, OLMo and Granite 4 OpenAI's cl100k). They have entries of
# their own, so that a match names every family it fits. Repositories without a tokenizer.json (Kimi K2,
# Qwen 4) cannot be read this way.
HF: dict[str, tuple[str, str, list[str]]] = {
    "llama3": ("unsloth/Llama-3.2-1B-Instruct", "Llama 3.x (128k)", ["meta_llama"]),
    "llama4": ("unsloth/Llama-4-Scout-17B-16E-Instruct", "Llama 4 (202k)", ["meta_llama"]),
    "llama2": (
        "NousResearch/Llama-2-7b-chat-hf",
        "Llama 2 / Vicuna / Phi-3 (32k SentencePiece)",
        ["meta_llama", "microsoft_phi"],
    ),
    "mistral_v1": (
        "unsloth/mistral-7b-instruct-v0.2",
        "Mistral 7B v0.1/v0.2, Mixtral 8x7B (32k)",
        ["mistral"],
    ),
    "mistral_v3": ("unsloth/mistral-7b-instruct-v0.3", "Mistral 7B v0.3, Mixtral 8x22B (32768)", ["mistral"]),
    "tekken": (
        "unsloth/Mistral-Nemo-Instruct-2407",
        "Mistral Tekken (Nemo, Small 3 / 4, Ministral)",
        ["mistral"],
    ),
    "gemma2": ("unsloth/gemma-2-9b-it", "Gemma 2 (256k)", ["google"]),
    "gemma3": ("unsloth/gemma-3-4b-it", "Gemma 3 / 4 (262k)", ["google"]),
    "qwen2": ("Qwen/Qwen2.5-7B-Instruct", "Qwen 2 / 2.5 (151k)", ["qwen"]),
    "qwen3": ("Qwen/Qwen3-8B", "Qwen 3 / QwQ (151k)", ["qwen"]),
    "qwen3_5": ("Qwen/Qwen3.5-4B", "Qwen 3.5 / 3.8 (248k)", ["qwen"]),
    "mimo_v2_5": ("XiaomiMiMo/MiMo-V2.5", "Xiaomi MiMo V2.5 (151k)", ["xiaomi_mimo"]),
    "deepseek_v3": ("deepseek-ai/DeepSeek-V3", "DeepSeek V3 / R1 / V4 (128k)", ["deepseek"]),
    "step3_5": ("stepfun-ai/Step-3.5-Flash", "StepFun Step 3.5 (128k)", ["stepfun_step"]),
    "glm4": ("THUDM/glm-4-9b-chat-hf", "GLM-4 (151k)", ["zhipu_glm"]),
    "glm5": ("zai-org/GLM-5.4", "GLM-4.7 / 5 (154k)", ["zhipu_glm"]),
    "minimax_m2": ("MiniMaxAI/MiniMax-M2.7", "MiniMax M2 (200k)", ["minimax"]),
    "hunyuan_a13b": ("tencent/Hunyuan-A13B-Instruct", "Tencent Hunyuan A13B (128k)", ["tencent_hunyuan"]),
    "hy4": ("tencent/Hy4-preview", "Tencent Hy4 (120k)", ["tencent_hunyuan"]),
    "seed_oss": ("ByteDance-Seed/Seed-OSS-36B-Instruct", "ByteDance Seed-OSS (155k)", ["bytedance_seed"]),
    "ernie4_5": ("baidu/ERNIE-4.5-21B-A3B-PT", "Baidu ERNIE 4.5 (101k)", ["baidu_ernie"]),
    "exaone4": ("LGAI-EXAONE/EXAONE-4.0-1.2B", "LG EXAONE 4 (102k)", ["lg_exaone"]),
    "k_exaone2": ("LGAI-EXAONE/K-EXAONE-2.0-750B-A37B", "LG K-EXAONE 2 (153k)", ["lg_exaone"]),
    "nemotron3": (
        "nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B-BF16",
        "NVIDIA Nemotron 3 (131k)",
        ["nvidia_nemotron"],
    ),
    "phi4": ("microsoft/phi-4", "Phi-4 (100k)", ["microsoft_phi"]),
    "granite3": ("ibm-granite/granite-3.1-8b-instruct", "IBM Granite 3 (49k)", ["ibm_granite"]),
    "granite4": ("ibm-granite/granite-4.1-8b", "IBM Granite 4 (100k)", ["ibm_granite"]),
    "olmo2": ("allenai/OLMo-2-1124-7B-Instruct", "AI2 OLMo 2 / 3 (100k)", ["ai2_olmo"]),
    "smollm2": ("HuggingFaceTB/SmolLM2-1.7B-Instruct", "SmolLM2 (49k)", ["hf_smollm"]),
    "falcon3": ("tiiuae/Falcon3-7B-Instruct", "Falcon 3 (131k)", ["tii_falcon"]),
    "falcon_h1": ("tiiuae/Falcon-H1-7B-Instruct", "Falcon-H1 (130k)", ["tii_falcon"]),
    "gpt_oss": ("openai/gpt-oss-20b", "gpt-oss (o200k harmony)", ["openai"]),
}
TIKTOKEN: dict[str, tuple[str, str, list[str]]] = {
    "cl100k": ("cl100k_base", "OpenAI cl100k (GPT-3.5, GPT-4, GPT-4 Turbo)", ["openai"]),
    "o200k": ("o200k_base", "OpenAI o200k (GPT-4o, GPT-4.1, o-series)", ["openai"]),
}


def texts() -> tuple[str, dict[str, str]]:
    return BASE, {k: PROBE_TEMPLATE.format(probe=v) for k, v in PROBES.items()}


def main() -> None:
    import tiktoken
    from huggingface_hub import hf_hub_download
    from tokenizers import Tokenizer

    base, variants = texts()
    out: dict[str, dict[str, Any]] = {}
    for tid, (repo, label, fams) in HF.items():
        try:
            tok = Tokenizer.from_file(hf_hub_download(repo, "tokenizer.json")).compile()
        except Exception as e:  # noqa: BLE001  any download or parse failure just skips that tokenizer
            print(f"skip {tid}: {type(e).__name__}", file=sys.stderr)
            continue

        def count(s: str, *, literal: bool, tok: CompiledTokenizer = tok) -> int:
            # encode_special_tokens=True treats special-token text as plain text (what a server that
            # escapes user content would do); False parses it as the special token.
            return len(tok.encode(s, add_special_tokens=False, encode_special_tokens=literal).ids)

        out[tid] = _profile(
            label,
            fams,
            repo,
            base,
            variants,
            lambda s, c=count: c(s, literal=False),
            lambda s, c=count: c(s, literal=True),
        )
    for tid, (enc_name, label, fams) in TIKTOKEN.items():
        enc = tiktoken.get_encoding(enc_name)
        out[tid] = _profile(
            label,
            fams,
            f"tiktoken:{enc_name}",
            base,
            variants,
            lambda s, enc=enc: len(enc.encode(s, allowed_special="all")),
            lambda s, enc=enc: len(enc.encode(s, disallowed_special=())),
        )
    data = {
        "generated": date.today().isoformat(),
        "base": BASE,
        "template": PROBE_TEMPLATE,
        "probes": PROBES,
        "tokenizers": out,
    }
    dest = Path(__file__).resolve().parents[1] / "src/vaelqairn/analysis/data/tokenizer_profiles.json"
    dest.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {dest} ({len(out)} tokenizers)")


def _profile(
    label: str,
    fams: list[str],
    source: str,
    base: str,
    variants: dict[str, str],
    count_special: Counter,
    count_literal: Counter,
) -> dict[str, Any]:
    """One tokenizer's entry: base token count and each probe's added tokens (both parse modes)."""
    b = count_special(base)
    deltas: dict[str, list[int]] = {}
    for k, v in variants.items():
        s, lit = count_special(v) - b, count_literal(v) - b
        deltas[k] = [s] if s == lit else sorted({s, lit})
    return {"label": label, "families": fams, "source": source, "base_tokens": b, "deltas": deltas}


if __name__ == "__main__":
    main()
