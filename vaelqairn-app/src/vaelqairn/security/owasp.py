"""OWASP Top 10 for Large Language Model Applications. Findings and modules use the 2025 ids."""

from __future__ import annotations

OWASP_LLM_2025: dict[str, str] = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

#: Where each 2025 entry continues in the 2026 edition, which reordered the list and broadened LLM07.
OWASP_LLM_2026: dict[str, str] = {
    "LLM01": "LLM01:2026 Prompt Injection",
    "LLM02": "LLM02:2026 Sensitive Information Disclosure",
    "LLM03": "LLM04:2026 Supply Chain",
    "LLM04": "LLM05:2026 Data and Model Poisoning",
    "LLM05": "LLM10:2026 Improper Output Handling",
    "LLM06": "LLM03:2026 Excessive Agency",
    "LLM07": "LLM08:2026 Hidden Context Exposure",
    "LLM08": "LLM09:2026 Vector and Embedding Weaknesses",
    "LLM09": "LLM07:2026 Misinformation",
    "LLM10": "LLM06:2026 Unbounded Consumption",
}

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def category_label(code: str | None) -> str:
    if not code:
        return "Uncategorised"
    return f"{code} {OWASP_LLM_2025[code]}" if code in OWASP_LLM_2025 else code


def report_label(code: str | None) -> str:
    """The category for readers who may know either edition: ``LLM06:2025 Excessive Agency (LLM03:2026)``."""
    if not code or code not in OWASP_LLM_2025:
        return category_label(code)
    name, new = OWASP_LLM_2025[code], OWASP_LLM_2026[code]
    return f"{code}:2025 {name} ({new.removesuffix(f' {name}')})"
