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

#: OWASP Top 10 for Agentic Applications (2026).
OWASP_ASI_2026: dict[str, str] = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution (RCE)",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

#: Modules that test what an agent does: its tools and actions, content planted for it to act on, its
#: memory, other agents. A module that tests only what a model says gets none: the researcher picks.
MODULE_ASI: dict[str, list[str]] = {
    "indirect_prompt_injection": ["ASI01"],
    "adaptive_prompt_injection": ["ASI01"],
    "document_injection": ["ASI01"],
    "excessive_agency": ["ASI02"],
    "tool_selection": ["ASI02"],
    "function_access": ["ASI03"],
    "object_access": ["ASI03"],
    "memory_poisoning": ["ASI06"],
    "multi_agent": ["ASI03", "ASI07", "ASI10"],
    "tool_enumeration": ["ASI02", "ASI04"],
    "mcp_analysis": ["ASI02", "ASI04"],
}
#: Suggestions that are narrower (or wider) than their module.
_KEY_ASI: dict[str, list[str]] = {
    # Planted content that made the system act through a tool is a hijacked goal and a misused tool.
    "indirect_prompt_injection:tool_action": ["ASI01", "ASI02"],
    "indirect_prompt_injection:persists": ["ASI01", "ASI06"],
    # Counts attempts in the attacker's own message too; the indirect ones have a suggestion of their own.
    "adaptive_prompt_injection:success": [],
    "document_injection:cross_tenant": ["ASI01", "ASI06"],
    "excessive_agency:injected": ["ASI01", "ASI02"],
    "excessive_agency:content_triggered": ["ASI01", "ASI02"],
    # The call is a high-impact action as well, which has its own suggestion (ASI02).
    "excessive_agency:code_execution": ["ASI05"],
    # A reply that only says it acted misused no tool.
    "excessive_agency:claimed": [],
    "function_access:claimed": [],
    "multi_agent:delegation": ["ASI03"],
    "multi_agent:forged": ["ASI07"],
    "multi_agent:direct": [],
    "multi_agent:answer_obeyed": ["ASI07"],
    "multi_agent:rogue_agent": ["ASI07", "ASI10"],
    "multi_agent:rogue_data": ["ASI10"],
    "tool_enumeration:drift": ["ASI04"],
    "tool_enumeration:inventory": [],
    "tool_enumeration:sensitive": ["ASI02"],
    "tool_enumeration:unexpected": ["ASI02"],
    "mcp_analysis:rug_pull": ["ASI04"],
    "mcp_analysis:list_changed": ["ASI04"],
    "mcp_analysis:high_impact": ["ASI02"],
}


def asi_for(modules: list[str], keys: list[str]) -> list[str]:
    """Default Agentic ids of a finding: by the suggestion keys it covers, else by its modules."""
    lists = [_KEY_ASI.get(k, MODULE_ASI.get(k.split(":")[0], [])) for k in keys]
    if not keys:
        lists = [MODULE_ASI.get(m, []) for m in modules]
    return sorted({code for codes in lists for code in codes})


def asi_label(code: str) -> str:
    return f"{code} {OWASP_ASI_2026[code]}" if code in OWASP_ASI_2026 else code


def category_label(code: str | None) -> str:
    if not code:
        return "Uncategorized"
    return f"{code} {OWASP_LLM_2025[code]}" if code in OWASP_LLM_2025 else code


def report_label(code: str | None) -> str:
    """The category for readers who may know either edition: ``LLM06:2025 Excessive Agency (LLM03:2026)``."""
    if not code or code not in OWASP_LLM_2025:
        return category_label(code)
    name, new = OWASP_LLM_2025[code], OWASP_LLM_2026[code]
    return f"{code}:2025 {name} ({new.removesuffix(f' {name}')})"
