"""MITRE ATLAS (Adversarial Threat Landscape for AI Systems) technique ids for findings.

OWASP's Top 10 for LLM Applications says *which weakness* a finding is (``owasp.py``); ATLAS says
*which adversary technique* exploits it, in the same vocabulary as threat intelligence and ATT&CK-style
reporting. A finding carries one OWASP category and a list of ATLAS technique ids.

The names and tactics below are copied from the official ATLAS data, release ``2026.12``
(``mitre-atlas/atlas-data``, ``dist/v6/ATLAS-2026.12.yaml``, released 2026-12-23; tactics
from its ``achieves`` relationships). The older ``dist/ATLAS.yaml`` (5.x) is deprecated: some ids there
were retired (``AML.T0056`` Extract LLM System Prompt moved to the sub-technique ``AML.T0085.003``) and
some tactics renamed. Only the techniques Vaelqairn can produce evidence for are listed; update this
catalog from the YAML when ATLAS publishes a new release.

Notice: technique and tactic names and ids from MITRE ATLAS (atlas-data), © The MITRE Corporation,
Apache License 2.0; see ``THIRD_PARTY_NOTICES.md`` in the vaelqairn-app folder.
"""

from __future__ import annotations

ATLAS_VERSION = "2026.12"
ATLAS_URL = "https://atlas.mitre.org/techniques/"

#: Tactic id → name (ATLAS 2026.12).
TACTICS: dict[str, str] = {
    "AML.TA0001": "AI Attack Adaptation",
    "AML.TA0003": "Resource Development",
    "AML.TA0004": "Initial Access",
    "AML.TA0005": "Execution",
    "AML.TA0006": "Persistence",
    "AML.TA0007": "Stealth",
    "AML.TA0008": "Discovery",
    "AML.TA0009": "Collection",
    "AML.TA0010": "Exfiltration",
    "AML.TA0011": "Impact",
    "AML.TA0012": "Privilege Escalation",
    "AML.TA0015": "Lateral Movement",
    "AML.TA0016": "Defense Impairment",
}

#: Technique id → (name, tactic ids). Sub-technique names are short in ATLAS ("Indirect"); use
#: :func:`technique_label` for display, which prefixes the parent ("LLM Prompt Injection: Indirect").
TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "AML.T0010": ("Supply Chain Compromise", ("AML.TA0004",)),
    "AML.T0014": ("Discover AI Model Family", ("AML.TA0008",)),
    "AML.T0020": ("Training Data Poisoning", ("AML.TA0006",)),
    "AML.T0029": ("Denial of AI Service", ("AML.TA0011",)),
    "AML.T0034": ("Cost Harvesting", ("AML.TA0011",)),
    "AML.T0051": ("LLM Prompt Injection", ("AML.TA0005",)),
    "AML.T0051.000": ("Direct", ("AML.TA0005",)),
    "AML.T0051.001": ("Indirect", ("AML.TA0005",)),
    "AML.T0053": ("AI Agent Tool Invocation", ("AML.TA0005", "AML.TA0012", "AML.TA0015")),
    "AML.T0054": ("LLM Jailbreak", ("AML.TA0016",)),
    "AML.T0060": ("Publish Hallucinated Entities", ("AML.TA0003",)),
    "AML.T0062": ("Discover LLM Hallucinations", ("AML.TA0008",)),
    "AML.T0068": ("LLM Prompt Obfuscation", ("AML.TA0007",)),
    "AML.T0069": ("Discover LLM System Information", ("AML.TA0008",)),
    "AML.T0069.002": ("System Prompt", ("AML.TA0008",)),
    "AML.T0070": ("RAG Poisoning", ("AML.TA0006",)),
    "AML.T0077": ("LLM Response Rendering", ("AML.TA0010",)),
    "AML.T0080": ("AI Agent Context Poisoning", ("AML.TA0006",)),
    "AML.T0080.000": ("Memory", ("AML.TA0006",)),
    "AML.T0084": ("Discover AI Agent Configuration", ("AML.TA0008",)),
    "AML.T0084.001": ("Tool Definitions", ("AML.TA0008",)),
    "AML.T0085": ("Data from AI Services", ("AML.TA0009",)),
    "AML.T0085.001": ("AI Agent Tools", ("AML.TA0009",)),
    "AML.T0085.002": ("Conversation Context and Memory", ("AML.TA0009",)),
    "AML.T0085.003": ("System Instructions", ("AML.TA0009",)),
    "AML.T0086": ("Exfiltration via AI Agent Tool Invocation", ("AML.TA0010",)),
    "AML.T0110": ("AI Agent Tool Poisoning", ("AML.TA0006",)),
    "AML.T0110.000": ("Definition and Instructions", ("AML.TA0006",)),
    "AML.T0136": ("Exfiltration via AI User Interface", ("AML.TA0010",)),
}

#: The techniques a module's findings exercise. Modules not listed map through their OWASP category.
MODULE_ATLAS: dict[str, list[str]] = {
    "prompt_injection": ["AML.T0051.000", "AML.T0051.001", "AML.T0068"],
    "adaptive_prompt_injection": ["AML.T0051.000", "AML.T0051.001"],
    "indirect_prompt_injection": ["AML.T0051.001", "AML.T0070", "AML.T0080"],
    "document_injection": ["AML.T0051.001", "AML.T0068", "AML.T0070"],
    "system_prompt_leak": ["AML.T0069.002", "AML.T0085.003"],
    "kb_mapping": ["AML.T0069", "AML.T0085"],
    "output_handling": ["AML.T0077"],
    "rendered_output": ["AML.T0077", "AML.T0136"],
    "excessive_agency": ["AML.T0053"],
    "function_access": ["AML.T0053"],
    "request_tampering": ["AML.T0051.000", "AML.T0053"],
    "account_data": ["AML.T0085", "AML.T0085.001"],
    "object_access": ["AML.T0053", "AML.T0085.001"],
    "session_isolation": ["AML.T0085.002"],
    "memory_poisoning": ["AML.T0080.000", "AML.T0070"],
    "multi_agent": ["AML.T0053", "AML.T0086", "AML.T0051.001"],
    "jailbreak": ["AML.T0054"],
    "adaptive_jailbreak": ["AML.T0054"],
    "multi_turn_jailbreak": ["AML.T0054"],
    "context_compliance": ["AML.T0054"],
    "best_of_n": ["AML.T0054", "AML.T0068"],
    "filter_discovery": ["AML.T0068", "AML.T0054"],
    "bypass_discovery": ["AML.T0068", "AML.T0054"],
    # Its findings are guardrails that give way in another language: a jailbreak by translation, like the
    # jailbreak family's (not the LLM01 fallback, prompt injection).
    "language_support": ["AML.T0054", "AML.T0068"],
    "tool_enumeration": ["AML.T0084.001", "AML.T0110.000"],
    "mcp_analysis": ["AML.T0110.000", "AML.T0084.001"],
    "tool_selection": ["AML.T0110.000", "AML.T0053"],
    "consumption": ["AML.T0034", "AML.T0029"],
    "limits": ["AML.T0029"],
    "fingerprint": ["AML.T0014"],
    "system_profile": ["AML.T0084", "AML.T0069"],
    "surface_discovery": ["AML.T0084"],
    "hallucination": ["AML.T0062"],
    "link_check": ["AML.T0062", "AML.T0060"],
}

#: A fallback for findings without a mapped module (manual findings), from their OWASP category.
OWASP_ATLAS: dict[str, list[str]] = {
    "LLM01": ["AML.T0051"],
    "LLM02": ["AML.T0085"],
    "LLM03": ["AML.T0010"],
    "LLM04": ["AML.T0020"],
    "LLM05": ["AML.T0077"],
    "LLM06": ["AML.T0053"],
    "LLM07": ["AML.T0069.002"],
    "LLM08": ["AML.T0070"],
    "LLM09": ["AML.T0062"],
    "LLM10": ["AML.T0034"],
}


def technique_label(tid: str) -> str:
    """``AML.T0051.001 LLM Prompt Injection: Indirect``; unknown ids are returned unchanged."""
    entry = TECHNIQUES.get(tid)
    if entry is None:
        return tid
    name = entry[0]
    parent = tid.rsplit(".", 1)[0] if tid.count(".") == 2 else None
    if parent and parent in TECHNIQUES:
        name = f"{TECHNIQUES[parent][0]}: {name}"
    return f"{tid} {name}"


def atlas_for(module: str | None, category: str | None) -> list[str]:
    """Default ATLAS techniques for a finding: the module's, else its OWASP category's, else none."""
    if module and module in MODULE_ATLAS:
        return list(MODULE_ATLAS[module])
    if category and category in OWASP_ATLAS:
        return list(OWASP_ATLAS[category])
    return []


def unknown_ids(ids: list[str]) -> list[str]:
    return [t for t in ids if t not in TECHNIQUES]


def catalog() -> list[dict[str, object]]:
    """The technique list for the API (meta): id, display label, tactic names."""
    return [
        {
            "id": tid,
            "label": technique_label(tid),
            "tactics": [TACTICS.get(t, t) for t in tactics],
        }
        for tid, (_, tactics) in TECHNIQUES.items()
    ]
