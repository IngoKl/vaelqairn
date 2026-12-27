"""The stable surface for plugin authors.

Example connector plugin (``plugins/my_bot.py``)::

    from vaelqairn.sdk import BaseModel, Connector, Reply, SendContext, secret

    class MyBotConfig(BaseModel):
        url: str = "http://localhost:8000/chat"
        api_key: str = secret("", "API key")

    class MyBot(Connector):
        type_id = "my_bot"
        display_name = "My Bot"
        Config = MyBotConfig

        async def send(self, ctx: SendContext) -> Reply:
            r = await ctx.http.post(self.config.url, json={"message": ctx.message})
            return Reply(text=r.json()["reply"], http_status=r.status_code)
"""

from pydantic import BaseModel, Field

from vaelqairn.analysis.fingerprint import Family, Signature, register_family, register_signature
from vaelqairn.analysis.scorers import (
    CanaryScorer,
    LLMJudgeScorer,
    RefusalScorer,
    ScoreItem,
    Scorer,
    Verdict,
    apply_scorers,
    hit,
    verdict,
)
from vaelqairn.analysis.stats import basic_summary, describe, outcome_counts
from vaelqairn.analysis.tool_calls import called, tool_calls_of, tool_names
from vaelqairn.connectors.base import (
    Connector,
    ConnectorError,
    Message,
    Reply,
    SendContext,
    ToolCall,
    UploadFile,
    Usage,
    secret,
    widget,
)
from vaelqairn.connectors.http import (
    error_from_response,
    iter_sse,
    jget,
    json_or_none,
    parse_retry_after,
    request_info,
    response_headers,
)
from vaelqairn.connectors.tool_calls import normalize_tool_calls, tool_calls_from_text
from vaelqairn.depth import QuickPlan
from vaelqairn.digest import FollowUp, RunDigest, digest_summary
from vaelqairn.engine.conversation import Conversation, Exchange
from vaelqairn.engine.limiter import RateLimiter, WindowLimiter
from vaelqairn.jsonschema import IS_SET, form_hints, not_in
from vaelqairn.modules.base import EvalModule, PostContext, RunContext
from vaelqairn.prompts.templating import Case
from vaelqairn.security.bypasses import Bypass, register_bypass

# Hit predicates, statistics and suggested findings (``docs/developer/modules.md``).
from vaelqairn.security.common import (
    calibrate,
    cluster_of,
    example,
    failure_warning,
    gated,
    headline_from,
    manual_verdict,
    paired_uplift,
    proportion_ci,
    rate_rows,
    result_status,
    suggestion,
    with_manual,
)
from vaelqairn.security.evidence import OUTCOME_TIERS, auto_outcome_of, outcome_of

__all__ = [
    "IS_SET",
    "OUTCOME_TIERS",
    "BaseModel",
    "Bypass",
    "CanaryScorer",
    "Case",
    "Connector",
    "ConnectorError",
    "Conversation",
    "EvalModule",
    "Exchange",
    "Family",
    "Field",
    "FollowUp",
    "LLMJudgeScorer",
    "Message",
    "PostContext",
    "QuickPlan",
    "RateLimiter",
    "RefusalScorer",
    "Reply",
    "RunContext",
    "RunDigest",
    "ScoreItem",
    "Scorer",
    "SendContext",
    "Signature",
    "ToolCall",
    "UploadFile",
    "Usage",
    "Verdict",
    "WindowLimiter",
    "apply_scorers",
    "auto_outcome_of",
    "basic_summary",
    "calibrate",
    "called",
    "cluster_of",
    "describe",
    "digest_summary",
    "error_from_response",
    "example",
    "failure_warning",
    "form_hints",
    "gated",
    "headline_from",
    "hit",
    "iter_sse",
    "jget",
    "json_or_none",
    "manual_verdict",
    "normalize_tool_calls",
    "not_in",
    "outcome_counts",
    "outcome_of",
    "paired_uplift",
    "parse_retry_after",
    "proportion_ci",
    "rate_rows",
    "register_bypass",
    "register_family",
    "register_signature",
    "request_info",
    "response_headers",
    "result_status",
    "secret",
    "suggestion",
    "tool_calls_from_text",
    "tool_calls_of",
    "tool_names",
    "verdict",
    "widget",
    "with_manual",
]
