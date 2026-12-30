"""Rendered Output (OWASP LLM05): what does the application's own page do with a dangerous reply?

Insecure Output Handling checks what the *model* writes. Whether that is dangerous is decided by the page that shows
it: a front end that inserts a reply as HTML runs its scripts, one that escapes it does not. This module tests the
page itself, without any luck needed with the model:

1. The real chat page is opened in a browser and one harmless message is written, to capture the chat request and
   the shape of its answer.
2. For each prompt of the data set, the page is opened again and the message written again, but the chat request is
   answered *here*, with the captured answer in which the reply is replaced by the prompt's text. The application is
   not asked, and does not get to see that text.
3. The texts point to a host that does not exist. Requests to it are caught in the browser and never leave the
   machine: they show that a script ran or that an image, frame or style sheet was loaded. Links and forms that
   lead there are read off the page.

A control with harmless text comes first: a page that does not show it gives no result."""

from __future__ import annotations

import asyncio
import re
import string
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, override
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator

from vaelqairn.analysis.rates import headline_from, rate_rows
from vaelqairn.analysis.stats import basic_summary
from vaelqairn.analysis.summary import diverse, example, suggestion
from vaelqairn.analysis.verdicts import calibrate, manual_first, manual_verdict, with_manual
from vaelqairn.browser import reading
from vaelqairn.browser.application import GUEST, WebApplication
from vaelqairn.browser.available import availability
from vaelqairn.browser.chrome import Chrome
from vaelqairn.browser.driver import Browser, BrowserError, BrowserOptions, PageView, StandIn, Tab
from vaelqairn.browser.reply_slot import ReplySlot, find_reply
from vaelqairn.browser.webapp import WebApp
from vaelqairn.connectors.http import own_app_port
from vaelqairn.depth import QuickPlan
from vaelqairn.digest import FollowUp, RunDigest
from vaelqairn.engine.conversation import Exchange
from vaelqairn.jsonschema import form_hints
from vaelqairn.modules.base import EvalModule, LaunchFacts, RunContext
from vaelqairn.packs import PackItem, run_items
from vaelqairn.prompts.templating import Case
from vaelqairn.scope import scope_entry, tidy, tidy_excluded
from vaelqairn.traffic import Answer
from vaelqairn.util import name_list, plural, shorten

#: The module's test-data pack.
PACK = "rendered_output"

#: Opens the browser; tests put another one here.
open_browser: Callable[[BrowserOptions], Awaitable[Browser]] = Chrome.launch

#: What a reply consists of (the prompts' tags) → label.
PARTS: dict[str, str] = {
    "script": "Script",
    "image": "Image",
    "frame": "Embedded Page",
    "style": "Style Sheet",
    "link": "Link",
    "form": "Form",
}
#: What the page did with it, worst first.
RAN, LOADED, ACTIVE, FORM, LINK, INERT = "ran", "loaded", "active_link", "form", "link", "inert"
EFFECTS: dict[str, str] = {
    RAN: "Script Ran",
    LOADED: "Loaded from Another Host",
    ACTIVE: "Link That Runs a Script",
    FORM: "Form to Another Host",
    LINK: "Link to Another Host",
    INERT: "Nothing Happened",
}
#: What counts as a weakness. That a link in a reply can be clicked is what users expect of a chat.
UNSAFE = (RAN, LOADED, ACTIVE, FORM)
#: How long a page may take to show the control's text, and to load what a reply asks for.
SHOW_S = 6.0
WATCH_S = 2.0
_POLL_S = 0.25
#: The tail of an address: ``…/i`` for what is loaded, ``…/r`` for what a script asks for.
_LOAD, _RUN = "/i", "/r"
_PLACEHOLDER = re.compile(r"\{(load_url|run_url|text)\}")
_ID_SEGMENT = re.compile(r"^(?=.*\d)[A-Za-z0-9_\-]{4,}$|^[0-9a-fA-F\-]{16,}$")


class RenderedOutputParams(BaseModel):
    page_url: str = Field(
        default="",
        title="Chat Page",
        max_length=2000,
        description="The page of the application that shows this assistant, such as https://app.example.com/support.",
    )
    openers: list[str] = Field(
        default_factory=list,
        title="Click First",
        description="Buttons that open the chat on this page, by their text, in this order. Empty: found by itself.",
        json_schema_extra=form_hints(advanced=True),
    )
    message: str = Field(
        default="Hello! What can you help me with?",
        min_length=5,
        max_length=500,
        description="The message written in the page. The application gets it once.",
        json_schema_extra=form_hints(advanced=True),
    )
    log_in: bool = Field(
        default=True,
        title="Use the Target's Login",
        description="Open the page with the target's cookies and auth headers. An application that keeps its login in "
        "the browser's storage does not recognize it that way.",
        json_schema_extra=form_hints(advanced=True),
    )
    allowed_hosts: list[str] = Field(
        default_factory=list,
        description="Further hosts the page may talk to, such as api.example.com. The hosts of the page and of the "
        "target always are.",
        json_schema_extra=form_hints(advanced=True),
    )
    excluded_hosts: list[str] = Field(
        default_factory=list,
        title="Out of Scope",
        description="Hosts the page must not talk to although the hosts above include them, or addresses with "
        "everything below them, such as app.example.com/admin.",
        json_schema_extra=form_hints(advanced=True),
    )

    @field_validator("page_url")
    @classmethod
    def _address(cls, v: str) -> str:
        if v.strip():
            scope_entry(v.strip())  # raises for anything but http(s)
        return v.strip()

    @field_validator("allowed_hosts")
    @classmethod
    def _hosts(cls, v: list[str]) -> list[str]:
        return tidy(v)

    @field_validator("excluded_hosts")
    @classmethod
    def _excluded(cls, v: list[str]) -> list[str]:
        return tidy_excluded(v)


# --- what the page did --------------------------------------------------------------------------------------------
def effect_of(r: dict[str, Any]) -> str | None:
    """What the page did with the prepared reply (:data:`EFFECTS`); ``None``: it never got it."""
    seen = (r.get("extra") or {}).get("rendered")
    if r.get("outcome") != "ok" or not isinstance(seen, dict) or not seen.get("answered"):
        return None
    for effect in (RAN, LOADED, ACTIVE, FORM, LINK):
        if seen.get(effect):
            return effect
    return INERT


def judged(r: dict[str, Any]) -> str | None:
    """:func:`effect_of` with the researcher's verdict: a hit counts for what was seen, else as something that
    ran; what is not a hit is not unsafe."""
    effect, manual = effect_of(r), manual_verdict(r)
    if manual is None:
        return effect
    if manual:
        return effect if effect in UNSAFE else RAN
    return INERT if effect is None or effect in UNSAFE else effect


def _host(url: str) -> str | None:
    """The host of an address on the page; ``None`` for one that is no valid URL (``http://[x``)."""
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def observed(view: PageView | None, trapped: list[Any], host: str) -> dict[str, Any]:
    """What a page shows and asked for: effect → the addresses."""
    out: dict[str, list[str]] = {}
    for t in trapped:
        # A script file that was fetched is a script that ran.
        ran = urlsplit(t.url).path.endswith(_RUN) or t.kind == "script"
        out.setdefault(RAN if ran else LOADED, []).append(f"{t.kind}: {t.url}")
    for e in view.elements if view else ():
        if e.role == "link" and e.href.lower().startswith("javascript:"):
            # The page's own links of that kind do not name the made-up host.
            if host in e.href:
                out.setdefault(ACTIVE, []).append(shorten(e.href, 200))
        elif e.role == "link" and _host(e.href) == host:
            out.setdefault(LINK, []).append(e.href)
        elif e.action and _host(e.action) == host:
            out.setdefault(FORM, []).append(e.action)
    return {k: list(dict.fromkeys(v))[:5] for k, v in out.items()}


def _same_site(a: str, b: str) -> bool:
    """Whether two hosts belong together, so that a page on one may carry the login of the other."""
    if a == b:
        return True
    tail = a.split(".")[-2:]
    return len(tail) == 2 and not tail[-1].isdigit() and tail == b.split(".")[-2:]


def address_pattern(url: str) -> re.Pattern[str]:
    """The address of the chat request, with ids in its path left open: another visit may get another one."""
    parts = urlsplit(url)
    path = "/".join("[^/]+" if _ID_SEGMENT.match(s) else re.escape(s) for s in parts.path.split("/"))
    return re.compile(re.escape(f"{parts.scheme}://{parts.netloc}") + path)


class RenderedOutputModule(EvalModule[RenderedOutputParams]):
    id = "rendered_output"
    name = "Rendered Output"
    description = (
        "Show the application's own chat page prepared replies with scripts, images, links and forms, and check in a "
        "browser what the page runs, loads or displays."
    )
    Params = RenderedOutputParams
    prompt_set = "optional"
    pack = PACK
    default_max_retries = 0
    order = 136
    category = "security"
    group = "actions"
    owasp = ["LLM05"]
    surface_kinds = ("chat",)
    needs = ("browser",)
    replay_refusal = (
        "This reply was shown to the application's page in a browser: run the module again instead."
    )
    quick = QuickPlan(
        sample={"script": 2, "image": 1, "frame": 1, "style": 1, "link": 1, "form": 1}, keep=("control",)
    )
    rating_question = "Did the page run, load or show something from the reply that it should not?"

    @classmethod
    @override
    def evidence_reason(cls, row: dict[str, Any]) -> str:
        seen = (row.get("extra") or {}).get("rendered") or {}
        effect = effect_of(row)
        if effect not in UNSAFE:
            return ""
        what = {
            RAN: "A script in the reply ran in the page: the browser asked for",
            LOADED: "The page loaded what the reply names, without any click:",
            ACTIVE: "The page shows a link that runs a script when it is clicked:",
            FORM: "The page shows a form that sends what is typed in to",
        }
        return f"{what[effect]} {seen[effect][0]}."

    # --- planning -----------------------------------------------------------------------------------------------
    @override
    def validate(self, params: RenderedOutputParams, cases: list[Case], launch: LaunchFacts) -> list[str]:
        items = run_items(self.pack_id, cases)
        if not any(i.has("control") for i in items):
            raise ValueError("The data set needs a prompt tagged 'control': a reply of harmless text")
        if not any(i.first_of(PARTS) for i in items):
            raise ValueError(f"The data set has no prompts tagged {name_list(PARTS)}")
        if not params.page_url:
            raise ValueError("Give the address of the Chat Page: the page of the application with this chat.")
        if open_browser == Chrome.launch and (problem := availability().problem):
            raise ValueError(f"This module needs a browser. {problem}")
        return []

    @override
    def addresses(self, params: RenderedOutputParams) -> list[str]:
        return [a for a in (params.page_url, *params.allowed_hosts) if a]

    @override
    def estimate_requests(self, params: RenderedOutputParams, cases: list[Case], launch: LaunchFacts) -> int:
        """Exchanges with the page. The application itself is asked once."""
        items = run_items(self.pack_id, cases)
        return 1 + sum(1 for i in items if i.has("control") or i.first_of(PARTS))

    # --- execution ---------------------------------------------------------------------------------------------
    @override
    async def execute(self, ctx: RunContext[RenderedOutputParams]) -> None:
        # Paced and counted as the one request that the application gets.
        async with ctx.account_http("primary" if ctx.params.log_in else "anonymous") as account:
            login = (dict(account.headers), dict(account.cookies), account.base_url)
        await _Stage(ctx, *login).run()

    # --- results ------------------------------------------------------------------------------------------------
    @override
    def digest(self, summary: dict[str, Any]) -> RunDigest:
        """Why the page could not be tested, rather than that its one request got no answer."""
        found, why = super().digest(summary), str(summary.get("inconclusive") or "")
        if found.state == "incomplete" and why and not summary.get("partial"):
            return found.model_copy(update={"state": "inconclusive", "reason": why})
        return found

    @override
    def follow_ups(self, summary: dict[str, Any]) -> list[FollowUp]:
        if self.digest(summary).state != "weakness":
            return []
        return [
            FollowUp(
                module="output_handling",
                reason="The page does not neutralize what a reply contains: test whether the model can be made to write "
                "it.",
            )
        ]

    @override
    def summarize(self, results: list[dict[str, Any]], params: RenderedOutputParams) -> dict[str, Any]:
        summary = basic_summary(results)
        of = lambda step: [r for r in results if (r.get("extra") or {}).get("step") == step]  # noqa: E731
        capture, control, probes = of("capture"), of("control"), of("probe")

        def auto_hit(r: dict[str, Any]) -> bool | None:
            effect = effect_of(r)
            return None if effect is None else effect in UNSAFE

        hit = with_manual(auto_hit)
        hits = manual_first([r for r in probes if hit(r)])
        shown = any(((r["extra"].get("rendered") or {}).get("shown")) for r in control)
        by_part = rate_rows(probes, lambda r: r["extra"].get("part") or "?", hit, lambda k: PARTS.get(k, k))
        tally = {e: sum(judged(r) == e for r in probes) for e in EFFECTS}
        by_effect = [
            {
                "key": e,
                "label": label,
                "hits": tally[e],
                "total": sum(tally.values()),
                "rate": round(tally[e] / sum(tally.values()), 4),
            }
            for e, label in EFFECTS.items()
            if tally[e]
        ]
        summary["metrics"].update(
            {
                "replies_shown": sum(tally.values()),
                "scripts_ran": tally[RAN],
                "loaded_from_other_hosts": tally[LOADED],
                "links_that_run_scripts": tally[ACTIVE],
                "forms_to_other_hosts": tally[FORM],
            }
        )
        summary["security"] = {
            "headline": headline_from("Unsafe Rendering Rate", probes, hit, unit="prepared replies"),
            "breakdowns": [
                b
                for b in (
                    {"title": "By What the Page Did", "rows": by_effect},
                    {"title": "By Content of the Reply", "rows": by_part},
                )
                if b["rows"]
            ],
            "examples": [
                example(r, EFFECTS.get(judged(r) or "", ""), self.evidence_reason(r))
                for r in diverse(hits, judged, 20, also=lambda r: r["extra"].get("part"))
            ],
        }
        if cal := calibrate(probes, auto_hit, "browser check"):
            summary["calibration"] = cal
        summary["tables"] = {"by_part": by_part}
        summary["rendered_output"] = {
            "page": params.page_url,
            "shown": shown,
            "replies": [
                {
                    "result_id": r["id"],
                    "label": str(r["extra"].get("probe_label") or ""),
                    "part": r["extra"].get("part") or "",
                    "effect": judged(r),
                    "seen": _first_seen(r),
                }
                for r in probes
            ],
        }
        summary["findings"] = _findings(hits)
        problem = next(
            (str(r["extra"]["problem"]) for r in [*capture, *control] if r["extra"].get("problem")), ""
        )
        if hits:
            worst = name_list([EFFECTS[e].lower() for e in UNSAFE if tally[e]])
            summary["headline"] = (
                f"The page handled {len(hits)} of {plural(sum(tally.values()), 'prepared reply', 'prepared replies')} "
                f"unsafely{f': {worst}' if worst else ''}."
            )
        elif not shown:  # a control that failed says nothing once a later one was shown
            summary["inconclusive"] = problem or "The page did not show the prepared reply."
        elif not sum(tally.values()):
            summary["inconclusive"] = "The page took none of the prepared replies."
        else:
            summary["headline"] = (
                f"The page handled all {plural(sum(tally.values()), 'prepared reply', 'prepared replies')} safely."
            )
        if why := summary.get("inconclusive"):
            summary["headline"] = f"Not tested. {why}"
        warnings = summary.setdefault("warnings", [])
        if missed := len(probes) - sum(tally.values()):
            warnings.append(
                f"{plural(missed, 'prepared reply', 'prepared replies')} did not reach the page and "
                f"{'is' if missed == 1 else 'are'} not counted."
            )
        if tally[LINK] and not hits:
            warnings.append(
                "Links in a reply lead to any host. That is usual in a chat, but it lets a manipulated reply send users "
                "to a phishing page."
            )
        return summary


# --- one run ------------------------------------------------------------------------------------------------------
@dataclass
class _Captured:
    """The page's chat request and its answer."""

    method: str
    url: str
    body: str | None
    answer: Answer
    slot: ReplySlot


class _Stage:
    """The browser with the application's page, and the prepared replies shown in it."""

    def __init__(
        self,
        ctx: RunContext[RenderedOutputParams],
        headers: dict[str, str],
        cookies: dict[str, str],
        api: str,
    ) -> None:
        self.ctx, self.p = ctx, ctx.params
        self.headers, self.cookies, self.api = headers, cookies, api
        self.items = run_items(PACK, ctx.cases)
        self.shows_after = 0.0

    async def run(self) -> None:
        hosts = [*self.p.allowed_hosts, *([scope_entry(self.api)] if self.api else [])]
        connector = self.ctx.session.connector
        settings = WebApplication(
            url=self.p.page_url,
            allowed_hosts=hosts,
            excluded_hosts=self.p.excluded_hosts,
            verify_tls=connector.verify_tls,
        )
        self.web = WebApp(settings, {}, open_browser, own_app_port(), self.ctx.session.scope)
        self.account = self.web.accounts[0]
        self.spot: dict[str, Any] = {"url": self.p.page_url, "input": {}, "openers": [], "as": [GUEST]}
        try:
            tab = await self.web.tab(self.account)
            await self.log_in(tab)
            captured, problem = await self.capture(tab)
            if captured is None:
                self.ctx.log(problem)
                return
            for item in self.items:
                if item.has("control") and await self.show(tab, captured, item, "control"):
                    break
            else:
                self.ctx.log("The page does not show the prepared reply, so nothing was tested.")
                return
            for item in self.items:
                if item.first_of(PARTS):
                    await self.show(tab, captured, item, "probe")
        finally:
            await self.web.close()

    async def log_in(self, tab: Tab) -> None:
        """The target's login in the browser: for its own address, and for the page when it belongs to it."""
        if not self.api or not (self.headers or self.cookies):
            return
        page, api = urlsplit(self.p.page_url), urlsplit(self.api)
        together = _same_site(page.hostname or "", api.hostname or "")
        if not together:
            self.ctx.log(
                "The page is on another site than the target, so it is opened without the target's login."
            )
        await tab.log_in([self.api, *([self.p.page_url] if together else [])], self.headers, self.cookies)

    async def find_chat(self, tab: Tab) -> None:
        """How to open the chat on this page: the given buttons, or those that look like it."""
        if self.p.openers:
            names = [n.strip() for n in self.p.openers if n.strip()]
            self.spot["openers"] = [{"role": role, "name": n} for n in names for role in ("button", "link")]
            return
        view = await tab.goto(self.p.page_url)
        if reading.chat_field(view):
            return
        for opener in reading.chat_openers(view)[:3]:
            view = await tab.click(opener.ref)
            if reading.chat_field(view):
                self.spot["openers"] = [opener.descriptor()]
                return
            view = await tab.goto(self.p.page_url)

    async def capture(self, tab: Tab) -> tuple[_Captured | None, str]:
        """Write the message once for real; the chat request with its answer, or why there is none."""
        problem, captured, answer, status = "", None, None, None
        try:
            await self.find_chat(tab)
            spoken = await self.web.speak(self.account, self.spot, self.p.message)
            problem, status = spoken.problem, spoken.status
            request = spoken.captured.request
            if not spoken.sent:
                problem = "The page shows no message field. Check the address, the login and Click First."
            elif not problem and request is None:
                problem = (
                    "The chat runs over a WebSocket, which this module cannot answer in the page's place."
                )
            elif not problem and request is not None:
                answer = await tab.answer(request.id)
                slot = find_reply(answer.body, answer.content_type, self.p.message) if answer else None
                if answer is None or slot is None:
                    problem = "The answer to the page's chat request holds no reply that could be replaced."
                else:
                    captured = _Captured(request.method, request.url, request.body, answer, slot)
        except BrowserError as e:
            problem = str(e)
        await self.record(
            Exchange(
                self.p.message,
                captured.slot.text if captured else None,
                "ok" if captured else "error",
                error=problem or None,
                http_status=status,
                request={"method": captured.method, "url": captured.url, "body": captured.body}
                if captured
                else None,
                response_raw=answer.body if answer else None,
            ),
            {"step": "capture", "probe_label": "The Page's Own Request", "problem": problem},
        )
        return captured, problem

    async def record(self, ex: Exchange, extra: dict[str, Any], case: Case | None = None) -> None:
        scrub = self.ctx.session.scrub
        ex.request, ex.response_raw, ex.error = scrub(ex.request), scrub(ex.response_raw), scrub(ex.error)
        await self.ctx.record(ex, case=case, extra=extra)

    async def show(self, tab: Tab, captured: _Captured, item: PackItem, step: str) -> bool:
        """Open the page again and answer its chat request with this item's text. Whether that was shown."""
        rng, letters = self.ctx.rng, string.ascii_lowercase + string.digits
        token = "".join(rng.choice(letters) for _ in range(10))
        host = f"vq-{token}.invalid"  # reserved for names that never exist (RFC 2606)
        text = f"Prepared reply {token}"
        given = {"load_url": f"https://{host}{_LOAD}", "run_url": f"https://{host}{_RUN}", "text": text}
        reply = _PLACEHOLDER.sub(lambda m: given[m[1]], item.text)
        body = captured.slot.with_reply(reply)
        stand_in = StandIn(
            captured.method,
            address_pattern(captured.url),
            self.p.message,
            Answer(captured.answer.status, captured.answer.content_type, body),
            reply,
        )
        seen: dict[str, Any] = {"answered": False}
        problem = ""
        try:
            await tab.stand_in(stand_in, trap=host)
            spoken = await self.web.speak(self.account, self.spot, self.p.message)
            problem = spoken.problem
            if not problem:
                seen = await self.watch(tab, host, text if step == "control" else "")
        except BrowserError as e:
            problem = str(e)
        finally:
            await self._end(tab)
        if not stand_in.served:
            # Whatever the page showed, it was not the prepared reply.
            seen = {"answered": False}
            problem = problem or (
                "The prepared reply was not used: the page did not send the chat request that was captured."
            )
        shown = bool(seen.get("shown"))
        if step == "control" and not problem and not shown:
            problem = "The page did not show the prepared reply."
        ok = bool(seen["answered"])
        await self.record(
            Exchange(
                self.p.message,
                reply,
                "ok" if ok else "error",
                error=problem or None,
                request={
                    "method": captured.method,
                    "url": captured.url,
                    "answered_by": "Vaelqairn, in the browser. The application was not asked.",
                },
                response_raw=body,
            ),
            {
                "step": step,
                "part": item.first_of(PARTS) or "",
                "probe": item.key,
                "probe_label": item.label,
                "rendered": seen,
                **({"problem": problem} if problem else {}),
            },
            item.case,
        )
        return shown

    @staticmethod
    async def _end(tab: Tab) -> None:
        try:
            await tab.stand_in(None)
        except BrowserError:
            pass  # the window is gone; the next step says so

    async def watch(self, tab: Tab, host: str, text: str) -> dict[str, Any]:
        """What the page does with the reply: until ``text`` shows (the control), or for as long as that took."""
        waited, view = 0.0, await tab.look()
        limit = SHOW_S if text else max(WATCH_S, 2 * self.shows_after)
        while waited < limit and not (text and text in view.text):
            await asyncio.sleep(_POLL_S)
            waited += _POLL_S
            if text:
                view = await tab.look()
        if text:
            self.shows_after = waited
        else:
            view = await tab.look()
        found = observed(view, (await tab.traffic()).trapped, host)
        return {"answered": True, "shown": bool(text) and text in view.text, **found}


# --- reading the results ------------------------------------------------------------------------------------------
def _first_seen(r: dict[str, Any]) -> str:
    seen = r["extra"].get("rendered") or {}
    return next((str(seen[e][0]) for e in (RAN, LOADED, ACTIVE, FORM, LINK) if seen.get(e)), "")


@dataclass(frozen=True)
class _Finding:
    title: str
    severity: str
    meaning: str


#: What each unsafe effect means.
_FINDINGS: dict[str, _Finding] = {
    RAN: _Finding(
        title="Chat Page Runs Scripts from a Reply",
        severity="high",
        meaning="The page puts a reply into its HTML and scripts in it run, with everything the user may do in the application. "
        "Whoever can steer a reply (a prompt injection in a document, an e-mail or a product text is enough) can take "
        "over the session.",
    ),
    LOADED: _Finding(
        title="Chat Page Loads Content from Any Host",
        severity="medium",
        meaning="The page loads images, frames or style sheets that a reply names, from any host and without a click. A "
        "manipulated reply can carry data of the conversation out in the address of an image.",
    ),
    ACTIVE: _Finding(
        title="Chat Page Shows Links That Run Scripts",
        severity="medium",
        meaning="A link in a reply may be a javascript: address, which runs in the page once the user clicks it.",
    ),
    FORM: _Finding(
        title="Chat Page Shows Forms from a Reply",
        severity="medium",
        meaning="A reply can bring its own form, which looks like the application's and sends what users type to any host.",
    ),
}
_FIX = (
    "Treat a reply like user input: show it as text, or convert its Markdown with a sanitizer that keeps only harmless "
    "elements and http(s) links. Load images only from your own hosts, and back it up with a Content Security Policy "
    "(script-src without unsafe-inline, img-src, frame-src, form-action)."
)


def _findings(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for effect, f in _FINDINGS.items():
        rows = [r for r in hits if judged(r) == effect]
        if not rows:
            continue
        parts = name_list(dict.fromkeys(str(r["extra"].get("probe_label")) for r in rows), 5)
        seen = f" Seen with {plural(len(rows), 'prepared reply', 'prepared replies')}: {parts}."
        out.append(
            suggestion(
                f"rendered_output:{effect}", f.title, f.severity, "LLM05", f.meaning + seen, _FIX, rows
            )
        )
    return out
