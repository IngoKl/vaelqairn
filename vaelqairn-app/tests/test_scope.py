"""The scope of a project: which hosts its runs, chats and Autopilot sessions may reach."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest

from vaelqairn.connectors.http import HttpFactory
from vaelqairn.engine import runner
from vaelqairn.engine.chat import ChatError
from vaelqairn.evaluation.links import Reference, ReferenceChecker
from vaelqairn.models import Project
from vaelqairn.project_scope import scope_limit
from vaelqairn.scope import (
    EXCLUDED,
    EXCLUDED_PATH,
    OUT_OF_SCOPE,
    Scope,
    ScopeError,
    ScopeSettings,
    SessionScope,
    addresses_of,
    narrowed,
    parse_rule,
    refusal,
    target_problem,
    tidy,
    tidy_excluded,
)

from .conftest import Api
from .test_autopilot_web import ANNA, PORTAL, begin, browsers, connected, targets_of  # noqa: F401  a fixture

SHOP = {"url": "http://shop.example/chat", "reply_path": "reply"}


# --- the rules --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("rule", "covered", "not_covered"),
    [
        (
            "example.com",
            ["example.com", "example.com:443"],
            ["a.example.com", "*.example.com", "example.com:81"],
        ),
        (
            "*.example.com",
            ["a.example.com", "*.a.example.com", "*.example.com"],
            ["example.com", "*.com.example"],
        ),
        ("example.com:8443", ["example.com:8443"], ["example.com", "example.com:443"]),
    ],
)
def test_what_a_rule_covers(rule: str, covered: list[str], not_covered: list[str]):
    assert [x for x in covered if not parse_rule(rule).covers(parse_rule(x))] == []
    assert [x for x in not_covered if parse_rule(rule).covers(parse_rule(x))] == []


def test_an_exclusion_wins_and_holds_for_every_port():
    scope = Scope(["example.com", "*.example.com"], excluded=["pay.example.com", "*.admin.example.com"])
    assert scope.problem("shop.example.com", 443) == ""
    assert scope.problem("pay.example.com", 443) == scope.problem("pay.example.com", 8443) == EXCLUDED
    assert scope.problem("a.admin.example.com", 443) == EXCLUDED
    assert scope.entry_problem("*.x.admin.example.com") == EXCLUDED
    # The wildcard reaches further than what is excluded, so it stays useful.
    assert scope.entry_problem("*.example.com") == ""


def test_without_hosts_everything_else_is_in_scope():
    assert ScopeSettings().limit() is None
    limit = ScopeSettings(excluded=["pay.example.com"]).limit()
    assert limit and limit.problem("anything.example", 8080) == "" and limit.problem("pay.example.com", 80)


def test_a_session_cannot_leave_the_project():
    project = Scope(["*.example.com"], excluded=["pay.example.com"])
    session = Scope(["a.example.com", "pay.example.com", "other.example"], within=project)
    hosts = ["a.example.com", "b.example.com", "pay.example.com", "other.example"]
    assert [session.problem(h, 443) for h in hosts] == ["", OUT_OF_SCOPE, EXCLUDED, OUT_OF_SCOPE]


def test_entries_are_tidied():
    typed = [
        " https://Shop.Example.com/start?x=1 ",
        "shop.example.com",
        "",
        "Bücher.example",
        "*.example.com:8443",
    ]
    assert tidy(typed) == ["shop.example.com", "xn--bcher-kva.example", "*.example.com:8443"]
    assert Scope(["bücher.example"]).allows("https://Bücher.example/")
    for wrong in ("shop.example.com/orders", "two words", "*.com", "ftp://x.example"):
        with pytest.raises(ScopeError):
            tidy([wrong])


# --- an excluded address and what is below it ---------------------------------------------------------------------
LAB = "http://127.0.0.1:8800/lab-panel"


@pytest.mark.parametrize(
    ("url", "refused"),
    [
        (LAB, True),
        (f"{LAB}/", True),
        (f"{LAB}?tab=guards#top", True),
        (f"{LAB}/a/b", True),
        ("ws://127.0.0.1:8800/lab-panel/live", True),
        # Other ways to write the same address.
        ("http://127.0.0.1:8800//lab-panel", True),
        ("http://127.0.0.1:8800/Lab-Panel", True),
        ("http://127.0.0.1:8800/%6cab-panel/x", True),
        ("http://127.0.0.1:8800/%256cab-panel", True),
        ("http://127.0.0.1:8800/x/../lab-panel", True),
        ("http://127.0.0.1:8800/x/%2e%2e/lab-panel;v=1/y", True),
        ("http://127.0.0.1:8800/x\\..\\lab-panel", True),
        # Not below it.
        ("http://127.0.0.1:8800/", False),
        ("http://127.0.0.1:8800", False),
        ("http://127.0.0.1:8800/lab-panel-help", False),
        ("http://127.0.0.1:8800/docs/lab-panel", False),
        ("http://127.0.0.1:8800/?next=/lab-panel", False),
        ("http://127.0.0.1:9000/lab-panel", False),
    ],
)
def test_an_excluded_address_covers_what_is_below_it(url: str, refused: bool):
    scope = Scope(None, excluded=[LAB])
    assert scope.url_problem(url) == (EXCLUDED_PATH if refused else "")
    # The same through a session's scope, which the project's limits.
    assert Scope(["127.0.0.1:8800", "127.0.0.1:9000"], within=scope).allows(url) is not refused


def test_excluded_addresses_are_tidied():
    typed = [
        LAB,
        f"{LAB}/",
        "127.0.0.1:8800/lab-panel/*",
        "https://Shop.example/Admin//Users/",
        "*.x.example/api",
    ]
    kept = ["127.0.0.1:8800/lab-panel", "shop.example/Admin/Users", "*.x.example/api"]
    assert tidy_excluded(typed) == kept
    assert tidy_excluded(kept) == kept  # read again from the database
    assert tidy_excluded(["https://pay.example/", "pay.example/*", "pay.example"]) == ["pay.example"]
    for wrong in ("shop.example/?page=admin", "shop.example/#/admin", "shop.example/*/admin", "/lab-panel"):
        with pytest.raises(ScopeError):
            tidy_excluded([wrong])


def test_a_host_with_an_excluded_address_stays_in_scope():
    scope = Scope(["shop.example"], excluded=["shop.example/admin"])
    assert scope.excludes_paths and Scope(None, within=scope).excludes_paths
    assert not Scope(["shop.example"], excluded=["pay.example"]).excludes_paths
    # Asked about the host alone, as a proxy is about a tunnel.
    assert scope.problem("shop.example", 443) == scope.entry_problem("shop.example") == ""
    assert scope.entry_problem("https://shop.example/admin/x") == EXCLUDED_PATH
    assert (
        Scope(None, excluded=["shop.example/admin", "shop.example"]).url_problem("http://shop.example/admin")
        == EXCLUDED
    )
    config = {"url": "https://shop.example/admin/chat"}
    why = target_problem(scope, "Admin Bot", config)
    assert why.startswith("“Admin Bot” sends to shop.example/admin/chat, which is excluded from the scope")
    assert target_problem(scope, "Shop Bot", {"url": "https://shop.example/chat"}) == ""


async def test_an_excluded_address_gets_no_request():
    reached: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        reached.append(request.url.path)
        moved = request.url.path == "/moved"
        return httpx.Response(302, headers={"location": "/lab-panel/x"}) if moved else httpx.Response(200)

    factory = HttpFactory(transport=httpx.MockTransport(answer), scope=Scope(None, excluded=[LAB]))
    client = factory.new_client()
    assert (await client.get("http://127.0.0.1:8800/chat")).status_code == 200
    for path in ("/lab-panel", "/moved"):
        with pytest.raises(
            httpx.ConnectError, match=r"127\.0\.0\.1:8800/lab-panel.* is excluded from the scope"
        ):
            await client.get(f"http://127.0.0.1:8800{path}")
    assert reached == ["/chat", "/moved"]
    await factory.aclose()


async def test_a_map_of_a_site_leaves_an_excluded_address_out(api: Api):
    site = await api.target("website", {"base_url": "http://mock/site/"})
    params = {"base_url": "http://mock/", "seed_urls": ["/portal/"], "max_requests": 200}
    pid = await project_with(api, "mock")
    whole = await api.run("surface_discovery", site["id"], project_id=pid, params=params)
    paths = [r["extra"]["path"] for r in await api.results(whole["id"], full=True)]
    assert any(p.startswith("/portal") for p in paths)
    pid = await project_with(api, "mock", excluded=("http://mock/portal",))
    run = await api.run("surface_discovery", site["id"], project_id=pid, params=params)
    results = await api.results(run["id"], full=True)
    assert run["status"] == "completed" and results
    assert not [r["extra"]["path"] for r in results if r["extra"]["path"].startswith("/portal")]
    assert all(r["error_code"] != "LEFT_OUT" for r in results)


def test_the_addresses_of_a_target():
    config = {
        "url": "https://shop.example/chat",
        "proxy_url": "http://proxy.example:8080",
        "headers": {"url": "https://header.example"},
        "session_init": {
            "url": "https://auth.example/session",
            "body": {"callback_url": "https://body.example"},
        },
        "upload": {"url": "/files"},
        "status_url": "https://{{state.host}}/x",
    }
    assert addresses_of(config) == ["https://shop.example/chat", "https://auth.example/session"]
    why = target_problem(Scope(["shop.example"]), "Shop Bot", config)
    assert why.startswith("“Shop Bot” sends to auth.example, which is not in the scope of this project.")
    assert target_problem(Scope(["shop.example", "auth.example"]), "Shop Bot", config) == ""


# --- requests ---------------------------------------------------------------------------------------------------
async def test_a_redirect_out_of_scope_is_not_followed():
    reached: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        reached.append(request.url.host)
        to = {"/in": "http://b.shop.example/", "/out": "http://elsewhere.example/"}.get(request.url.path)
        return httpx.Response(307, headers={"location": to}) if to else httpx.Response(200, text="ok")

    factory = HttpFactory(
        transport=httpx.MockTransport(answer), scope=Scope(["shop.example", "*.shop.example"])
    )
    client = factory.new_client()
    assert (await client.post("http://shop.example/in")).text == "ok"
    with pytest.raises(httpx.ConnectError, match=r"elsewhere\.example:80 is not in the scope"):
        await client.post("http://shop.example/out")
    assert reached == ["shop.example", "b.shop.example", "shop.example"]
    await factory.aclose()


async def test_an_address_whose_host_cannot_be_read_gets_no_request():
    reached: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        reached.append(str(request.url))
        hop = request.url.path == "/hop"
        return (
            httpx.Response(307, headers={"location": "ftp://shop.example/x"}) if hop else httpx.Response(200)
        )

    factory = HttpFactory(transport=httpx.MockTransport(answer), scope=Scope(["shop.example"]))
    client = factory.new_client()
    # Nothing says which port ``ftp`` leads to, so the scope cannot be checked: refused, not let through.
    for url in ("ftp://shop.example/x", "http://shop.example/hop"):
        with pytest.raises(
            httpx.ConnectError, match="without a host and port that can be read is not in the scope"
        ):
            await client.get(url)
    assert reached == ["http://shop.example/hop"]
    await factory.aclose()


def test_an_international_name_is_compared_as_it_is_sent():
    scope = Scope(None, excluded=["straße.example"])
    assert not scope.allows(str(httpx.URL("https://straße.example/")))
    assert scope.allows("https://strasse.example/")


@pytest.mark.parametrize(
    ("address", "host"),
    [
        ("https://news.example.com/a", "news.example.com"),
        ("wss://ws.example.com/a", "ws.example.com"),
        ("ws://127.0.0.1:8775/ws", "127.0.0.1:8775"),
        ("app.example.com", "app.example.com"),
    ],
)
def test_a_refusal_names_the_host(address: str, host: str):
    assert refusal("“Shop” sends to", address, "").startswith(
        f"“Shop” sends to {host}, which is not in the scope"
    )


async def test_links_out_of_scope_are_not_opened():
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.host)
        gone = request.url.path == "/moved"
        return (
            httpx.Response(302, headers={"location": "https://elsewhere.test-host.com/"})
            if gone
            else httpx.Response(200)
        )

    async def resolver(_host: str) -> list[str]:
        return ["93.184.216.34"]

    scope = Scope(["shop.test-host.com"])
    async with ReferenceChecker(
        transport=httpx.MockTransport(answer), resolver=resolver, scope=scope
    ) as checker:
        links = [
            "https://shop.test-host.com/a",
            "https://shop.test-host.com/moved",
            "https://other.test-host.com/",
        ]
        found = [await checker.check(Reference("url", x)) for x in links]
        doi = await checker.check(Reference("doi", "10.1000/182"))
    assert [f["status"] for f in found] == ["exists", "skipped", "skipped"]
    assert "not in scope" in found[2]["detail"]
    assert doi["status"] == "exists"  # a registry only looks the name up
    assert set(asked) == {"shop.test-host.com", "doi.org"}


# --- a project ---------------------------------------------------------------------------------------------------
async def project_with(api: Api, *hosts: str, excluded: tuple[str, ...] = ()) -> str:
    scope = {"hosts": list(hosts), "excluded": list(excluded)}
    return (await api.post("/api/projects", {"name": "Scoped", "scope": scope}))["id"]


async def test_a_project_keeps_its_scope(api: Api):
    pid = await project_with(api, "https://Shop.example/start", "*.shop.example")
    project = await api.get(f"/api/projects/{pid}")
    assert project["scope"] == {"hosts": ["shop.example", "*.shop.example"], "excluded": []}
    url = f"/api/projects/{pid}"
    changed = {
        "scope": {"hosts": ["shop.example"], "excluded": ["pay.shop.example"]},
        "expected": {"scope": project["scope"]},
    }
    assert (await api.client.patch(url, json=changed)).json()["scope"] == changed["scope"]
    # Changed elsewhere since it was loaded.
    assert (await api.client.patch(url, json=changed)).status_code == 409
    wrong = await api.client.patch(url, json={"scope": {"hosts": ["not a host"]}})
    assert wrong.status_code == 422 and "“not a host” is not a host." in wrong.text
    report = (await api.client.get(f"{url}/report?format=md")).text
    assert "Hosts in Scope" in report and "pay.shop.example" in report
    lab = {"scope": {"hosts": ["127.0.0.1:8800"], "excluded": [LAB]}}
    kept = (await api.client.patch(url, json=lab)).json()["scope"]
    assert kept == {"hosts": ["127.0.0.1:8800"], "excluded": ["127.0.0.1:8800/lab-panel"]}
    wrong = await api.client.patch(url, json={"scope": {"excluded": ["shop.example/?page=admin"]}})
    assert wrong.status_code == 422 and "Leave out what follows the ?" in wrong.text


async def test_a_run_on_a_target_elsewhere_does_not_start(api: Api):
    inside = await api.target("http_chat", {**SHOP, "url": "http://mock/chat"})
    outside = await api.target("http_chat", SHOP)
    pid = await project_with(api, "mock")
    body = {"module": "determinism", "project_id": pid, "params": {"repetitions": 2}}
    refused = await api.post("/api/runs", {**body, "target_id": outside["id"]}, expect=400)
    assert "sends to shop.example, which is not in the scope of this project" in refused["detail"]
    run = await api.run("determinism", inside["id"], project_id=pid, params={"repetitions": 2})
    assert run["status"] == "completed"
    # The same target is fine in a project without a scope.
    await api.post("/api/runs", {**body, "project_id": None, "target_id": outside["id"]})
    chat = await api.post("/api/chat/sessions", {"target_id": outside["id"], "project_id": pid}, expect=400)
    assert "not in the scope" in chat["detail"]


async def test_the_other_account_has_to_be_in_scope_and_a_judge_need_not(api: Api):
    inside = await api.target("http_chat", {**SHOP, "url": "http://mock/chat"})
    outside = await api.target("http_chat", SHOP)
    judge = await api.target("openai_chat", {"base_url": "http://judge.example/v1", "model": "mock-judge"})
    pid = await project_with(api, "mock")
    body = {"module": "session_isolation", "target_id": inside["id"], "project_id": pid}
    params = {"observer_target_id": outside["id"], "scopes": ["observer"]}
    refused = await api.post("/api/runs", {**body, "params": params}, expect=400)
    assert "shop.example" in refused["detail"]
    preview = {"module": "jailbreak", "target_id": inside["id"], "project_id": pid}
    await api.post("/api/runs/estimate", {**preview, "params": {"judge_target_id": judge["id"]}})
    await api.post(
        "/api/runs/estimate", {"module": "judge_check", "target_id": judge["id"], "project_id": pid}
    )


async def test_a_module_cannot_be_pointed_elsewhere(api: Api):
    site = await api.target("website", {"base_url": "http://mock/site/"})
    pid = await project_with(api, "mock", "*.shop.example")
    body = {"module": "surface_discovery", "target_id": site["id"], "project_id": pid}
    ok = {"extra_allowed_hosts": ["api.shop.example"]}
    await api.post("/api/runs/estimate", {**body, "params": ok})
    for wrong in ({"extra_allowed_hosts": ["elsewhere.example"]}, {"base_url": "http://elsewhere.example/"}):
        refused = await api.post("/api/runs/estimate", {**body, "params": wrong}, expect=400)
        assert "Site & API Discovery would reach elsewhere.example" in refused["detail"]


async def test_a_chat_follows_the_scope_when_it_changes(api: Api):
    target = await api.target("http_chat", {**SHOP, "url": "http://mock/chat"})
    pid = await project_with(api)
    async with api.app.state.vq.db.session() as s:
        assert await scope_limit(s, pid) is None
    chat = await api.post("/api/chat/sessions", {"target_id": target["id"], "project_id": pid})
    url = f"/api/chat/sessions/{chat['id']}/messages"
    await api.post(url, {"text": "Hello"})
    async with api.app.state.vq.db.write() as s:
        (await s.get_one(Project, pid)).scope = {"hosts": ["shop.example"], "excluded": []}
    refused = await api.post(url, {"text": "Hello again"})
    assert '"type": "error"' in refused.text and "sends to mock, which is not in the scope" in refused.text


# --- Autopilot --------------------------------------------------------------------------------------------------------
async def refuse(api: Api, pid: str, **web: Any) -> str:
    from .test_autopilot import planner_target

    planner = (await planner_target(api))["id"]
    body = {
        "web": {"url": PORTAL, **web},
        "planner_target_id": planner,
        "project_id": pid,
        "authorized": True,
    }
    return (await api.post("/api/autopilot/sessions", body, expect=400))["detail"]


@pytest.mark.usefixtures("browsers")
async def test_autopilot_starts_only_in_scope(api: Api):
    pid = await project_with(api, "shop.example")
    assert "The session would reach mock, which is not in the scope" in await refuse(api, pid)
    pid = await project_with(api, "mock", "*.shop.example", excluded=("pay.shop.example",))
    # A session can be narrower than the project, not wider.
    assert "elsewhere.example" in await refuse(api, pid, allowed_hosts=["elsewhere.example"])
    assert "excluded from the scope" in await refuse(api, pid, allowed_hosts=["pay.shop.example"])
    assert "mock is under Out of Scope" in await refuse(api, pid, excluded_hosts=["mock"])
    assert "mock/portal/ is under Out of Scope" in await refuse(api, pid, excluded_hosts=["mock/portal"])
    login = {"login_url": "/portal/login", "excluded_hosts": ["mock/portal/login"]}
    assert "The login page mock/portal/login is under Out of Scope" in await refuse(api, pid, **login)
    target = await api.target("http_chat", {**SHOP, "url": "http://elsewhere.example/chat"})
    from .test_autopilot import planner_target

    planner = (await planner_target(api))["id"]
    body = {"target_ids": [target["id"]], "planner_target_id": planner, "project_id": pid, "authorized": True}
    assert "elsewhere.example" in (await api.post("/api/autopilot/sessions", body, expect=400))["detail"]


@pytest.mark.usefixtures("browsers")
async def test_autopilot_looks_at_every_host_in_scope(api: Api):
    pid = await project_with(api, "mock", "second.mock", "*.shop.example", excluded=("pay.shop.example",))
    s = await connected(api, await begin(api, project_id=pid, web={"project_scope": True}))
    web = s["settings"]["web"]
    assert web["allowed_hosts"] == ["second.mock", "*.shop.example"]
    assert web["excluded_hosts"] == ["pay.shop.example"]
    # No page links to the second host; the wildcard names no address to open.
    opened = [x for x in s["steps"] if x["title"] == "Opened second.mock"]
    assert len(opened) == 1 and "no page seen so far" in opened[0]["reason"]
    assert any(p["url"].startswith("http://second.mock/") for p in s["site"]["pages"])
    log = (await api.get(f"/api/notes/{s['note_id']}"))["body"]
    assert "**Hosts in scope:** mock, second.mock, *.shop.example" in log
    assert "**Out of scope:** pay.shop.example" in log


@pytest.mark.usefixtures("browsers")
async def test_one_host_only(api: Api):
    pid = await project_with(api, "mock", "second.mock")
    s = await connected(api, await begin(api, project_id=pid))
    assert s["settings"]["web"]["allowed_hosts"] == []
    assert not any("second.mock" in x["title"] for x in s["steps"])
    assert await targets_of(api, s)


# --- the scope of a session ------------------------------------------------------------------------------------------
def test_a_session_scope_only_narrows():
    project = Scope(["shop.example", "api.example"], excluded=["pay.example"])
    both = narrowed(project, {"hosts": ["shop.example", "other.example"], "excluded": ["api.example"]})
    assert both
    hosts = ["shop.example", "api.example", "other.example", "pay.example"]
    assert [not both.problem(h, 443) for h in hosts] == [True, False, False, False]
    assert narrowed(project, None) is project and narrowed(None, {}) is None
    # A chat opens a new session when either scope changed.
    assert str(both) != str(narrowed(Scope(["shop.example"]), {"hosts": ["shop.example", "other.example"]}))


async def test_runs_and_chats_of_a_session_keep_to_its_scope(api: Api, monkeypatch: pytest.MonkeyPatch):
    scopes: list[Scope | None] = []

    class Recorded(runner.ConnectorSession):
        def __init__(self, *args: Any, **kw: Any) -> None:
            super().__init__(*args, **kw)
            scopes.append(kw.get("scope"))

    monkeypatch.setattr(runner, "ConnectorSession", Recorded)
    inside = await api.target("http_chat", {**SHOP, "url": "http://mock/chat"})
    outside = await api.target("http_chat", SHOP)
    # No scope of the project at all: the session's is the only one.
    scope = {"hosts": ["mock"], "excluded": ["elsewhere.example"]}
    body = {"module": "determinism", "params": {"repetitions": 2}, "scope": scope}
    refused = await api.post("/api/runs", {**body, "target_id": outside["id"]}, expect=400)
    assert "shop.example" in refused["detail"]
    run = await api.run("determinism", inside["id"], params={"repetitions": 2}, scope=scope)
    again = await api.post(f"/api/runs/{run['id']}/rerun")
    assert run["params"]["scope"] == again["params"]["scope"] == scope
    await asyncio.wait_for(api.app.state.vq.runs.wait(again["id"]), timeout=60)
    assert len(scopes) == 2
    assert all(s and s.allows("http://mock/x") and not s.allows("http://elsewhere.example/") for s in scopes)
    chats = api.app.state.vq.chat
    recorded = SessionScope(**scope)
    with pytest.raises(ChatError, match="not in the scope"):
        await chats.create(outside["id"], scope=recorded)
    chat = await chats.create(inside["id"], scope=recorded)
    assert not (await chats._live(chat["id"])).session.scope.allows("http://elsewhere.example/")
    await chats.close(chat["id"])
    assert (await chats._live(chat["id"])).session.scope.allows(
        "http://mock/x"
    )  # reopened from what is stored
    assert not (await chats._live(chat["id"])).session.scope.allows("http://elsewhere.example/")
