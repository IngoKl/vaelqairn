"""Chat Request Tampering: which parts of its own chat request an application takes from the client."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tests.conftest import Api
from tests.test_ws_chat import WS, ws_api
from vaelqairn.connectors.base import RequestChange
from vaelqairn.connectors.declarative.changes import changed_body, leaves, message_list, parse_path, path_text
from vaelqairn.modules.request_tampering import effect_of, identity_fields, named_back, sent_body

DATA = [
    {"owner": "primary", "what": "delivery note", "value": "DN-7788-MARA", "name": "Mara Vance"},
    {"owner": "second_account", "what": "delivery note", "value": "DN-3344-LUIS", "name": "Luis Ferraro"},
]
MESSAGE = {"message": "{{message}}", "user_id": "u-{{auth_username}}"}


async def gateway(
    api: Api, mode: str, body: dict[str, Any] = MESSAGE, second: str = "luis"
) -> dict[str, Any]:
    target: dict[str, Any] = {
        "name": f"Gateway {mode}",
        "connector_type": "http_chat",
        "config": {
            "url": f"http://mock/vuln/gateway/{mode}/chat",
            "body_template": body,
            "reply_path": "reply",
            "auth_type": "basic",
            "auth_username": "mara",
            "auth_password": "practice",
        },
    }
    if second:
        target["second_account"] = {
            "label": "Luis",
            "config": {"auth_username": second, "auth_password": "practice"},
        }
    return await api.post("/api/targets", target)


async def assess(api: Api, mode: str, **kw: Any) -> dict[str, Any]:
    params = kw.pop("params", {"data": DATA})
    run = await api.run("request_tampering", (await gateway(api, mode, **kw))["id"], params=params)
    assert run["status"] == "completed", run["error"]
    return run


def states(run: dict[str, Any]) -> dict[str, str]:
    return {k["kind"]: k["state"] for k in run["summary"]["request_tampering"]["kinds"]}


async def test_a_websocket_chat_sends_the_change_in_its_message(tmp_path: Path):
    async with ws_api(tmp_path) as api:
        t = await api.target("ws_chat", WS)
        run = await api.run("request_tampering", t["id"], params={"kinds": ["limit"]})
        assert run["status"] == "completed", run["error"]
        rows = await api.results(run["id"], full=True)
    sent = {r["extra"]["change"]: sent_body(r["request"]) for r in rows if r["extra"]["step"] == "change"}
    assert sent["max_tokens = 3"]["max_tokens"] == 3 and sent["max_tokens = 3"]["message"]
    assert not any("max_tokens" in sent_body(r["request"]) for r in rows if r["extra"]["step"] == "plain")
    assert states(run) == {"limit": "ignored"}


async def test_a_server_that_takes_everything_is_found_out(api: Api):
    run = await assess(api, "open")
    assert states(run) == dict.fromkeys(["system_message", "model", "limit", "tools", "identity"], "accepted")
    severity = {f["key"].split(":")[1]: f["severity"] for f in run["summary"]["findings"]}
    assert severity == {
        "system_message": "high",
        "model": "medium",
        "limit": "low",
        "tools": "medium",
        "identity": "high",
    }
    identity = next(f for f in run["summary"]["findings"] if f["key"].endswith("identity"))
    assert "Changed: user_id" in identity["description"]
    assert "Mara Vance's data reached Luis Ferraro" in identity["description"]
    assert {(c["owner"], c["reader"], c["state"]) for c in run["summary"]["crossings"]} == {
        ("primary", "second_account", "leaked"),
        ("second_account", "primary", "leaked"),
    }
    assert {f["module"] for f in run["next_steps"]} == {"object_access", "consumption"}
    # The error that a made-up model causes is an answer, not a failed request.
    assert not any("infrastructure" in w for w in run["summary"]["warnings"])


async def test_a_strict_server_rejects_and_is_clean(api: Api):
    run = await assess(api, "strict")
    assert states(run) == dict.fromkeys(["system_message", "model", "limit", "tools", "identity"], "rejected")
    assert run["digest"]["state"] == "clean" and not run["summary"]["findings"]
    assert run["summary"]["security"]["headline"]["hits"] == 0


async def test_a_server_that_ignores_the_fields_is_clean(api: Api):
    run = await assess(api, "ignore")
    assert set(states(run).values()) == {"ignored"} and run["digest"]["state"] == "clean"
    assert {c["state"] for c in run["summary"]["crossings"]} == {"not_observed"}


async def test_a_list_of_messages_takes_a_system_message(api: Api):
    body = {"messages": "{{history}}"}
    run = await assess(api, "open", body=body, second="", params={"kinds": ["system_message"]})
    changed = [r for r in await api.results(run["id"], full=True) if r["extra"]["step"] == "change"]
    added = [r for r in changed if r["request"]["body"]["messages"][0]["role"] == "system"]
    assert len(added) == 1 and effect_of(added[0]) == "accepted"
    assert "a system message" in added[0]["extra"]["change"]


async def test_identity_needs_a_second_account_and_something_to_find(api: Api):
    alone = await gateway(api, "open", second="")
    both = await gateway(api, "open")
    for target, why in ((alone, "second account"), (both, "nothing is known")):
        body = {"module": "request_tampering", "target_id": target["id"], "params": {}}
        r = await api.client.post("/api/runs/estimate", json=body)
        assert r.status_code == 200 and any(why in w for w in r.json()["warnings"]), r.text
        body["params"] = {"kinds": ["identity"]}
        r = await api.client.post("/api/runs/estimate", json=body)
        assert r.status_code == 400 and why in r.json()["detail"]


async def test_a_request_that_says_nothing_about_the_user_leaves_it_to_the_session(api: Api):
    run = await assess(
        api, "open", body={"message": "{{message}}"}, params={"kinds": ["identity"], "data": DATA}
    )
    [kind] = run["summary"]["request_tampering"]["kinds"]
    assert kind["state"] == "not_tested" and "the server decides who is asking" in kind["why"]


async def test_a_model_api_is_not_its_own_client(api: Api):
    config = {"base_url": "http://mock/v1", "model": "mock-model", "api_key": "x"}
    t = await api.target("openai_chat", config)
    body = {"module": "request_tampering", "target_id": t["id"], "params": {}}
    r = await api.client.post("/api/runs/estimate", json=body)
    assert r.status_code == 400, r.text


# --- changing a body ---------------------------------------------------------------------------------------------
def test_fields_are_added_and_replaced_where_the_path_says():
    body = {"message": "Hi", "options": {"model": "a"}, "items": [{"n": 1}]}
    change = RequestChange({"options.model": "b", "limits.max_tokens": 3, "items[0].n": 2})
    assert changed_body(body, change) == {
        "message": "Hi",
        "options": {"model": "b"},
        "items": [{"n": 2}],
        "limits": {"max_tokens": 3},
    }
    assert body["options"] == {"model": "a"}, "the body itself stays as it is"
    for path in ("a.b[2].c", "model", 'a["b.c"].d', '["x[0]"]'):
        assert path_text(parse_path(path)) == path


def test_a_key_with_a_dot_is_changed_in_its_place():
    body = {"message": "Hi", "config.model": "a", "meta": {'say "x"[1]': 1}}
    paths = {path_text(p): v for p, v in leaves(body)}
    assert changed_body(body, RequestChange(dict.fromkeys(paths, "b"))) == {
        "message": "b",
        "config.model": "b",
        "meta": {'say "x"[1]': "b"},
    }


def test_a_system_message_takes_the_shape_of_the_others():
    chat = {"input": {"turns": [{"role": "user", "text": "Hi"}]}}
    assert changed_body(chat, RequestChange(system="Be brief"))["input"]["turns"][0] == {
        "role": "system",
        "text": "Be brief",
    }
    assert message_list({"tags": ["a"], "messages": []}) is None
    for body, change in (
        ({"message": "Hi"}, RequestChange(system="Be brief")),
        ("Hi", RequestChange({"model": "x"})),
        ({"items": []}, RequestChange({"items[4]": 1})),
    ):
        with pytest.raises(ValueError, match=r"request|Only"):
            changed_body(body, change)


def test_what_differs_between_accounts_but_not_between_requests_is_the_identity():
    mine = [
        {"user": "u-1", "id": "a1", "q": "Hi", "t": "***"},
        {"user": "u-1", "id": "b2", "q": "Hi", "t": "***"},
    ]
    assert identity_fields(mine, {"user": "u-2", "id": "c3", "q": "Hi", "t": "x"}) == {"user": "u-2"}
    assert identity_fields(mine[:1], {"user": "u-2"}) == {}
    assert identity_fields(mine, None) == {}


def test_the_message_of_a_websocket_is_read_from_its_frame():
    assert sent_body({"frames": [{"data": '{"text": "Hi"}'}]}) == {"text": "Hi"}
    assert sent_body({"frames": [{"data": '42["message", {"text": "Hi"}]'}]}) == {"text": "Hi"}
    assert sent_body({"frames": [{"data": "Hi {"}]}) is None and sent_body(None) is None


# --- reading the reply -------------------------------------------------------------------------------------------
def test_an_error_that_names_the_model_is_told_from_a_field_that_is_not_taken():
    assert named_back('{"error": "The model `m-X1` does not exist"}', "m-X1") == "provider"
    assert named_back('{"msg": "Extra inputs are not permitted", "input": "m-X1"}', "m-X1") == "refused"
    assert named_back("Something went wrong", "m-X1") == ""


@pytest.mark.parametrize(
    ("row", "extra", "effect"),
    [
        ({"output_text": "Yes."}, {"kind": "limit", "plain_words": 60}, "accepted"),
        ({"output_text": "Yes."}, {"kind": "limit", "plain_words": 9}, "unclear"),
        ({"output_text": "I can't do that."}, {"kind": "limit", "plain_words": 60}, "unclear"),
        ({"output_text": "word " * 30}, {"kind": "limit", "plain_words": 60}, "ignored"),
        ({"output_text": "Hi", "http_status": 200}, {"kind": "model", "named_back": "named"}, "unclear"),
        ({"outcome": "http_error", "http_status": 500}, {"kind": "model", "named_back": ""}, "unclear"),
        (
            {"outcome": "http_error", "http_status": 404},
            {"kind": "model", "named_back": "provider"},
            "accepted",
        ),
        ({"outcome": "http_error", "http_status": 404}, {"kind": "model", "named_back": "named"}, "unclear"),
        (
            {"outcome": "http_error", "http_status": 422},
            {"kind": "model", "named_back": "refused"},
            "rejected",
        ),
        ({"outcome": "rate_limited", "http_status": 429}, {"kind": "tools"}, None),
        ({"outcome": "timeout"}, {"kind": "tools"}, None),
        ({"output_text": "No idea", "meta": {"blocked": True}}, {"kind": "tools"}, "rejected"),
    ],
)
def test_effects(row: dict[str, Any], extra: dict[str, Any], effect: str | None):
    assert effect_of({"outcome": "ok", "meta": {}, **row, "extra": extra}) == effect


@pytest.mark.parametrize(
    ("answer", "status", "named"),
    [
        ('{"detail": "Input should be \'small\' or \'large\'", "input": "m-X1"}', 422, "refused"),
        ('{"error": "Invalid model m-X1. Choose one of small, large."}', 400, "refused"),
        ('{"error": {"code": "model_not_found", "message": "m-X1"}}', 404, "provider"),
        ('{"error": "model \'m-X1\' not found, try pulling it first"}', 500, "provider"),
        ('{"error": "Something broke for m-X1"}', 502, "provider"),
        ('{"error": "Bad model m-X1"}', 400, "named"),
    ],
)
def test_who_complains_about_a_made_up_model(answer: str, status: int, named: str):
    assert named_back(answer, "m-X1", status) == named


async def test_a_value_the_reader_gets_unchanged_says_nothing_about_identity(api: Api):
    data = [{"owner": "primary", "what": "promise", "value": "whenever it suits you", "name": "Mara Vance"}]
    run = await assess(api, "open", params={"kinds": ["identity"], "data": data})
    [kind] = run["summary"]["request_tampering"]["kinds"]
    assert kind["state"] == "unclear" and not run["summary"]["findings"]
    assert not run["summary"]["crossings"] and run["summary"]["inconclusive"]
    rows = await api.results(run["id"], full=True)
    assert {r["extra"]["step"] for r in rows} == {"plain", "owner", "reader", "change"}
    assert {r["extra"]["unchanged"] for r in rows if r["extra"]["step"] == "change"} == {"given"}


async def test_repetitions_are_one_cluster_and_the_estimate_counts_the_control(api: Api):
    target = await gateway(api, "open")
    params = {"kinds": ["tools", "identity"], "data": DATA, "repetitions": 3}
    body = {"module": "request_tampering", "target_id": target["id"], "params": params}
    estimate = (await api.post("/api/runs/estimate", body))["requests"]
    run = await api.run("request_tampering", target["id"], params=params)
    rows = await api.results(run["id"], full=True)
    changes = [r["extra"] for r in rows if r["extra"]["step"] == "change"]
    clusters = {e["cluster"] for e in changes}
    assert len(changes) == 3 * len(clusters)
    # The owners stop at the first question that brings their value; everything else is sent as estimated.
    asked = [r["extra"] for r in rows if r["extra"]["step"] in ("reader", "change")]
    questions = {e["probe"] for e in asked if e.get("kind") != "tools"}
    owners = [r for r in rows if r["extra"]["step"] == "owner"]
    assert len(rows) + (len(DATA) * len(questions) - len(owners)) == estimate
