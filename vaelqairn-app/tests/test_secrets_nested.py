"""Credentials nested in requests (setup and upload headers, login bodies) are masked in the API and
restored by path on save."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from vaelqairn.connectors.http_chat import HttpChatConfig
from vaelqairn.connectors.openai_chat import OpenAIChatConfig
from vaelqairn.connectors.ws_chat import WsChatConfig
from vaelqairn.models import Target
from vaelqairn.secrets import (
    MASK,
    REDACTED,
    MaskedSecretError,
    blank_nested,
    connector_secrets,
    env_secret_values,
    mask_config,
    mask_nested,
    merge_secrets,
    nested_secret_values,
    redact_nested,
    restore_masked,
    scrub,
    scrub_list,
)

from .conftest import Api

STORED = {
    "url": "http://bot/chat",
    "headers": {"Accept": "application/json"},
    "secret_headers": {"X-Api-Key": "top-secret"},
    "setup_requests": [
        {
            "url": "http://bot/login",
            "method": "POST",
            "headers": {"Authorization": "Bearer setup-token", "Accept": "application/json"},
            "body": {"username": "alex", "password": "hunter22"},
        }
    ],
    "upload": {
        "url": "http://bot/documents",
        "headers": {"X-Upload-Token": "upload-token", "X-Trace": "on"},
    },
}


def test_mask_config_masks_nested_credentials_and_keeps_the_rest():
    out = mask_config(STORED, HttpChatConfig)
    assert out["secret_headers"] == {"X-Api-Key": MASK}
    setup = out["setup_requests"][0]
    assert setup["headers"] == {"Authorization": MASK, "Accept": "application/json"}
    assert setup["body"] == {"username": "alex", "password": MASK}
    assert out["upload"]["headers"] == {"X-Upload-Token": MASK, "X-Trace": "on"}
    assert out["headers"] == {"Accept": "application/json"}
    assert STORED["setup_requests"][0]["body"]["password"] == "hunter22"  # input not mutated


def test_merge_secrets_restores_masked_nested_values_by_path():
    edited = mask_config(STORED, HttpChatConfig)
    edited["upload"]["headers"]["X-Trace"] = "off"  # an unrelated edit
    merged = merge_secrets(edited, STORED, HttpChatConfig)
    assert merged["secret_headers"] == {"X-Api-Key": "top-secret"}
    assert merged["setup_requests"][0]["headers"]["Authorization"] == "Bearer setup-token"
    assert merged["setup_requests"][0]["body"]["password"] == "hunter22"
    assert merged["upload"]["headers"] == {"X-Upload-Token": "upload-token", "X-Trace": "off"}


def test_merge_secrets_does_not_hand_secrets_to_a_changed_request():
    edited = mask_config(STORED, HttpChatConfig)
    edited["setup_requests"][0]["url"] = "http://attacker/login"
    with pytest.raises(MaskedSecretError) as refused:  # refused, not saved with an empty password
        merge_secrets(edited, STORED, HttpChatConfig)
    assert refused.value.path == ("setup_requests", 0, "headers", "Authorization")
    edited["setup_requests"][0] |= {"headers": {}, "body": {"username": "alex", "password": "typed-again"}}
    merged = merge_secrets(edited, STORED, HttpChatConfig)
    assert merged["setup_requests"][0]["body"]["password"] == "typed-again"


def test_env_references_and_placeholders_stay_visible():
    config = {
        "url": "http://bot/chat",
        "setup_requests": [
            {
                "url": "http://bot/login",
                "headers": {"Authorization": "${ENV:BOT_TOKEN}"},
                "body": {"password": "{{password}}"},
            }
        ],
    }
    out = mask_config(config, HttpChatConfig)
    assert out["setup_requests"][0]["headers"]["Authorization"] == "${ENV:BOT_TOKEN}"
    assert out["setup_requests"][0]["body"]["password"] == "{{password}}"


def test_each_kind_of_credential_header_is_masked():
    names = ["X-Signature", "X-Session-Id", "X-Credential", "Proxy-Authorization", "X-Password"]
    masked = mask_nested({"headers": dict.fromkeys(names, "literal-value")})
    assert masked == {"headers": dict.fromkeys(names, MASK)}


def test_env_values_are_scrubbed_for_every_secret_looking_name(monkeypatch: pytest.MonkeyPatch):
    hints = ["KEY", "TOKEN", "SECRET", "PASS", "PWD", "AUTH", "CREDENTIAL", "COOKIE", "SESSION"]
    for hint in hints:
        monkeypatch.setenv(f"VQ_{hint}_X", f"value-of-{hint.lower()}")
    found = env_secret_values({"body": " ".join(f"${{ENV:VQ_{h}_X}}" for h in hints)})
    assert found == {f"value-of-{h.lower()}" for h in hints}


def test_a_request_whose_method_changed_gets_no_stored_secret():
    old = {
        "setup_requests": [
            {"url": "http://a.example/login", "method": "POST", "headers": {"X-Token": "s3cret-value"}}
        ]
    }
    new = {
        "setup_requests": [{"url": "http://a.example/login", "method": "GET", "headers": {"X-Token": MASK}}]
    }
    with pytest.raises(
        MaskedSecretError, match=r"setup_requests\[0\]\.headers\.X-Token: .*Enter the value again"
    ):
        restore_masked(new, old)


def test_scrubbing_covers_url_encoded_forms_and_a_secret_inside_another(monkeypatch: pytest.MonkeyPatch):
    secrets = scrub_list(["pa ss/word", "abc123", "abc123-extended"])
    assert scrub(("pa%20ss%2Fword", "pa+ss%2Fword"), secrets) == [REDACTED, REDACTED]
    assert scrub("abc123-extended", secrets) == REDACTED  # longest first: no tail is left behind
    found = scrub_list(nested_secret_values("https://a.example/?key=abc%2Fdef123"))
    assert scrub("abc/def123", found) == REDACTED  # the server echoes it decoded


@pytest.mark.parametrize(
    "key", ["body", "init_frames", "pong_template", "sio_auth", "form_fields", "send_template"]
)
def test_credentials_in_every_kind_of_request_body_are_redacted(key: str):
    assert redact_nested({key: {"password": "literal-value"}}) == {key: {"password": REDACTED}}
    assert blank_nested({key: {"password": "literal-value"}}) == {key: {"password": ""}}


def test_env_references_stay_visible_in_masked_secret_fields_and_are_scrubbed_from_lists(
    monkeypatch: pytest.MonkeyPatch,
):
    assert mask_config({"api_key": "${ENV:VQ_KEY_X}"}, OpenAIChatConfig)["api_key"] == "${ENV:VQ_KEY_X}"
    monkeypatch.setenv("VQ_KEY_X", "value-in-a-list")
    assert env_secret_values({"frames": [{"auth": "${ENV:VQ_KEY_X}"}]}) == {"value-in-a-list"}


def test_each_value_of_a_secret_mapping_is_scrubbed():
    config = OpenAIChatConfig(
        base_url="http://a.example/v1", model="m", secret_headers={"X-Extra": "mapped-value"}
    )
    assert "mapped-value" in connector_secrets(SimpleNamespace(config=config))


# --- masked values in lists: kept with their entry, not with its index --------------------------------
FRAMES = {
    "url": "ws://bot/ws",
    "init_frames": [
        {"type": "hello", "token": "token-of-hello"},
        {"type": "locale", "value": "en"},
        {"type": "auth", "token": "token-of-auth"},
    ],
}


def _frames(edit) -> list:
    """The stored init frames after the editor sent back ``edit(what the API showed)``."""
    shown = mask_config(FRAMES, WsChatConfig)
    assert [f.get("token") for f in shown["init_frames"]] == [MASK, None, MASK]
    return merge_secrets({**shown, "init_frames": edit(shown["init_frames"])}, FRAMES, WsChatConfig)[
        "init_frames"
    ]


def test_a_masked_value_in_a_list_stays_with_its_entry_when_entries_are_removed_added_or_moved():
    hello, locale, auth = FRAMES["init_frames"]
    assert _frames(lambda f: f) == [hello, locale, auth]
    assert _frames(lambda f: f[1:]) == [locale, auth]  # the first removed: auth must not get hello's token
    assert _frames(lambda f: f[2:]) == [auth]
    assert _frames(lambda f: [f[0], f[2]]) == [hello, auth]  # a plain entry before a secret one removed
    assert _frames(lambda f: [{"type": "new"}, *f]) == [{"type": "new"}, hello, locale, auth]  # one added
    assert _frames(lambda f: [f[2], f[1], f[0]]) == [auth, locale, hello]  # moved


def test_an_edited_list_entry_keeps_its_secret_only_when_its_place_says_which_it_is():
    hello, locale, _ = FRAMES["init_frames"]
    # A field beside the secret changed, nothing else: the entry at that place.
    renamed = {"type": "authenticate", "token": MASK}
    assert _frames(lambda f: [f[0], f[1], renamed]) == [hello, locale, {**renamed, "token": "token-of-auth"}]
    # Edited and another entry removed in the same save: its old place is unknown, so it is refused
    # (index 1 was the plain locale frame, index 0 belongs to hello).
    with pytest.raises(MaskedSecretError) as refused:
        _frames(lambda f: [f[0], renamed])
    assert refused.value.path == ("init_frames", 1, "token")
    with pytest.raises(MaskedSecretError):
        _frames(lambda f: [renamed, f[1], f[0]])  # the stored entry at its place was sent back elsewhere
    # A new value typed over the mask is taken as it is, and a mask in a new entry is refused.
    typed = {"type": "auth", "token": "typed-now"}
    assert _frames(lambda f: [typed]) == [typed]
    with pytest.raises(MaskedSecretError):
        _frames(lambda f: [*f, {"type": "extra", "token": MASK}])


def test_stored_entries_that_look_alike_are_only_told_apart_while_all_are_there():
    def login(user: str, password: str) -> dict:
        return {"method": "POST", "url": "http://bot/login", "body": {"user": user, "password": password}}

    def saved(old: list, edit) -> list:
        stored = {"url": "http://bot/chat", "setup_requests": old}
        shown = mask_config(stored, HttpChatConfig)
        edited = {**shown, "setup_requests": edit(shown["setup_requests"])}
        return merge_secrets(edited, stored, HttpChatConfig)["setup_requests"]

    two = [login("a", "pw-a"), login("b", "pw-b")]
    assert saved(two, lambda r: r[1:]) == [two[1]]  # user b keeps b's password
    assert saved(two, lambda r: [r[1], r[0]]) == [two[1], two[0]]
    twins = [login("a", "pw-one"), login("a", "pw-two")]
    assert saved(twins, lambda r: r) == twins
    with pytest.raises(MaskedSecretError):  # which of the two was removed cannot be told
        saved(twins, lambda r: r[1:])
    same = [login("a", "pw-a"), login("a", "pw-a")]
    assert saved(same, lambda r: r[1:]) == [same[0]]


def test_a_masked_url_in_a_list_is_restored_from_the_entry_it_was_shown_for():
    old = {"urls": ["http://a.test/x?key=first-key", "http://b.test/x?key=second-key"]}
    shown = mask_nested(old)
    assert restore_masked({"urls": shown["urls"][1:]}, old) == {"urls": [old["urls"][1]]}
    with pytest.raises(MaskedSecretError) as refused:
        restore_masked({"urls": ["http://c.test/x?key=" + MASK]}, old)
    assert refused.value.path == ("urls", 0)


def test_a_mask_with_nothing_stored_at_all_still_becomes_empty():
    # A new surface or another connector: there is no stored list an entry could have belonged to.
    new = {"auth_token": MASK, "init_frames": [{"type": "auth", "token": MASK}]}
    assert merge_secrets(new, {}, WsChatConfig) == {
        "auth_token": "",
        "init_frames": [{"type": "auth", "token": ""}],
    }


async def test_saving_a_target_keeps_list_secrets_with_their_entries_and_refuses_a_lost_one(api: Api):
    created = await api.target("ws_chat", {**FRAMES, "url": "ws://mock/ws/chat"})
    shown = created["config"]["init_frames"]
    assert [f.get("token") for f in shown] == [MASK, None, MASK]

    async def save(frames: list) -> tuple[int, object]:
        body = {
            "name": "frames",
            "connector_type": "ws_chat",
            "config": {**created["config"], "init_frames": frames},
        }
        r = await api.client.put(f"/api/targets/{created['id']}", json=body)
        async with api.app.state.vq.db.session() as s:
            row = await s.get(Target, created["id"])
        assert row is not None
        return r.status_code, r.json().get("detail") if r.status_code != 200 else row.config["init_frames"]

    assert await save(shown[1:]) == (200, FRAMES["init_frames"][1:])
    # The first frame is gone now; a pasted copy of it has nothing to restore: refused, naming the field.
    status, detail = await save([shown[0], *shown[1:]])
    assert status == 422 and isinstance(detail, list)
    assert detail[0]["loc"] == ["init_frames", 0, "token"] and "Enter the value again" in detail[0]["msg"]
    assert await save(shown[1:]) == (200, FRAMES["init_frames"][1:])  # nothing was blanked meanwhile


def test_a_query_parameter_is_a_credential_by_the_rule_for_urls():
    """``?key=`` is hidden in the address, so the same parameter in Query is as well; not in a body."""
    config = {
        "query": {"key": "AIza-query-secret", "sig": "${ENV:SIG}", "q": "{{message}}", "sort_key": "name"},
        "setup_requests": [{"url": "http://bot/x", "query": {"auth": "setup-secret"}}],
        "body_template": {"query": {"key": "plain-value"}},
    }
    shown = mask_config(config, HttpChatConfig)
    assert shown["query"] == {**config["query"], "key": MASK}
    assert shown["setup_requests"][0]["query"] == {"auth": MASK}
    assert shown["body_template"] == config["body_template"]
    assert merge_secrets(shown, config, HttpChatConfig) == config
    assert redact_nested(config)["query"]["key"] == REDACTED
    assert sorted(nested_secret_values(config)) == ["AIza-query-secret", "setup-secret"]
