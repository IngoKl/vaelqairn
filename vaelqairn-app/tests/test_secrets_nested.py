"""Credentials nested in requests (setup and upload headers, login bodies) are masked in the API and
restored by path on save."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from vaelqairn.connectors.http_chat import HttpChatConfig
from vaelqairn.connectors.openai_chat import OpenAIChatConfig
from vaelqairn.secrets import (
    MASK,
    REDACTED,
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
    merged = merge_secrets(edited, STORED, HttpChatConfig)
    assert merged["setup_requests"][0]["headers"]["Authorization"] == ""
    assert merged["setup_requests"][0]["body"]["password"] == ""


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
    assert restore_masked(new, old)["setup_requests"][0]["headers"]["X-Token"] == ""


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
