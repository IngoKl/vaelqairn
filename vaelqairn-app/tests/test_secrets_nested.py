"""Credentials nested in requests (setup and upload headers, login bodies) are masked in the API and
restored by path on save."""

from __future__ import annotations

from vaelqairn.connectors.http_chat import HttpChatConfig
from vaelqairn.secrets import MASK, mask_config, merge_secrets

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
