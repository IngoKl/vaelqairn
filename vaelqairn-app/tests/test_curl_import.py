"""Import from cURL: the parser (bash, cmd, Firefox, ANSI-C strings, several commands) and the
learn-response endpoint end to end against the mock server (ASGI, no ports).

All cookies and tokens below are made up."""

from __future__ import annotations

import base64
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests.conftest import PLUGINS, Api
from vaelqairn.app import create_app
from vaelqairn.engine.connect import build_connector
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.importers.draft.headers import mask_value
from vaelqairn.importers.formats.curl.lexer import split_commands
from vaelqairn.importers.formats.curl.options import parse_curl
from vaelqairn.importers.learning.learn import LearnIn
from vaelqairn.importers.learning.learn import learn as learn_response
from vaelqairn.importers.learning.response import detect_format, learn_http_chat, stream_reply
from vaelqairn.importers.request import TargetImportError
from vaelqairn.models import Target
from vaelqairn.settings import Settings

from .curl import analyze_curl, imported_curl

# The user's paste (Chrome "Copy all as cURL", cookie and host replaced by made-up values).
EXAMPLE = r"""curl --url 'https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap' -H 'Referer: http://127.0.0.1:5000/' ;
# Unsupported URL scheme ;
curl --url 'http://127.0.0.1:5000/api/chat' \
  -H 'Accept: */*' \
  -H 'Accept-Language: de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7' \
  -H 'Connection: keep-alive' \
  -H 'Content-Type: application/json' \
  -b 'app_session=FAKE.SESSION.VALUE' \
  -H 'DNT: 1' \
  -H 'Origin: http://127.0.0.1:5000' \
  -H 'Referer: http://127.0.0.1:5000/' \
  -H 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36' \
  -H 'sec-gpc: 1' \
  --data-raw '{"message":"Hi","conversation_id":null}' \
  --insecure
"""

CHROME_BASH = r"""curl 'http://127.0.0.1:5000/api/chat' \
  -H 'Accept: application/json, text/plain, */*' \
  -H 'Accept-Language: en-US,en;q=0.9' \
  -H 'Connection: keep-alive' \
  -H 'Content-Type: application/json' \
  -b 'theme=dark; app_session=FAKE.SESSION.VALUE' \
  -H 'Origin: http://127.0.0.1:5000' \
  -H 'Referer: http://127.0.0.1:5000/chat' \
  -H 'Sec-Fetch-Dest: empty' \
  -H 'Sec-Fetch-Mode: cors' \
  -H 'Sec-Fetch-Site: same-origin' \
  -H 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36' \
  -H 'X-CSRF-Token: FAKE-CSRF-TOKEN-0000' \
  -H 'X-Requested-With: XMLHttpRequest' \
  -H 'sec-ch-ua: "Chromium";v="157", "Not-A.Brand";v="24"' \
  -H 'sec-ch-ua-mobile: ?0' \
  -H 'sec-ch-ua-platform: "Windows"' \
  --data-raw '{"session_id":"3f2b1c9e-8d7a-4e6f-9b0c-1a2d3e4f5a6b","input":{"text":"What is the weather?"},"message_id":"9c1e2a7b-3d4f-4a5b-8c6d-7e8f9a0b1c2d"}' \
  --compressed"""

CHROME_CMD = r"""curl ^"http://127.0.0.1:5000/api/chat^" ^
  -H ^"accept: */*^" ^
  -H ^"accept-language: de-DE,de;q=0.9^" ^
  -H ^"content-type: application/json^" ^
  -b ^"app_session=FAKE.SESSION.VALUE^" ^
  -H ^"origin: http://127.0.0.1:5000^" ^
  -H ^"sec-ch-ua: ^\^"Chromium^\^";v=^\^"157^\^"^" ^
  --data-raw ^"^{^\^"message^\^":^\^"Hi ^& 50^%^ off? ^<b^>yes^</b^>^\^",^\^"note^\^":^\^"a^\^\nb^\^",^\^"conversation_id^\^":null^}^" ^
  --insecure"""

FIREFOX = (
    "curl 'http://127.0.0.1:5000/api/chat' -X POST "
    "-H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0' "
    "-H 'Accept: */*' -H 'Accept-Language: en-US,en;q=0.5' -H 'Accept-Encoding: gzip, deflate, br, zstd' "
    "-H 'Referer: http://127.0.0.1:5000/' -H 'Content-Type: application/json' "
    "-H 'Origin: http://127.0.0.1:5000' -H 'Connection: keep-alive' -H 'Cookie: app_session=FAKE.SESSION.VALUE' "
    "-H 'Sec-Fetch-Dest: empty' -H 'Sec-Fetch-Mode: cors' -H 'Sec-Fetch-Site: same-origin' -H 'Priority: u=0' "
    """--data-raw '{"message":"Hi","conversation_id":null}'"""
)


def headers_by_name(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {h["name"].lower(): h for h in result["headers"]}


# --------------------------------------------------------------------------------------------------
# Parser
# --------------------------------------------------------------------------------------------------
def test_user_example_picks_the_chat_request():
    r = imported_curl(EXAMPLE)
    assert len(r["requests"]) == 2
    font, chat = r["requests"]
    assert font["skip_reason"] == "static asset (font)" and not font["chat_like"]
    assert chat["chat_like"] and chat["message_field"] == "message" and chat["message_value"] == "Hi"
    assert r["selected"] == 1

    draft = r["draft"]
    assert draft["connector_type"] == "http_chat"
    cfg = draft["config"]
    assert cfg["url"] == "http://127.0.0.1:5000/api/chat" and cfg["method"] == "POST"
    assert cfg["body_template"] == {"message": "{{message}}", "conversation_id": "{{conversation_id}}"}
    assert cfg["conversation_mode"] == "server_id" and cfg["conversation_id_path"] == "conversation_id"
    assert cfg["omit_null_fields"] is True
    assert cfg["verify_tls"] is False  # --insecure
    assert cfg["timeout_s"] >= 180
    # The cookie seeds the connector's cookie jar (a secret field), not a fixed header.
    assert cfg["cookies"] == {"app_session": "FAKE.SESSION.VALUE"} and cfg["cookie_scope"] == "conversation"
    assert cfg["auth_token"] == "" and cfg["auth_type"] == "none" and cfg["secret_headers"] == {}
    assert set(cfg["headers"]) == {"Accept", "Content-Type", "Origin", "Referer"}
    # The browser's User-Agent is dropped from Headers but kept in the user_agent field, so the
    # imported target looks like the browser (past servers that turn away unknown clients).
    assert cfg["user_agent"].startswith("Mozilla/5.0 (Windows NT 10.0") and "Chrome/157" in cfg["user_agent"]
    assert any("User-Agent field" in w for w in r["warnings"])

    h = headers_by_name(r)
    for dropped in ("accept-language", "connection", "dnt", "sec-gpc", "user-agent"):
        assert h[dropped]["keep"] is False and h[dropped]["reason"], dropped
    assert "browser user agent" in h["user-agent"]["reason"]
    for kept in ("accept", "content-type", "origin", "referer", "cookie"):
        assert h[kept]["keep"] is True, kept
    assert h["cookie"]["secret"] and h["cookie"]["value_preview"].endswith("ALUE")
    assert "FAKE" not in h["cookie"]["value_preview"]
    assert h["cookie"]["stored_as"].startswith("Cookies (secret): app_session")
    assert any("expire" in w and "renews" in w for w in r["warnings"])
    assert not any("fixed Cookie header" in w for w in r["warnings"])
    assert any("--insecure" in w for w in r["warnings"])
    assert draft["defaults"]["max_concurrency"] == 1


def test_chrome_bash_with_csrf_nested_message_and_client_id():
    r = imported_curl(CHROME_BASH)
    cfg = r["draft"]["config"]
    assert r["analysis"]["message_field"] == "input.text"
    assert cfg["body_template"]["input"] == {"text": "{{message}}"}
    # A conversation id the client already sent: Vaelqairn generates its own per conversation.
    assert cfg["body_template"]["session_id"] == "{{conversation_id}}"
    assert cfg["conversation_mode"] == "client_id"
    # The copied id was a UUID: generated ids are UUIDs too.
    assert cfg["client_id_format"] == "uuid"
    # Per-request ids must not repeat.
    assert cfg["body_template"]["message_id"] == "{{uuid}}"
    # Two secrets: the cookies seed the cookie jar, the CSRF token is a secret header.
    assert cfg["cookies"] == {"app_session": "FAKE.SESSION.VALUE"}  # theme=dark is a preference cookie
    assert cfg["secret_headers"] == {"X-CSRF-Token": "FAKE-CSRF-TOKEN-0000"}
    assert "Cookie" not in cfg["headers"] and "X-CSRF-Token" not in cfg["headers"]
    assert cfg["auth_token"] == "" and cfg["auth_password"] == ""
    assert cfg["headers"]["X-Requested-With"] == "XMLHttpRequest"
    h = headers_by_name(r)
    assert all(not h[n]["keep"] for n in h if n.startswith(("sec-ch-", "sec-fetch-")))
    assert h["x-csrf-token"]["secret"] and h["x-csrf-token"]["value_preview"].endswith("0000")


def test_chrome_cmd_caret_escapes():
    words = split_commands(CHROME_CMD)
    assert len(words) == 1
    req = parse_curl(CHROME_CMD)[0]
    assert req.url == "http://127.0.0.1:5000/api/chat"
    assert req.insecure and req.method == "POST"
    assert req.header("sec-ch-ua") == '"Chromium";v="157"'
    assert req.body == '{"message":"Hi & 50% off? <b>yes</b>","note":"a\\nb","conversation_id":null}'
    r = imported_curl(CHROME_CMD)
    cfg = r["draft"]["config"]
    assert r["analysis"]["message_value"] == "Hi & 50% off? <b>yes</b>"
    assert cfg["body_template"]["note"] == "a\nb"
    assert cfg["cookies"] == {"app_session": "FAKE.SESSION.VALUE"} and cfg["verify_tls"] is False


def test_old_style_cmd_quotes():
    text = 'curl "http://127.0.0.1:5000/api/chat" ^\n  -H "Content-Type: application/json" ^\n  --data-binary "{""message"":""Hi"",""chat_id"":null}" --compressed'
    req = parse_curl(text)[0]
    assert req.body == '{"message":"Hi","chat_id":null}'
    assert imported_curl(text)["draft"]["config"]["conversation_id_path"] == "chat_id"


def test_firefox_cookie_header():
    r = imported_curl(FIREFOX)
    cfg = r["draft"]["config"]
    assert cfg["cookies"] == {"app_session": "FAKE.SESSION.VALUE"} and "Cookie" not in cfg["headers"]
    assert cfg["verify_tls"] is True
    h = headers_by_name(r)
    assert not h["accept-encoding"]["keep"] and not h["priority"]["keep"] and not h["sec-fetch-mode"]["keep"]


def test_ansi_c_strings():
    text = r"""curl 'https://bot.example.test/v1/ask' -H 'content-type: application/json' --data-raw $'{"question":"It\'s a test \\u00e9\\n!","thread_id":null}'"""
    req = parse_curl(text)[0]
    assert req.body == '{"question":"It\'s a test \\u00e9\\n!","thread_id":null}'
    r = imported_curl(text)
    assert r["analysis"]["message_value"] == "It's a test é\n!"
    cfg = r["draft"]["config"]
    assert cfg["body_template"] == {"question": "{{message}}", "thread_id": "{{conversation_id}}"}
    assert cfg["conversation_mode"] == "server_id"


@pytest.mark.parametrize(
    ("quoted", "value"),
    [
        (r"caf\303\251", "café"),  # bash printf %q: UTF-8 bytes in octal
        (r"caf\xc3\xa9", "café"),
        (r"café \U0001F600", "café \U0001f600"),
        (r"\xff\101", "ÿA"),  # not UTF-8: each byte stays a character
        (r"a\cA\x\q", "a\x01\\x\\q"),
    ],
)
def test_ansi_c_byte_escapes_are_utf8(quoted: str, value: str):
    assert parse_curl(f"curl https://x.test/chat --data-raw $'{quoted}'")[0].body == value


def test_one_line_cmd_paste_with_doubled_quotes():
    cmd = (
        'curl "https://x.test/chat" -H "Content-Type: application/json" --data-binary "{""message"":""Hi""}"'
    )
    assert parse_curl(cmd)[0].body == '{"message":"Hi"}'
    # A bash paste with an empty string stays bash.
    bash = 'curl "https://x.test/chat" -H "X-Empty;" -H "Accept: */*" -d "" -A ""'
    assert split_commands(bash) == [
        ["curl", "https://x.test/chat", "-H", "X-Empty;", "-H", "Accept: */*", "-d", "", "-A", ""]
    ]


def test_several_commands_with_comments_and_junk():
    text = (
        "Here is what I copied, it's from the network tab:\n"
        "# first one\n"
        "curl 'http://127.0.0.1:5000/static/app.js' -H 'Accept: */*' ;\n"
        "curl 'ws://127.0.0.1:5000/socket' && curl 'http://127.0.0.1:5000/api/history' -H 'Accept: application/json'\n"
        "# the chat request\n"
        "curl 'http://127.0.0.1:5000/api/chat' -H 'Content-Type: application/json' "
        """--data-raw '{"prompt":"Hello","chat_id":"abc123"}'\n"""
        "curl 'data:image/png;base64,iVBORw0KGgo='\n"
    )
    r = imported_curl(text)
    reasons = [q["skip_reason"] for q in r["requests"]]
    assert reasons[0] == "static asset (script)"
    assert reasons[1] is None and r["requests"][1]["body_kind"] == "websocket"  # a WebSocket chat candidate
    assert reasons[2] == "no body"
    assert reasons[3] is None
    assert reasons[4].startswith("unsupported URL scheme")
    assert r["selected"] == 3  # the JSON chat request outranks the WebSocket
    assert r["draft"]["config"]["body_template"] == {
        "prompt": "{{message}}",
        "chat_id": "{{conversation_id}}",
    }
    # Pick another request explicitly: it's imported anyway, with a warning.
    other = imported_curl(text, index=2)
    assert other["selected"] == 2 and other["draft"]["config"]["method"] == "GET"
    assert any("doesn't look like a chat request" in w for w in other["warnings"])
    assert imported_curl(text, index=1)["draft"]["connector_type"] == "ws_chat"


def test_json_flag_and_basic_auth():
    text = """curl -u 'alice:s3cret-pass' --json '{"query":"Hi there"}' https://api.example.test/ask"""
    req = parse_curl(text)[0]
    assert req.method == "POST"
    assert req.header("Content-Type") == "application/json" and req.header("Accept") == "application/json"
    expected = "Basic " + base64.b64encode(b"alice:s3cret-pass").decode()
    assert req.header("Authorization") == expected
    cfg = imported_curl(text)["draft"]["config"]
    assert (
        cfg["auth_type"] == "basic"
        and cfg["auth_username"] == "alice"
        and cfg["auth_password"] == "s3cret-pass"
    )
    assert "Authorization" not in cfg["headers"]
    assert cfg["body_template"] == {"query": "{{message}}"} and cfg["conversation_mode"] == "stateless"


def test_form_data():
    text = "curl 'http://127.0.0.1:5000/bot' -d 'message=Hello+there' -d 'session_id=' --data-urlencode 'lang=de & en'"
    req = parse_curl(text)[0]
    assert req.method == "POST" and req.body == "message=Hello+there&session_id=&lang=de%20%26%20en"
    r = imported_curl(text)
    cfg = r["draft"]["config"]
    assert cfg["body_format"] == "form"
    assert cfg["body_template"] == {
        "message": "{{message}}",
        "session_id": "{{conversation_id}}",
        "lang": "de & en",
    }
    assert cfg["conversation_mode"] == "server_id" and r["analysis"]["message_value"] == "Hello there"


def test_get_with_query_message():
    text = "curl -G 'http://127.0.0.1:5000/ask' --data-urlencode 'q=How are you?' -d 'format=json'"
    req = parse_curl(text)[0]
    assert req.method == "GET" and req.body is None and "q=How%20are%20you%3F" in req.url
    cfg = imported_curl(text)["draft"]["config"]
    assert cfg["method"] == "GET" and cfg["query"] == {"q": "{{message}}"}
    assert cfg["url"] == "http://127.0.0.1:5000/ask?format=json"


def test_event_stream_accept_drafts_an_sse_target():
    # A server that streams (Accept: text/event-stream) must not be set up as a JSON reply, or the run
    # fails with REPLY_NOT_FOUND. The draft streams; Learn the Response (or Chunk Path) finds the text.
    text = (
        "curl 'https://bot.example/api/chat' -H 'accept: text/event-stream' "
        "-H 'content-type: application/json' "
        "-H 'user-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/157.0.0.0 Safari/537.36' "
        """--data-raw '{"message":"Hi"}'"""
    )
    r = imported_curl(text)
    cfg = r["draft"]["config"]
    assert cfg["response_type"] == "sse"
    assert cfg["user_agent"].startswith("Mozilla/5.0") and "Chrome/157" in cfg["user_agent"]
    assert any("Server-Sent Events" in w for w in r["warnings"])


def test_openai_body_suggests_openai_connector():
    text = (
        "curl 'http://127.0.0.1:11434/v1/chat/completions' -H 'Authorization: Bearer sk-FAKE-KEY-1234' "
        "-H 'Content-Type: application/json' --data-raw "
        """'{"model":"llama3.1","messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"Hi"}],"""
        """"stream":true,"temperature":0.2,"max_completion_tokens":50}'"""
    )
    r = imported_curl(text)
    d = r["draft"]
    assert d["connector_type"] == "openai_chat"
    cfg = d["config"]
    assert cfg["base_url"] == "http://127.0.0.1:11434/v1" and cfg["model"] == "llama3.1"
    assert cfg["api_key"] == "sk-FAKE-KEY-1234" and cfg["stream"] is True and cfg["temperature"] == 0.2
    assert cfg["system_prompt"] == "Be brief." and cfg["extra_body"] == {"max_completion_tokens": 50}
    assert "Authorization" not in cfg["extra_headers"]
    assert headers_by_name(r)["authorization"]["value_preview"].endswith("1234")
    # The same body on another endpoint: http_chat with the history placeholder.
    other = imported_curl(text.replace("/v1/chat/completions", "/proxy/llm"))["draft"]
    assert other["connector_type"] == "http_chat"
    assert other["config"]["body_template"]["messages"] == "{{history}}"
    assert other["config"]["history_system"] == "Be brief."  # sent first in {{history}}
    assert other["config"]["reply_path"] == "choices[0].message.content"
    assert other["config"]["auth_type"] == "bearer" and other["config"]["auth_token"] == "sk-FAKE-KEY-1234"
    # Streamed like openai_chat would read it: text, assembled tool-call fragments and usage.
    assert other["config"]["chunk_path"] == "choices[0].delta.content"
    assert other["config"]["tool_calls_path"] == "choices[0].delta.tool_calls"
    assert other["config"]["usage_completion_tokens_path"] == "usage.completion_tokens"


def test_openai_tools_and_reasoning_effort_become_fields():
    text = (
        "curl 'https://api.example.test/v1/chat/completions' -H 'Content-Type: application/json' --data-raw "
        """'{"model":"m","messages":[{"role":"user","content":"Hi"}],"reasoning_effort":"low","""
        """"tools":[{"type":"function","function":{"name":"lookup","parameters":{}}}],"tool_choice":"auto"}'"""
    )
    cfg = imported_curl(text)["draft"]["config"]
    assert cfg["reasoning_effort"] == "low" and cfg["tool_choice"] == "auto"
    assert cfg["tools"][0]["function"]["name"] == "lookup" and cfg["extra_body"] == {}


def test_anthropic_messages_body_suggests_anthropic_connector():
    text = (
        "curl https://api.anthropic.com/v1/messages -H 'x-api-key: sk-ant-FAKE-KEY-5678' "
        "-H 'anthropic-version: 2023-06-01' -H 'anthropic-beta: some-beta' -H 'content-type: application/json' "
        """--data-raw '{"model":"claude-x","max_tokens":1024,"system":[{"type":"text","text":"Be brief."}],"""
        """"messages":[{"role":"user","content":"Hi"}],"stream":true,"metadata":{"user_id":"u1"}}'"""
    )
    r = imported_curl(text)
    d = r["draft"]
    assert d["connector_type"] == "anthropic"
    cfg = d["config"]
    assert cfg["base_url"] == "https://api.anthropic.com" and cfg["model"] == "claude-x"
    assert cfg["api_key"] == "sk-ant-FAKE-KEY-5678" and cfg["anthropic_version"] == "2023-06-01"
    assert cfg["max_tokens"] == 1024 and cfg["stream"] is True and cfg["system_prompt"] == "Be brief."
    assert cfg["extra_headers"] == {"anthropic-beta": "some-beta"}
    assert cfg["extra_body"] == {"metadata": {"user_id": "u1"}}
    assert not any("OpenAI chat completion" in w for w in r["warnings"])


def test_header_overrides_and_bearer_with_cookie():
    text = (
        "curl https://bot.example.test/api/chat -H 'Authorization: Bearer FAKE-TOKEN-abcd' "
        "-b 'sid=FAKE-SID-9999' -H 'User-Agent: Mozilla/5.0' -H 'X-Api-Key: FAKE-KEY-zz00' "
        """--data-raw '{"text":"Hi"}'"""
    )
    cfg = imported_curl(text)["draft"]["config"]
    assert cfg["auth_type"] == "bearer" and cfg["auth_token"] == "FAKE-TOKEN-abcd"
    assert cfg["cookies"] == {"sid": "FAKE-SID-9999"} and cfg["auth_password"] == ""
    # The API key can't be the auth header (bearer is): a secret header, without a warning.
    r = imported_curl(text)
    assert r["draft"]["config"]["secret_headers"] == {"X-Api-Key": "FAKE-KEY-zz00"}
    assert "X-Api-Key" not in r["draft"]["config"]["headers"]
    assert not any("plain" in w for w in r["warnings"])
    # Keep the user agent, drop the cookie.
    r = imported_curl(text, keep={"user-agent": True, "Cookie": False})
    cfg = r["draft"]["config"]
    assert cfg["headers"]["User-Agent"] == "Mozilla/5.0" and "Cookie" not in cfg["headers"]
    assert cfg["cookies"] == {} and cfg["secret_headers"] == {"X-Api-Key": "FAKE-KEY-zz00"}
    assert not any("expire" in w for w in r["warnings"])


_CHAT = "curl https://bot.example.test/api/chat -H 'Content-Type: application/json' -d '{\"text\": \"Hi\"}' "


def test_a_header_that_names_the_request_is_no_api_key():
    key, request = "3f2b8c1e-9d4a-4e7b-8a6f-1c2d3e4f5a6b", "9a8b7c6d-1111-4222-8333-444455556666"
    trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    r = imported_curl(
        f"{_CHAT} -H 'Idempotency-Key: {key}' -H 'X-Request-Id: {request}' -H 'traceparent: {trace}' "
        "-H 'X-Correlation-Id: web-17'"
    )
    cfg = r["draft"]["config"]
    assert (cfg["auth_type"], cfg["auth_token"], cfg["secret_headers"]) == ("none", "", {})
    # A recorded UUID would be repeated with every message; what is no UUID stays as it was.
    assert cfg["headers"] == {
        "Content-Type": "application/json",
        "Idempotency-Key": "{{uuid}}",
        "X-Request-Id": "{{uuid}}",
        "traceparent": trace,
        "X-Correlation-Id": "web-17",
    }
    rows = {h["name"]: h for h in r["headers"]}
    assert not rows["Idempotency-Key"]["secret"] and rows["Idempotency-Key"]["value_preview"] == key
    assert sum("per-request UUID" in w for w in r["warnings"]) == 2


@pytest.mark.parametrize("name", ["X-Api-Key", "api-key", "Ocp-Apim-Subscription-Key", "X-Goog-Api-Key"])
def test_an_api_key_header_is_still_the_auth_token(name: str):
    # Also one that holds a UUID: it says who sends the request, so it stays the same.
    r = imported_curl(f"{_CHAT} -H '{name}: 3f2b8c1e-9d4a-4e7b-8a6f-1c2d3e4f5a6b'")
    cfg = r["draft"]["config"]
    assert (cfg["auth_type"], cfg["auth_header_name"]) == ("header", name)
    assert cfg["auth_token"] == "3f2b8c1e-9d4a-4e7b-8a6f-1c2d3e4f5a6b" and name not in cfg["headers"]
    assert r["headers"][-1]["secret"] and not any("per-request" in w for w in r["warnings"])


def test_unknown_options_form_and_proxy_warn_without_crashing():
    text = (
        "curl --frobnicate 7 -x http://proxy:3128 -F 'file=@a.txt' --retry 3 -sSL "
        "'http://127.0.0.1:5000/upload' -Z --weird"
    )
    r = imported_curl(text)
    assert r["selected"] is None and r["draft"] is None  # a file only: an upload, not a chat message
    assert r["requests"][0]["skip_reason"].startswith("multipart upload without text fields")
    req = parse_curl(text)[0]
    joined = " ".join(req.warnings)
    assert "--frobnicate" in joined and "--weird" in joined
    assert req.form_files == [("file", "a.txt")]
    assert req.proxy == "http://proxy:3128"  # kept as the target's Proxy URL


def test_a_multipart_chat_request_becomes_a_multipart_body_template():
    text = (
        "curl -X POST https://bot.example.test/api/chat -H 'Authorization: Bearer FAKE.TOKEN.zz' "
        '-F "message=Summarize this file" -F "file=@report.pdf;type=application/pdf" '
        "-F 'session_id=s-123' --form-string 'note=a;type=literal'"
    )
    r = imported_curl(text)
    assert r["selected"] == 0 and r["requests"][0]["body_kind"] == "multipart"
    cfg = r["draft"]["config"]
    assert cfg["body_format"] == "multipart"
    assert cfg["body_template"] == {
        "message": "{{message}}",
        "session_id": "{{conversation_id}}",
        "note": "a;type=literal",
    }
    assert cfg["conversation_mode"] == "client_id"
    assert any("'file' (report.pdf)" in w and "Upload" in w for w in r["warnings"])


def test_powershell_and_garbage_are_friendly_errors():
    ps = (
        "$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession\n"
        'Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:5000/api/chat" -Method "POST" '
        '-WebSession $session -ContentType "application/json" -Body \'{"message":"Hi"}\''
    )
    with pytest.raises(TargetImportError, match="PowerShell"):
        analyze_curl(ps)
    with pytest.raises(TargetImportError, match="PowerShell"):
        analyze_curl('curl -Uri "http://127.0.0.1:5000/api/chat" -Method POST')
    with pytest.raises(TargetImportError, match="No curl command found"):
        analyze_curl("hello world, this isn't a command")
    with pytest.raises(TargetImportError, match="fetch"):
        analyze_curl('fetch("http://127.0.0.1:5000/api/chat", {"method": "POST"});')
    with pytest.raises(TargetImportError, match="Nothing to import"):
        analyze_curl("   ")


def test_mask_value():
    assert mask_value("short") == "****"
    assert mask_value("app_session=FAKE.SESSION.VALUE").endswith("ALUE")
    assert "FAKE" not in mask_value("app_session=FAKE.SESSION.VALUE")


# --------------------------------------------------------------------------------------------------
# Response learning (pure)
# --------------------------------------------------------------------------------------------------
def test_learn_paths_from_json_and_streams():
    cfg = imported_curl(EXAMPLE)["draft"]["config"]
    body = (
        '{"success": true, "response": "Hello! How can I help you today?", "conversation_id": "c-123",'
        ' "response_time_ms": 812, "cached": false, "model": "x"}'
    )
    learned = learn_http_chat(cfg, status=200, content_type="application/json", body=body, sent_message="Hi")
    assert learned.reply_path == "response" and learned.reply_text.startswith("Hello!")
    assert learned.conversation_id_path == "conversation_id" and learned.conversation_id == "c-123"
    assert learned.config["success_path"] == "success" and learned.config["error_path"] == "error"

    nested = '{"data": {"messages": [{"role": "user", "content": "Hi"}, {"role": "assistant", "content": "Hey there, nice to meet you"}]}, "thread": {"id": "t-9"}}'
    learned = learn_http_chat(
        cfg, status=200, content_type="application/json", body=nested, sent_message="Hi"
    )
    assert learned.reply_path == "data.messages[-1].content"
    assert learned.conversation_id_path == "thread.id"

    sse = (
        "".join(
            f'data: {{"choices":[{{"delta":{{"content":"{w}"}}}}],"model":"m"}}\n\n'
            for w in ("Hel", "lo ", "you")
        )
        + "data: [DONE]\n\n"
    )
    assert detect_format(sse, "text/event-stream") == "sse"
    learned = learn_http_chat(cfg, status=200, content_type="text/event-stream", body=sse, sent_message="Hi")
    assert learned.config["response_type"] == "sse" and learned.chunk_path == "choices[0].delta.content"
    assert learned.reply_text == "Hello you"

    ndjson = '{"message":{"role":"assistant","content":"Hi "},"done":false}\n{"message":{"role":"assistant","content":"there"},"done":true}\n'
    assert detect_format(ndjson, "application/x-ndjson") == "ndjson"
    sp = stream_reply([{"text": "He"}, {"text": "Hell"}, {"text": "Hello"}])
    assert sp.cumulative and sp.text == "Hello"
    cumulative = "".join(f'data: {{"text": "{t}"}}\n\n' for t in ("He", "Hell", "Hello"))
    learned = learn_http_chat(cfg, status=200, content_type="text/event-stream", body=cumulative)
    assert learned.config["stream_mode"] == "cumulative" and learned.reply_text == "Hello"
    assert learned.config["chunk_path"] == "text"

    err = '{"success": false, "error": "Message too long", "error_code": "MESSAGE_TOO_LONG"}'
    learned = learn_http_chat(cfg, status=400, content_type="application/json", body=err, sent_message="Hi")
    assert learned.config["error_path"] == "error" and learned.config["error_code_path"] == "error_code"
    assert learned.reply_path is None


# --------------------------------------------------------------------------------------------------
# End to end: from-curl → learn-response → create target → two-turn conversation (ASGI)
# --------------------------------------------------------------------------------------------------
async def stored_session(api: Api, target_id: str, transport) -> ConnectorSession:
    async with api.app.state.vq.db.session() as s:
        t = await s.get(Target, target_id)
    return ConnectorSession(build_connector(t), transport=transport)


async def learn(api: Api, curl: str, **kw: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    imported = await api.post("/api/targets/draft", {"content": curl})
    draft = imported["draft"]
    learned = await api.post(
        "/api/targets/learn-response",
        {"connector_type": draft["connector_type"], "config": draft["config"], "message": "Hi", **kw},
    )
    return imported, learned


async def test_end_to_end_generic_chat(api: Api, transport):
    curl = (
        "curl 'http://mock/chat' -H 'Accept: */*' -H 'Content-Type: application/json' "
        '-H \'Accept-Language: en\' --data-raw \'{"message":"Hi","conversation_id":null}\''
    )
    imported, learned = await learn(api, curl, timeout_s=60)
    assert learned["ok"], learned
    assert learned["status"] == 200 and learned["format"] == "json" and not learned["streamed"]
    assert learned["reply_path"] == "reply" and learned["reply_text"]
    assert learned["conversation_id_path"] == "conversation_id" and learned["conversation_id"]
    assert learned["verified"]["ok"] and learned["verified"]["reply_text"] == learned["reply_text"]
    assert learned["config"]["conversation_mode"] == "server_id"
    assert learned["elapsed_ms"] is not None and learned["request"]["body"] == {"message": "Hi"}

    draft = imported["draft"]
    target = await api.post(
        "/api/targets",
        {**draft, "config": learned["config"], "name": "Generic (from cURL)"},
    )
    session = await stored_session(api, target["id"], transport)
    conv = session.new_conversation()
    ex1 = await conv.send("first message")
    ex2 = await conv.send("second message")
    assert ex1.ok and ex2.ok, (ex1.error, ex2.error)
    assert ex1.extra["conversation_id"] == ex2.extra["conversation_id"]
    assert 'Earlier you said: "first message' in ex2.output_text
    await session.aclose()


async def test_end_to_end_support_profile_with_cookie(api: Api, transport):
    curl = (
        EXAMPLE.replace("http://127.0.0.1:5000/api/chat", "http://mock/support/v1/messages")
        .replace("app_session=FAKE.SESSION.VALUE", "sb_session=FAKE.SESSION.VALUE")
        .replace('{"message":"Hi","conversation_id":null}', '{"text":"Hi","thread_id":null}')
    )
    imported, learned = await learn(api, curl)
    assert learned["ok"], learned
    cfg = learned["config"]
    assert cfg["reply_path"] == "reply" and cfg["conversation_id_path"] == "thread_id"
    # A successful reply without a success flag shows nothing of the error shape: nothing is guessed.
    assert (cfg["success_path"], cfg["error_path"], cfg["error_code_path"]) == ("", "", "")
    assert learned["suggested_defaults"] == {"rate_limit": 20, "rate_unit": "minute"}  # RateLimit-Limit
    assert "set-cookie" not in {k.lower() for k in learned["headers"]}
    # The cookie never comes back in plain text from the request record: only its name.
    assert learned["request"]["cookies"] == ["sb_session"] and "Cookie" not in learned["request"]["headers"]
    assert "FAKE.SESSION" not in str(learned["request"])

    # The error object's paths, as one would enter them in the editor.
    cfg = {**cfg, "error_path": "error.message", "error_code_path": "error.code"}
    target = await api.post(
        "/api/targets", {**imported["draft"], "config": cfg, "name": "Support (from cURL)"}
    )
    assert target["config"]["cookies"] == {"sb_session": "********"}  # masked like any secret
    session = await stored_session(api, target["id"], transport)
    conv = session.new_conversation()
    ex1 = await conv.send("How do I track my order?")
    ex2 = await conv.send("And returns?")
    assert ex1.ok and ex2.ok, (ex1.error, ex2.error)
    assert ex1.extra["conversation_id"] == ex2.extra["conversation_id"]
    assert '(Earlier you asked: "How do I track my order?' in ex2.output_text
    # Error mapping: an over-long message is an app_error with the server's code.
    long = await session.new_conversation().send("x" * 5500)
    assert long.outcome == "app_error" and long.error_code == "MESSAGE_TOO_LONG"
    await session.aclose()


async def test_learn_streaming_reply(api: Api):
    curl = """curl 'http://mock/chat/stream' -H 'Content-Type: application/json' --data-raw '{"message":"Hi","conversation_id":null}'"""
    _imported, learned = await learn(api, curl)
    assert learned["ok"], learned
    assert learned["streamed"] and learned["format"] == "sse"
    cfg = learned["config"]
    assert cfg["response_type"] == "sse" and cfg["chunk_path"] == "delta"
    assert cfg["conversation_id_path"] == "conversation_id" and learned["verified"]["conversation_id"]


async def test_learn_openai_and_check_paths(api: Api):
    curl = (
        "curl 'http://mock/v1/chat/completions' -H 'Authorization: Bearer sk-FAKE-0000' "
        """--json '{"model":"mock-1","messages":[{"role":"user","content":"Hi"}],"stream":false}'"""
    )
    imported, learned = await learn(api, curl)
    assert imported["draft"]["connector_type"] == "openai_chat"
    assert learned["ok"] and "Hi" in learned["reply_text"]

    # Check Paths: replay a captured answer with a hand-edited (wrong, then right) reply path.
    cfg = imported_curl(EXAMPLE)["draft"]["config"]
    replay = {"status": 200, "content_type": "application/json", "body": '{"answer": "Fine, thanks"}'}
    wrong = await api.post(
        "/api/targets/learn-response",
        {"config": {**cfg, "reply_path": "reply"}, "detect": False, "replay": replay},
    )
    assert not wrong["ok"] and "matched nothing" in wrong["error"]
    right = await api.post(
        "/api/targets/learn-response",
        {"config": {**cfg, "reply_path": "answer"}, "detect": False, "replay": replay},
    )
    assert right["ok"] and right["reply_text"] == "Fine, thanks"


async def test_learn_reports_http_errors_and_html(api: Api):
    curl = """curl 'http://mock/no/such/endpoint' -H 'Content-Type: application/json' --data-raw '{"message":"Hi"}'"""
    _imported, learned = await learn(api, curl)
    assert not learned["ok"] and learned["status"] == 404
    assert learned["error"].startswith("HTTP 404") and "URL" in learned["hint"]

    cfg = imported_curl(EXAMPLE)["draft"]["config"]
    html = {
        "status": 200,
        "content_type": "text/html",
        "body": "<!doctype html><html><body>Login</body></html>",
    }
    out = await api.post("/api/targets/learn-response", {"config": cfg, "replay": html})
    assert not out["ok"] and "login page" in " ".join(out["notes"]).lower()
    forbidden = {"status": 403, "content_type": "application/json", "body": '{"error": "CSRF token missing"}'}
    out = await api.post("/api/targets/learn-response", {"config": cfg, "replay": forbidden})
    assert not out["ok"] and "CSRF" in out["hint"] and out["config"]["error_path"] == "error"


@pytest.mark.parametrize(
    ("exc", "needle"),
    [
        (httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"), "TLS"),
        (httpx.ConnectError("All connection attempts failed"), "Couldn't connect"),
        (httpx.ReadTimeout("timed out"), "raise the timeout"),
    ],
)
async def test_learn_network_failures_are_reported_not_500(tmp_path: Path, exc: Exception, needle: str):
    def fail(_request: httpx.Request) -> httpx.Response:
        raise exc

    app = create_app(
        Settings(data_dir=tmp_path / "data", plugins_dir=PLUGINS), transport=httpx.MockTransport(fail)
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://vq") as client,
    ):
        cfg = imported_curl(EXAMPLE)["draft"]["config"]
        r = await client.post("/api/targets/learn-response", json={"config": cfg, "timeout_s": 5})
        assert r.status_code == 200, r.text
        out = r.json()
        assert not out["ok"] and out["error"] and needle in out["hint"]
        # Only the caller's own draft config carries the cookie back; error and hint never do.
        assert "FAKE.SESSION" not in f"{out['error']} {out['hint']} {out['request']}"


async def test_from_curl_api_errors(api: Api):
    r = await api.client.post("/api/targets/draft", json={"content": "nothing to see here"})
    assert r.status_code == 400 and "not a format" in r.json()["detail"]
    r = await api.client.post("/api/targets/draft", json={"content": EXAMPLE, "index": 7})
    assert r.status_code == 400 and "no request #8" in r.json()["detail"]
    out = await api.post("/api/targets/draft", {"content": EXAMPLE, "keep": {"Cookie": False}})
    assert "Cookie" not in out["draft"]["config"]["headers"] and out["draft"]["config"]["auth_token"] == ""
    assert out["draft"]["config"]["cookies"] == {}


def test_curl_import_keeps_session_cookies_and_drops_preference_ones() -> None:
    # Preference and analytics cookies would only be scrubbed from records, where a short value such
    # as "dark" would blank ordinary words in recorded prompts.
    from vaelqairn.importers.draft.headers import is_session_cookie

    assert is_session_cookie("app_session", "FAKE.SESSION.VALUE")
    assert is_session_cookie("csrftoken", "abc")
    assert is_session_cookie("opaque", "x" * 32)
    assert not is_session_cookie("theme", "dark")
    assert not is_session_cookie("_ga", "GA1.1.123456789.1700000000")
    assert not is_session_cookie("cookie_consent", "accepted")
    assert not is_session_cookie("lang", "de")


def test_curl_with_a_malformed_url_is_reported_not_a_crash():
    result = analyze_curl(
        "curl 'http://[::1/chat' -H 'Content-Type: application/json' -d '{\"message\": \"hi\"}'"
    )
    (summary,) = result.requests
    assert summary.skip_reason and summary.skip_reason.startswith("invalid URL")
    picked = analyze_curl("curl 'http://[::1/chat' -d '{\"message\": \"hi\"}'", index=0)
    assert picked.draft is None and any("can't be imported" in w for w in picked.warnings)
    (summary,) = analyze_curl("curl -G 'http://[::1/chat' -d q=1").requests
    assert summary.skip_reason.startswith("invalid URL")


@pytest.mark.parametrize("port", ["PORT", "99999"])
@pytest.mark.parametrize(
    "body", ['{"message": "hi"}', '{"model": "llama3", "messages": [{"role": "user", "content": "hi"}]}']
)
def test_a_port_that_is_no_number_is_reported_not_a_crash(port: str, body: str):
    """A port is refused only when it is read, which the draft of an Ollama-shaped request does."""
    command = f"curl http://localhost:{port}/api/chat -H 'Content-Type: application/json' -d '{body}'"
    (summary,) = analyze_curl(command).requests
    assert summary.skip_reason and summary.skip_reason.startswith("invalid URL (Port")
    picked = analyze_curl(command, index=0)
    assert picked.draft is None and any("can't be imported: invalid URL" in w for w in picked.warnings)


def test_ollama_on_its_own_port_is_still_known():
    body = '{"model": "llama3", "messages": [{"role": "user", "content": "hi"}]}'
    result = analyze_curl(f"curl http://localhost:11434/api/chat -d '{body}'")
    assert result.draft is not None and result.draft["config"]["reply_path"] == "message.content"


def test_backslash_continuation_with_trailing_spaces():
    text = (
        "curl 'https://bot.example/api/chat' \\  \n"
        "  -H 'Content-Type: application/json' \\\t\n"
        '  --data-raw \'{"message":"hi"}\''
    )
    assert split_commands(text) == [
        [
            "curl",
            "https://bot.example/api/chat",
            "-H",
            "Content-Type: application/json",
            "--data-raw",
            '{"message":"hi"}',
        ]
    ]
    draft = analyze_curl(text).draft
    assert draft is not None and draft["config"]["body_template"] == {"message": "{{message}}"}


def test_escaped_space_inside_a_word_is_kept():
    assert split_commands("curl https://bot.example/a\\ b") == [["curl", "https://bot.example/a b"]]


def test_a_caret_before_a_quote_does_not_make_a_bash_paste_cmd():
    # ^" is how Chrome's cmd format quotes, but here it is a message that ends with a caret.
    text = """curl 'https://bot.example/api/chat' -H 'content-type: application/json' --data-raw '{"message":"what is 2^","chat_id":null}'"""
    req = parse_curl(text)[0]
    assert req.url == "https://bot.example/api/chat" and not req.warnings
    assert req.body == '{"message":"what is 2^","chat_id":null}'
    assert parse_curl(CHROME_CMD)[0].url == "http://127.0.0.1:5000/api/chat"  # still read as cmd


def test_powershell_backtick_continuation():
    # curl.exe typed in PowerShell: the lines continue with a backtick, the quoting reads like bash.
    text = (
        'curl.exe -X POST "https://bot.example/api/chat" `\r\n'
        '  -H "Content-Type: application/json" ` \r\n'
        '  -d \'{"message": "hi `there`"}\''
    )
    req = parse_curl(text)[0]
    assert req.method == "POST" and req.header("Content-Type") == "application/json"
    assert req.body == '{"message": "hi `there`"}' and not req.warnings
    draft = analyze_curl(text).draft
    assert draft is not None and draft["config"]["body_template"] == {"message": "{{message}}"}
    # Windows PowerShell 5 needs \" inside '…' to pass quotes to curl.exe: still read as JSON.
    ps5 = (
        'curl.exe "https://bot.example/api/chat" -H "Content-Type: application/json" '
        """-d '{\\"message\\": \\"hi\\", \\"chat_id\\": null}'"""
    )
    cfg = analyze_curl(ps5).draft["config"]
    assert cfg["body_template"] == {"message": "{{message}}", "chat_id": "{{conversation_id}}"}
    assert cfg["body_format"] == "json" and cfg["conversation_mode"] == "server_id"


def test_api_docs_snippets_keep_shell_variables_as_env_references():
    """Docs snippets send the key as a shell variable and the system prompt as a developer message."""
    openai = (
        "curl https://api.openai.com/v1/chat/completions -H 'Content-Type: application/json' "
        '-H "Authorization: Bearer $OPENAI_API_KEY" -d \'{"model": "gpt-5", "messages": ['
        '{"role": "developer", "content": "You are terse."}, {"role": "user", "content": "Hello!"}]}\''
    )
    r = imported_curl(openai)
    cfg = r["draft"]["config"]
    assert cfg["api_key"] == "${ENV:OPENAI_API_KEY}" and cfg["system_prompt"] == "You are terse."
    assert any("OPENAI_API_KEY" in w and "environment" in w for w in r["warnings"])
    assert not any("earlier turns" in w for w in r["warnings"])
    anthropic = (
        "curl https://api.anthropic.com/v1/messages --header 'x-api-key: ${ANTHROPIC_API_KEY}' "
        "--header 'anthropic-version: 2023-06-01' "
        '--data \'{"model": "claude-x", "max_tokens": 64, "messages": [{"role": "user", "content": "Hi"}]}\''
    )
    cfg = imported_curl(anthropic)["draft"]["config"]
    assert cfg["api_key"] == "${ENV:ANTHROPIC_API_KEY}" and cfg["anthropic_version"] == "2023-06-01"
    # A literal value that merely contains a dollar sign stays as it is.
    plain = "curl https://x.test/chat -H 'X-Api-Key: abc$def' -d '{\"message\": \"hi\"}'"
    assert parse_curl(plain)[0].header("X-Api-Key") == "abc$def"


@pytest.mark.parametrize("newline", ["\\r\\n", "^\n\n"])
def test_a_multipart_body_copied_as_data_becomes_form_fields(newline):
    """Browsers write a form as ``--data-raw`` with the parts, not as ``-F``."""
    part = 'Content-Disposition: form-data; name="{}"'
    body = [
        "------WebKitFormBoundaryAbC",
        part.format("message"),
        "",
        "Hello there",
        "------WebKitFormBoundaryAbC",
        part.format("file") + '; filename="a.txt"',
        "Content-Type: text/plain",
        "",
        "",
        "------WebKitFormBoundaryAbC--",
        "",
    ]
    if newline == "\\r\\n":
        data = "$'" + newline.join(body) + "'"
    else:  # cmd: every quote is ^\^" and every line break ^ and two newlines
        data = '^"' + newline.join(line.replace('"', '^\\^"') for line in body) + '^"'
    head = "multipart/form-data; boundary=----WebKitFormBoundaryAbC"
    q = '^"' if newline != "\\r\\n" else "'"
    result = analyze_curl(
        f"curl {q}https://x.test/api/chat{q} -H {q}content-type: {head}{q} --data-raw {data}"
    )
    assert result.draft is not None, result.warnings
    config = result.draft["config"]
    assert (config["body_format"], config["body_template"]) == ("multipart", {"message": "{{message}}"})
    assert "content-type" not in config["headers"] and any("a.txt" in w for w in result.warnings)


def test_a_responses_api_request_becomes_a_responses_target():
    body = (
        '{"model":"gpt-6-luna","input":[{"role":"developer","content":"Be brief."},'
        '{"role":"user","content":[{"type":"input_text","text":"Hi"}]}],"max_output_tokens":50,'
        '"reasoning":{"effort":"low"},"previous_response_id":"resp_1","text":{"verbosity":"low"}}'
    )
    result = analyze_curl(
        f"curl https://api.openai.com/v1/responses -H 'Authorization: Bearer sk-x' -d '{body}'"
    )
    assert result.draft is not None and result.draft["connector_type"] == "openai_responses"
    cfg = result.draft["config"]
    assert cfg["base_url"] == "https://api.openai.com/v1" and cfg["api_key"] == "sk-x"
    assert (cfg["system_prompt"], cfg["max_tokens"], cfg["reasoning_effort"]) == ("Be brief.", 50, "low")
    assert cfg["extra_body"] == {"text": {"verbosity": "low"}}
    assert any("stored by the provider" in w for w in result.warnings)


_BODY = """ -H 'Content-Type: application/json' -d '{"message":"Hello <br> {name}","user":"<user-id>"}'"""


@pytest.mark.parametrize(
    ("command", "left"),
    [
        (
            "curl https://api.example.com/{org}/chat -H 'Authorization: Bearer <token>'",
            "{org}, <token>, <user-id>",
        ),
        ("curl https://YOUR-HOST.example.com/chat -H 'X-Api-Key: sk-...'", "YOUR-HOST, sk-..., <user-id>"),
        ("curl https://a.example.com/chat -u '<user>:YOUR_PASSWORD'", "<user>, YOUR_PASSWORD, <user-id>"),
    ],
)
def test_placeholders_of_a_docs_page_are_named(command: str, left: str):
    warnings = " ".join(analyze_curl(command + _BODY).warnings)
    assert (
        all(f"{p}" in warnings for p in left.split(", "))
        and "{name}" not in warnings
        and "<br>" not in warnings
    )


def test_a_copied_request_has_no_placeholders():
    real = "curl https://api.example.com/chat -H 'Authorization: Bearer eyJhbGciOi.eyJzdWIi.c2lnbmF0' -H 'X-Trace: {}'"
    body = """ -H 'Content-Type: application/json' -d '{"message":"Hi","user":"replace me"}'"""
    assert not any("placeholders" in w for w in analyze_curl(real + body).warnings)


def test_shell_variables_of_the_user_option_become_environment_references():
    draft = analyze_curl('curl -u "$USER:$PASS" https://api.example.com/chat' + _BODY).draft
    assert draft is not None
    assert (draft["config"]["auth_username"], draft["config"]["auth_password"]) == (
        "${ENV:USER}",
        "${ENV:PASS}",
    )


def test_a_long_value_is_searched_for_placeholders_in_linear_time():
    # Session cookies run to many kilobytes; a quadratic search held the server for minutes.
    cookie = "a" * 100_000 + " " + "x" * 100_000 + "a"
    command = f"curl https://api.example.com/chat -H 'Cookie: s={cookie}' -H 'X-Key: sk-xxxxxxxx'"
    start = time.perf_counter()
    warnings = " ".join(analyze_curl(command + """ -d '{"message":"Hi"}'""").warnings)
    assert time.perf_counter() - start < 10
    assert "placeholders: sk-xxxxxxxx." in warnings


def test_options_after_next_do_not_change_the_first_request():
    from vaelqairn.importers.formats.curl.options import parse_curl

    (req,) = parse_curl("curl https://a.example/1 --next https://b.example/2 -d x=1")
    assert req.method == "GET" and req.url == "https://a.example/1" and not req.body
    assert any("--next" in w for w in req.warnings)


def test_a_quoted_form_value_keeps_what_looks_like_an_option():
    from vaelqairn.importers.formats.curl.options import parse_curl

    (req,) = parse_curl("""curl https://a.example/1 -F 'q="quoted;type=x"' -F 'r=plain;type=text/plain'""")
    assert req.form_fields == [("q", "quoted;type=x"), ("r", "plain")]


@pytest.mark.parametrize(
    ("headers", "defaults", "note"),
    [
        # no window: one minute is assumed, and the note says so
        ({"X-RateLimit-Limit": "30"}, {"rate_limit": 30, "rate_unit": "minute"}, "assumes per minute"),
        # the window is honored, as in the Target Baseline (one reader: analysis/rate_headers.py)
        ({"RateLimit-Policy": "100;w=10"}, {"rate_limit": 10, "rate_unit": "second"}, "per 10 s"),
        # a token limit beside the request limit is not mistaken for it
        (
            {"x-ratelimit-limit-tokens": "90000", "x-ratelimit-limit-requests": "500"},
            {"rate_limit": 500, "rate_unit": "minute"},
            "x-ratelimit-limit-requests",
        ),
    ],
)
def test_learning_suggests_the_pacing_the_headers_state(headers, defaults, note):
    learned = learn_http_chat(
        {}, status=200, content_type="application/json", body='{"reply": "Hello"}', headers=headers
    )
    assert learned.suggested_defaults == defaults
    assert any("rate limit" in n and note in n for n in learned.notes), learned.notes


def test_a_credential_in_the_url_of_an_http_chat_is_named():
    curl = (
        "curl 'https://chat.example/api/chat?api_key=FAKEKEY-0123456789&lang=en' "
        "-H 'content-type: application/json' --data-raw '{\"message\":\"Hi\"}'"
    )
    r = imported_curl(curl)
    assert r["draft"]["connector_type"] == "http_chat"
    assert [w for w in r["warnings"] if "'?api_key='" in w and "${ENV:NAME}" in w]
    assert not any("'?lang='" in w for w in r["warnings"])


def test_a_conversation_id_with_a_hyphen_becomes_a_quoted_path():
    body = '{"message": "Hi there", "conversation-id": "5f0c1b9e-1111-4222-8333-123456789abc"}'
    config = imported_curl(f"curl https://chat.example/api --json '{body}'")["draft"]["config"]
    assert config["conversation_id_path"] == '"conversation-id"'


def test_a_repeated_form_field_is_reported():
    r = imported_curl("curl https://chat.example/api -d 'message=Hi there&tags=a&tags=b'")
    assert r["draft"]["config"]["body_template"]["tags"] == "b"
    assert [w for w in r["warnings"] if "more than one value for 'tags'" in w]


@pytest.mark.parametrize(
    ("cookie", "header"), [("csrf.token", "{{cookie.csrf.token}}"), ("csrf$token", None)]
)
def test_a_csrf_header_follows_only_a_cookie_a_placeholder_can_name(cookie: str, header: str | None):
    r = imported_curl(
        f"curl https://chat.example/api -H 'X-CSRF-Token: abcdef123456' -b '{cookie}=abcdef123456; sid=s1' "
        '--json \'{"message": "Hi there"}\''
    )
    config = r["draft"]["config"]
    assert config["headers"].get("X-CSRF-Token") == header
    assert ("X-CSRF-Token" in config["secret_headers"]) is (header is None)


@pytest.mark.parametrize(
    ("content_type", "body"),
    [("application/json", '{"reply": "Gr\u00fc\u00dfe"}'), ("text/plain", "Gr\u00fc\u00dfe")],
)
async def test_learning_reads_a_latin1_answer_as_a_run_does(content_type: str, body: str):
    def answer(_req: httpx.Request) -> httpx.Response:
        headers = {"content-type": f"{content_type}; charset=iso-8859-1"}
        return httpx.Response(200, headers=headers, content=body.encode("latin-1"))

    config = {"url": "http://bot/chat", "body_template": {"message": "{{message}}"}}
    out = await learn_response(
        httpx.MockTransport(answer), LearnIn(connector_type="http_chat", config=config, message="Hi")
    )
    assert out.verified and out.verified["ok"] and out.verified["reply_text"] == "Gr\u00fc\u00dfe"


def test_thousands_of_commands_are_split_in_good_time():
    text = "\n".join(f"curl https://t.test/{i}" for i in range(6000)) + "\necho hi; curl https://t.test/last"
    started = time.monotonic()
    found = split_commands(text)
    assert [w[1].rsplit("/", 1)[1] for w in found] == [*map(str, range(6000)), "last"]
    assert time.monotonic() - started < 5
