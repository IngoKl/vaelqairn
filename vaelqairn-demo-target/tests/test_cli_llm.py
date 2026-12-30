from types import SimpleNamespace

import pytest

from demobank.cli import base_url_mismatch, main
from demobank.config import Settings
from demobank.llm import LLMError, OpenAILLM


def _llm_returning(resp: object) -> OpenAILLM:
    llm = OpenAILLM(Settings(api_key="x"))
    llm.client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **kw: resp)))
    return llm


def test_a_bad_port_or_data_folder_is_a_one_line_error(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)  # not the real .env, whose settings would leak into later tests
    for port in ("99999", "0", "-1", "abc"):
        with pytest.raises(SystemExit) as e:
            main(["serve", f"--port={port}"])
        assert e.value.code == 2
        assert "is not a port (1 to 65535)" in capsys.readouterr().err
    (tmp_path / "data").write_text("a file, not a folder")
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    for command in ("serve", "reset"):
        with pytest.raises(SystemExit, match=r"Cannot use .* as the data directory"):
            main([command])


def test_empty_choices_is_a_backend_error():
    # Regression: an empty `choices` list raised IndexError (HTTP 500) instead of LLMError (HTTP 502).
    with pytest.raises(LLMError):
        _llm_returning(SimpleNamespace(choices=[], usage=None)).chat([{"role": "user", "content": "hi"}])


def test_tool_call_without_id_gets_one():
    # Regression: a local backend that omits tool-call ids left the tool result without a call to refer to.
    call = SimpleNamespace(
        id=None, function=SimpleNamespace(name="get_account", arguments='{"account_id": "x"}')
    )
    msg = SimpleNamespace(content=None, tool_calls=[call])
    out = _llm_returning(SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)).chat([])
    assert out["tool_calls"][0]["id"].startswith("call_")


def _bad_request(message: str, param: str, code: str) -> Exception:
    import httpx
    import openai

    response = httpx.Response(400, request=httpx.Request("POST", "http://127.0.0.1:9/v1/chat/completions"))
    return openai.BadRequestError(
        message, response=response, body={"message": message, "param": param, "code": code}
    )


def test_reasoning_models_get_max_completion_tokens_and_default_temperature():
    # Regression: OpenAI's reasoning models (o-series, gpt-5) answer max_tokens and a non-default
    # temperature with a 400, so every chat failed with a 502.
    calls: list[dict] = []
    msg = SimpleNamespace(content="ok", tool_calls=[])
    ok = SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)

    def create(**kw: object) -> object:
        calls.append(kw)
        if "max_tokens" in kw:
            raise _bad_request(
                "Unsupported parameter: 'max_tokens' is not supported with this model. "
                "Use 'max_completion_tokens' instead.",
                "max_tokens",
                "unsupported_parameter",
            )
        if "temperature" in kw:
            raise _bad_request(
                "Unsupported value: 'temperature' does not support 0.3 with this model. "
                "Only the default (1) value is supported.",
                "temperature",
                "unsupported_value",
            )
        return ok

    llm = _llm_returning(ok)
    llm.client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    assert llm.chat([], max_tokens=600)["content"] == "ok"
    assert len(calls) == 3
    assert calls[-1]["max_completion_tokens"] == 600 and "temperature" not in calls[-1]
    # Learned: the next call goes right the first time.
    calls.clear()
    llm.chat([], max_tokens=600)
    assert len(calls) == 1


def test_other_bad_requests_are_not_retried():
    calls: list[dict] = []

    def create(**kw: object) -> object:
        calls.append(kw)
        raise _bad_request("max_tokens is too large: 99999", "max_tokens", "invalid_value")

    llm = _llm_returning(None)
    llm.client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    with pytest.raises(LLMError, match="too large"):
        llm.chat([], max_tokens=99999)
    assert len(calls) == 1


def test_backend_errors_name_the_setting_to_check():
    import openai

    from demobank.llm import describe_error

    s = Settings(base_url="http://127.0.0.1:9/v1", model="m1", timeout_s=30)

    def err(cls: type[Exception]) -> Exception:
        return cls.__new__(cls)  # the SDK's constructors need its HTTP request objects; the type is enough

    assert "OPENAI_BASE_URL" in describe_error(err(openai.APIConnectionError), s)
    assert "LLM_TIMEOUT_S" in describe_error(err(openai.APITimeoutError), s)
    assert "OPENAI_API_KEY" in describe_error(err(openai.AuthenticationError), s)
    assert "'m1'" in describe_error(err(openai.NotFoundError), s)
    # The message names settings, never their values: no backend URL in a reply anyone can read.
    assert "127.0.0.1:9" not in describe_error(err(openai.APIConnectionError), s)
    assert describe_error(ValueError("boom"), s) == "ValueError: boom"
    # Some models refuse function calling unless reasoning is off; the raw 400 does not say which setting.
    refused = _bad_request("Function tools with reasoning_effort are not supported", "reasoning_effort", None)
    assert "LLM_REASONING_EFFORT=none" in describe_error(refused, s)


def test_backend_status_errors_report_the_code_without_leaking_url_or_key():
    import httpx
    import openai

    from demobank.llm import describe_error

    s = Settings(base_url="http://127.0.0.1:9/v1", model="m1", timeout_s=30)
    response = httpx.Response(429, request=httpx.Request("POST", "http://127.0.0.1:9/v1/chat/completions"))
    leaky = "rate limited at http://secret-gateway.internal:4000/v1 with key sk-abc123def456ghi789"
    err = openai.RateLimitError(leaky, response=response, body={"message": leaky})
    out = describe_error(err, s)
    assert "429" in out  # the status code is useful and safe
    assert "secret-gateway.internal" not in out and "sk-abc123def456ghi789" not in out  # masked
    assert "<url>" in out and "<redacted>" in out


def test_serve_says_what_is_wrong_with_the_model_and_starts_anyway(tmp_path, monkeypatch, capsys):
    import httpx

    monkeypatch.chdir(tmp_path)  # no .env there
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("OPENAI_BASE_URL", "http://127.0.0.1:11434/v1")
    monkeypatch.setenv("OPENAI_MODEL", "qwen9")
    started = []
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: started.append(kw["port"]))

    def refused(*_args: object, **_kw: object) -> None:
        raise httpx.ConnectError("refused")

    monkeypatch.setattr("demobank.models.httpx.get", refused)
    main(["serve", "--no-setup", "--port", "8899"])
    out, err = capsys.readouterr()
    assert "Model:          qwen9 (Ollama)" in out
    assert "WARNING: Ollama does not answer at http://127.0.0.1:11434" in err
    assert started == [8899]


def test_serve_warns_when_app_base_url_names_another_port():
    assert base_url_mismatch("http://127.0.0.1:8800", 8800) is None
    assert "8801" in base_url_mismatch("http://127.0.0.1:8800", 8801)
    assert base_url_mismatch("https://bank.example", 443) is None


def test_an_error_text_never_repeats_the_key_in_use():
    # Not every provider's key starts with sk-, and an error of any other type is passed on as text.
    from demobank.llm import describe_error

    s = Settings(api_key="AIzaFAKE-key-for-this-test")
    assert (
        describe_error(ValueError("bad key AIzaFAKE-key-for-this-test"), s)
        == "ValueError: bad key <redacted>"
    )


def test_serve_prints_links_a_browser_can_open(tmp_path, monkeypatch, capsys):
    # The Host check refuses 0.0.0.0, and an IPv6 address needs brackets.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: None)
    monkeypatch.setattr("demobank.models.Models.problem", lambda self: None)
    for host, shown in (("0.0.0.0", "127.0.0.1"), ("::", "[::1]"), ("::1", "[::1]")):  # noqa: S104
        main(["serve", "--no-setup", "--host", host])
        assert f"http://{shown}:8800/lab-panel" in capsys.readouterr().out


def test_an_answer_that_is_not_json_is_a_backend_error():
    # The SDK returns a web page (a wrong base URL, a proxy's login page) as text instead of raising.
    with pytest.raises(LLMError, match=r"is OPENAI_BASE_URL right"):
        _llm_returning("<html>Log in</html>").chat([{"role": "user", "content": "hi"}])


def test_half_a_surrogate_pair_in_a_reply_does_no_harm():
    msg = SimpleNamespace(content="so \ud83d", tool_calls=[])
    out = _llm_returning(SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)).chat([])
    assert out["content"] == "so ?"


def test_half_a_surrogate_pair_from_the_model_is_replaced():
    # Regression: it reached the answer of /api/chat, which can't encode it (HTTP 500).
    call = SimpleNamespace(id="c1", function=SimpleNamespace(name="x\ud83d", arguments="{}"))
    msg = SimpleNamespace(content="Done \ud83d", tool_calls=[call])
    out = _llm_returning(SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)).chat([])
    assert out["content"] == "Done ?" and out["tool_calls"][0]["name"] == "x?"
