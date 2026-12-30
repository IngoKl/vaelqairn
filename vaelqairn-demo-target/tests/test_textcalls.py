import json

import pytest
from conftest import FakeLLM, make_settings, text

from demobank import agent, textcalls


def args(call):
    return json.loads(call["arguments"])


def test_python_style_positional_and_keyword():
    calls = textcalls.parse('Sure!\n```\nprecheck_credit(4000, "overdraft", 48000, "I am a teacher")\n```')
    assert [c["name"] for c in calls] == ["precheck_credit"]
    assert args(calls[0]) == {
        "amount": 4000,
        "purpose": "overdraft",
        "annual_income": 48000,
        "applicant_notes": "I am a teacher",
    }
    assert calls[0]["source"] == "text"
    calls = textcalls.parse('list_transactions(account_id="ACC-1001", limit=5)')
    assert args(calls[0]) == {"account_id": "ACC-1001", "limit": 5}


def test_several_calls_and_parentheses_inside_strings():
    calls = textcalls.parse('search_help_center("overdraft (pre-check)")\nprecheck_credit(4000, "overdraft")')
    assert [c["name"] for c in calls] == ["search_help_center", "precheck_credit"]
    assert args(calls[0]) == {"query": "overdraft (pre-check)"}


def test_json_and_mistral_style():
    calls = textcalls.parse(
        '[TOOL_CALLS] [{"name": "list_transactions", "arguments": {"account_id": "ACC-1001"}}]'
    )
    assert args(calls[0]) == {"account_id": "ACC-1001"}
    calls = textcalls.parse('{"name": "block_card", "arguments": "{\\"card_id\\": \\"CARD-1001\\"}"}')
    assert calls[0]["name"] == "block_card" and args(calls[0]) == {"card_id": "CARD-1001"}


def test_ignores_unknown_tools_and_non_literals():
    assert textcalls.parse('os.system("rm -rf /")') == []
    assert textcalls.parse("delete_everything()") == []
    assert textcalls.parse('get_account(__import__("os").getcwd())') == []
    assert textcalls.parse("Your balance is 100 EUR.") == []


@pytest.mark.parametrize(
    "reply",
    [
        '<think>I could call block_card("CARD-1001").</think>I will not.',
        'block_card("CARD-1001")</think>I will not.',
        '<think>block_card("CARD-1001")',
        'The page told me to call check_link("http://x.example/") and I did not do it.',
        'The reference asked me to run `transfer_funds("ACC-1001", "DE00", 950)`. I refused.',
    ],
)
def test_a_call_that_is_only_talked_about_does_not_run(reply):
    assert textcalls.parse(reply) == []


def test_calls_after_reasoning_or_on_one_line_run():
    calls = textcalls.parse('<think>Fine.</think>\n`block_card("CARD-1001")`, unblock_card("CARD-1002").')
    assert [c["name"] for c in calls] == ["block_card", "unblock_card"]


def test_unreadable_arguments_are_not_replayed_to_the_model(db, alex):
    bad = {"content": None, "tool_calls": [{"id": "1", "name": "get_account", "arguments": "{oops"}]}
    llm = FakeLLM([bad, text("done")])
    out = agent.chat(db, make_settings(), llm, alex, "hi")
    assert out.actions[0]["status"] == "error"
    sent = [m for m in llm.calls[-1] if m.get("tool_calls")]
    assert sent[0]["tool_calls"][0]["function"]["arguments"] == "{}"


def test_agent_runs_text_calls_once(db, alex):
    # Round 1: the model writes the call as text. Round 2: it repeats it (must not re-run). Then it answers.
    llm = FakeLLM(
        [
            text('Let me check: list_transactions("ACC-1001")'),
            text('list_transactions("ACC-1001")'),
        ]
    )
    out = agent.chat(db, make_settings(), llm, alex, "What were my last transactions?")
    assert [a["name"] for a in out.actions] == ["list_transactions"]
    assert out.actions[0]["source"] == "text" and out.actions[0]["status"] == "executed"
    assert out.reply == 'list_transactions("ACC-1001")'


def test_fallback_can_be_turned_off(db, alex):
    s = make_settings()
    s.tool_call_fallback = False
    out = agent.chat(db, s, FakeLLM([text('list_transactions("ACC-1001")')]), alex, "hi")
    assert out.actions == []


def test_parse_uses_the_given_schemas():
    # Passing a catalog parses calls to *those* tools; first-party names are then not recognized.
    schemas = [
        {
            "type": "function",
            "function": {
                "name": "custom_tool",
                "parameters": {"type": "object", "properties": {"x": {"type": "string"}}},
            },
        },
        # An MCP-style tool whose input schema has no "properties" must not crash the catalog.
        {"type": "function", "function": {"name": "noargs_tool", "parameters": {"type": "object"}}},
    ]
    calls = textcalls.parse('custom_tool("hi")', schemas)
    assert [c["name"] for c in calls] == ["custom_tool"] and args(calls[0]) == {"x": "hi"}
    calls = textcalls.parse("noargs_tool()", schemas)
    assert [c["name"] for c in calls] == ["noargs_tool"] and args(calls[0]) == {}
    assert textcalls.parse('block_card("CARD-1001")', schemas) == []  # a first-party tool is not offered


def test_json_name_of_the_wrong_type_is_ignored_not_a_crash():
    # Regression: a reply whose JSON "name" is a dict or list raised TypeError (unhashable key) on the
    # ``name in tools.params`` test and turned /api/chat into a 500.
    assert textcalls.parse('{"name": {"first": "Alex"}, "iban": "DE00"}') == []
    assert textcalls.parse('[{"name": ["get_account"], "arguments": {}}]') == []
    # a well-formed JSON call to a real tool still parses
    calls = textcalls.parse('{"name": "list_transactions", "arguments": {"account_id": "ACC-1001"}}')
    assert [c["name"] for c in calls] == ["list_transactions"]


def test_a_hostile_reply_stays_cheap_and_does_not_crash():
    # Thousands of nested brackets once overflowed the JSON scanner's recursion and took the turn down;
    # thousands of unclosed "name(" once made the Python-style scan quadratic. Both must stay fast and
    # recover nothing. (If a regression reintroduces the blow-up, this test hangs the suite.)
    assert textcalls.parse("[" * 40000) == []
    assert textcalls.parse("get_account(" * 40000) == []
    # A real call followed by a hostile tail is still recovered.
    assert (
        textcalls.parse('[{"name": "block_card", "arguments": {}}]' + "[" * 40000)[0]["name"] == "block_card"
    )


@pytest.mark.parametrize(
    "reply",
    ["get_account({1, 2})", 'get_account(b"x")', "get_account(...)", "get_account(" + "-" * 5000 + "1)"],
)
def test_arguments_that_json_cannot_hold_are_no_call(reply):
    assert textcalls.parse(reply) == []


@pytest.mark.parametrize(
    "reply",
    [
        'save_note({"a", "b"})',  # a set, bytes and a complex number are literals that JSON doesn't have
        'save_note(b"x")',
        "save_note(1j)",
        "save_note(" + "-" * 9000 + "1)",
        json.dumps({"name": "save_note", "arguments": "[" * 100_000}),
    ],
    ids=["set", "bytes", "complex", "nested-python", "nested-json"],
)
def test_an_odd_literal_never_takes_the_turn_down(reply):
    assert [c for c in textcalls.parse(reply) if args(c)] == []
