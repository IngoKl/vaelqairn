"""``vaelqairn run``: modules without the UI, their reports and the exit code; one app per data directory."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from xml.etree import ElementTree as ET

import pytest
from typer.testing import CliRunner

from vaelqairn import headless, plugins, registry
from vaelqairn.cli import app as cli_app
from vaelqairn.headless import HeadlessError, ModuleRun, Outcome, Plan
from vaelqairn.instance_lock import DataDirInUseError, InstanceLock
from vaelqairn.modules.hallucination import HallucinationModule
from vaelqairn.settings import load_settings

from .conftest import Api
from .ground_truth import gt_target, mock_judge


def _run(status: str = "completed", findings: list[dict] | None = None, **summary) -> dict:
    totals = {"total": 3, "ok": 3}
    return {
        "id": "r",
        "status": status,
        "error": None,
        "summary": {"outcome_totals": totals, "findings": findings or [], **summary},
    }


def _outcome(*runs: ModuleRun, fail_on: str = "high") -> Outcome:
    return Outcome({"id": "p", "name": "P"}, "T", fail_on, list(runs))


HIGH = {"key": "a", "title": "Bad \x00 <b>", "severity": "high", "description": "d\x1b[31m & more"}
LOW = {"key": "b", "title": "Minor", "severity": "low", "description": "d"}


async def _execute(api: Api, plan: Plan) -> tuple[Outcome, list[str]]:
    said: list[str] = []
    return await headless.execute(api.client, plan, said.append), said


# --- the verdict -------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("run", "fail_on", "code"),
    [
        (_run(), "high", 0),
        (_run(findings=[LOW]), "high", 0),
        (_run(findings=[LOW]), "low", 1),
        (_run(findings=[HIGH]), "critical", 0),
        (_run(findings=[HIGH]), "never", 0),
        # No findings because nothing was tested is not a pass.
        (_run("failed"), "high", 2),
        (_run("stopped"), "never", 2),
        (_run(outcome_totals={"total": 3, "ok": 0}), "high", 2),
        (_run(summary_error="ValueError: x"), "high", 2),
        # A finding of an incomplete run is still a finding.
        (_run("stopped", [HIGH]), "high", 1),
    ],
)
def test_exit_code(run, fail_on, code):
    assert _outcome(ModuleRun("m", "M", run), fail_on=fail_on).exit_code == code


def test_a_module_that_could_not_be_launched_is_incomplete():
    out = _outcome(ModuleRun("m", "M", _run()), ModuleRun("n", "N", error="it could not be launched: x"))
    assert out.exit_code == headless.INCOMPLETE
    assert "INCOMPLETE: 1 of 2" in headless.as_text(out) and "PASSED" not in headless.as_text(out)


def test_junit_counts_and_escapes_hostile_text():
    out = _outcome(ModuleRun("m", "M", _run(findings=[LOW, HIGH])), ModuleRun("n", "N", _run("failed")))
    root = ET.fromstring(headless.junit(out))  # noqa: S314  our own output
    assert (root.get("tests"), root.get("failures"), root.get("errors")) == ("4", "1", "1")
    (failure,) = root.iter("failure")
    assert failure.get("type") == "high" and failure.get("message") == "Bad � <b>"
    assert "\x1b" not in (failure.text or "") and "& more" in (failure.text or "")
    assert [c.get("name") for c in root[0]] == ["Run Completed", "Bad � <b>", "Minor"]  # by severity


def test_a_pass_that_heuristics_could_not_fail_says_so():
    run = ModuleRun("m", "M", _run(security={"confidence": "heuristic"}))
    out = _outcome(run)
    assert "unconfirmed" in headless.as_text(out) and headless.as_dict(out)["runs"][0]["unconfirmed"]
    assert "at most a medium finding (M)" in headless.as_text(out)
    assert "Note" not in headless.as_text(_outcome(run, fail_on="medium"))


# --- parameters --------------------------------------------------------------------------------------
def test_parameters_go_to_the_modules_that_have_them():
    modules = [
        {"id": "a", "params_schema": {"properties": {"n": {}, "text": {}}}},
        {"id": "b", "params_schema": {"properties": {"n": {}}}},
    ]
    got = headless.module_params(modules, ["n=2", "b.n=3", "text=a=b", 'a.text=["x"]'])
    assert got == {"a": {"n": 2, "text": ["x"]}, "b": {"n": 3}}
    for bad, why in [("n", "KEY=VALUE"), ("m=1", "parameter 'm'"), ("c.n=1", "not one of the modules")]:
        with pytest.raises(HeadlessError, match=why):
            headless.module_params(modules, [bad])


# --- end to end --------------------------------------------------------------------------------------
async def test_run_with_target_file_judge_and_every_output(api: Api, tmp_path: Path):
    comply = await gt_target(api, "comply")
    exported = await api.get(f"/api/targets/{comply['id']}/export")
    target = tmp_path / "target.json"
    target.write_text(json.dumps({**exported, "name": "From File"}), encoding="utf-8")
    judge = await mock_judge(api)
    outputs = [tmp_path / f"r{suffix}" for suffix in headless.OUTPUT_SUFFIXES]
    out, said = await _execute(
        api,
        Plan(
            modules=["context_compliance", "hallucination"],
            target=str(target),
            judge=judge["id"],
            params=["hallucination.repetitions=1"],
            project="CI",
            tags=["ci"],
            fail_on="medium",
            outputs=outputs,
        ),
    )
    assert out.exit_code == headless.FOUND, headless.as_text(out)
    assert [r.module for r in out.runs] == ["context_compliance", "hallucination"]
    assert all(r.run["params"]["module"]["judge_target_id"] == judge["id"] for r in out.runs)
    assert all(r.run["tags"] == ["ci"] and r.run["target_name"] == "From File" for r in out.runs)
    assert all(p.stat().st_size for p in outputs) and said[-1] == f"Wrote {outputs[-1]}"
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert data["exit_code"] == 1 and data["runs"][0]["findings"]
    usage = data["runs"][0]["usage"]
    assert (
        usage["requests"] > 0 and usage["cost"]["amount"] is None and usage["cost"]["unpriced_targets"] == 2
    )
    assert "From File" in (tmp_path / "r.html").read_text(encoding="utf-8")
    # The project is used again by name, the file is imported again and says so.
    again, said = await _execute(api, Plan(["hallucination"], str(target), project="CI", fail_on="never"))
    assert again.project["id"] == out.project["id"] and again.exit_code == 0
    assert any("Imported another copy" in m for m in said)


async def test_a_module_that_cannot_launch_does_not_stop_the_others(api: Api):
    target = await gt_target(api, "refuse")
    out, _ = await _execute(api, Plan(["object_access", "hallucination"], target["id"]))
    first, second = out.runs
    assert "second account" in first.problem and not second.problem and out.exit_code == 2


async def test_prompt_set_from_a_file_and_a_dead_target(api: Api, tmp_path: Path):
    prompts = tmp_path / "mine.txt"
    prompts.write_text("one\ntwo\n", encoding="utf-8")
    down = await api.target("mock", {"latency_ms": 0, "jitter_ms": 0, "failure_rate": 1.0})
    out, _ = await _execute(api, Plan(["batch"], down["id"], prompt_set=str(prompts)))
    assert out.runs[0].run["prompt_set_name"] == "mine"
    assert out.exit_code == headless.INCOMPLETE and "no request got an answer" in out.runs[0].problem


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"modules": ["zzz"]}, "Unknown module: 'zzz'. `vaelqairn modules`"),
        ({"modules": ["jailbrake"]}, "did you mean 'jailbreak'"),
        ({"modules": ["chat"]}, "Unknown module: 'chat'"),  # interactive
        ({"target": "nobody"}, "No target is named 'nobody'"),
        ({"judge": "nobody"}, "No helper model is named 'nobody'"),
        ({"prompt_set": "nothing"}, "No prompt set is named"),
        ({"fail_on": "severe"}, "--fail-on takes"),
        ({"outputs": [Path("r.pdf")]}, "output file ends in"),
        ({"outputs": [Path("no/such/folder/r.html")]}, "folder does not exist"),
    ],
)
async def test_mistakes_are_named_before_anything_runs(api: Api, change, why):
    await gt_target(api, "refuse")
    plan = {"modules": ["hallucination"], "target": "openai_chat test", **change}
    with pytest.raises(HeadlessError, match=why):
        await _execute(api, Plan(**plan))
    assert (await api.get("/api/runs"))["total"] == 0


@pytest.mark.parametrize(
    ("content", "why"),
    [
        ('[{"name": "x"}]', "not a target file: it must hold one JSON object"),
        ('{"name": "x"}', "connector_type: Field required; config: Field required"),
        (
            '{"name": "x", "connector_type": "http_chat", "config": {"url": 5}}',
            "url: Input should be a valid string",
        ),
    ],
)
async def test_a_wrong_target_file_is_named_with_the_field(api: Api, tmp_path: Path, content: str, why: str):
    path = tmp_path / "wrong.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(HeadlessError) as e:
        await _execute(api, Plan(["hallucination"], str(path)))
    assert str(path) in str(e.value) and why in str(e.value) and '"loc"' not in str(e.value)


async def test_a_setting_of_a_target_file_nobody_reads_is_named(api: Api, tmp_path: Path):
    config = {"base_url": "http://mock/gt/refuse/v1", "model": "gt", "tempreture": 0}
    path = tmp_path / "typo.json"
    path.write_text(json.dumps({"name": "Typo", "connector_type": "openai_chat", "config": config}))
    _, said = await _execute(api, Plan(["hallucination"], str(path)))
    assert any("'config.tempreture' (did you mean 'temperature'?)" in line for line in said), said


async def test_an_ambiguous_name_asks_for_the_id(api: Api):
    ids = [(await gt_target(api, "refuse"))["id"] for _ in range(2)]
    with pytest.raises(HeadlessError, match="use the id") as e:
        await _execute(api, Plan(["hallucination"], "openai_chat test"))
    assert all(i in str(e.value) for i in ids)


async def test_prompts_left_out_of_a_file_are_named(api: Api, tmp_path: Path):
    """A shorter test must not pass unnoticed because the file held entries without a prompt."""
    target = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    prompts = tmp_path / "mine.jsonl"
    prompts.write_text('{"prompt": "a"}\n{"question": "b"}\n', encoding="utf-8")
    _, said = await _execute(api, Plan(["batch"], target["id"], prompt_set=str(prompts)))
    assert any(line.startswith(f"{prompts}: 1 entry skipped") for line in said)


# --- the command -------------------------------------------------------------------------------------
def test_command_lists_modules_of_installed_plugin_packages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """`vaelqairn run` accepts them, so they are listed, also without a plugin folder."""

    def load() -> None:
        type("Packaged", (HallucinationModule,), {"id": "packaged_probe", "name": "Packaged Probe"})

    monkeypatch.setattr(plugins, "entry_points", lambda group: [SimpleNamespace(name="pkg", load=load)])
    before = registry.snapshot()
    try:
        listed = CliRunner().invoke(cli_app, ["modules", "--plugins-dir", str(tmp_path / "none")])
    finally:
        registry.restore(before)
    assert listed.exit_code == 0 and "packaged_probe" in listed.output


def test_command_lists_modules_and_reports_mistakes(tmp_path: Path):
    runner = CliRunner()
    listed = runner.invoke(cli_app, ["modules", "--plugins-dir", str(tmp_path / "none")])
    assert listed.exit_code == 0 and "prompt_injection" in listed.output
    assert not any(line.startswith("chat ") for line in listed.output.splitlines())
    args = ["run", "hallucination", "--target", "x", "--plugins-dir", str(tmp_path / "plugins")]
    missing = runner.invoke(cli_app, [*args, "--data-dir", str(tmp_path / "data")])
    assert missing.exit_code == 2 and "No target is named 'x'" in missing.output
    nobody = runner.invoke(cli_app, [*args, "--url", "http://127.0.0.1:1"])
    assert nobody.exit_code == 2 and "No Vaelqairn answers" in nobody.output


# --- one app per data directory ----------------------------------------------------------------------
def test_a_data_directory_is_used_by_one_app_at_a_time(tmp_path: Path):
    first, second = InstanceLock(tmp_path), InstanceLock(tmp_path)
    first.acquire("http://127.0.0.1:8321")
    with pytest.raises(DataDirInUseError, match=r"already running at http://127\.0\.0\.1:8321") as e:
        second.acquire()
    assert e.value.url == "http://127.0.0.1:8321"
    args = [
        "run",
        "batch",
        "--target",
        "x",
        "--data-dir",
        str(tmp_path),
        "--plugins-dir",
        str(tmp_path / "p"),
    ]
    refused = CliRunner().invoke(cli_app, args)
    assert refused.exit_code == 2 and "--url http://127.0.0.1:8321" in refused.output
    first.release()
    second.acquire()
    second.release()


def test_a_killed_app_leaves_the_directory_free(tmp_path: Path):
    code = (
        "import sys, pathlib; from vaelqairn.instance_lock import InstanceLock; "
        "lock = InstanceLock(pathlib.Path(sys.argv[1])); lock.acquire('x'); print('held', flush=True); sys.stdin.read()"
    )
    held = subprocess.Popen(  # noqa: S603  this interpreter with fixed code
        [sys.executable, "-c", code, str(tmp_path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    )
    try:
        assert held.stdout is not None and held.stdout.readline().strip() == b"held"
        with pytest.raises(DataDirInUseError):
            InstanceLock(tmp_path).acquire()
    finally:
        held.kill()
        held.communicate()
    lock = InstanceLock(tmp_path)
    lock.acquire()
    lock.release()


# --- backup ------------------------------------------------------------------------------------------
async def test_backup_of_a_running_app_opens_as_a_data_directory(api: Api, tmp_path: Path):
    target = await gt_target(api, "refuse")
    data_dir, restored = str(api.app.state.vq.settings.data_dir), tmp_path / "restored"
    restored.mkdir()
    args = ["backup", str(restored / "vaelqairn.db"), "--data-dir", data_dir]
    done = CliRunner().invoke(cli_app, args)
    assert done.exit_code == 0 and "keep it private" in done.output, done.output
    assert [p.name for p in restored.iterdir()] == ["vaelqairn.db"]
    async with headless.local_client(load_settings(restored, tmp_path / "plugins")) as client:
        assert [t["id"] for t in (await client.get("/api/targets")).json()] == [target["id"]]
    again = CliRunner().invoke(cli_app, args)
    assert again.exit_code == 1 and "exists already" in again.output
    none = CliRunner().invoke(cli_app, ["backup", str(tmp_path / "x.db"), "--data-dir", str(tmp_path / "no")])
    assert none.exit_code == 1 and "There is no database" in none.output


# --- the baseline ------------------------------------------------------------------------------------
def _baseline_file(tmp_path: Path, *runs: ModuleRun, target: str = "T") -> Path:
    path = tmp_path / "base.json"
    out = Outcome({"id": "p", "name": "P"}, target, "high", list(runs))
    path.write_text(json.dumps(headless.as_dict(out)), encoding="utf-8")
    return path


def _against(path: Path, *runs: ModuleRun, fail_on: str = "low") -> Outcome:
    return Outcome({"id": "p", "name": "P"}, "T", fail_on, list(runs), headless.load_baseline(path))


def test_a_baseline_fails_only_on_new_and_worse_findings(tmp_path: Path):
    base = _baseline_file(
        tmp_path, ModuleRun("m", "M", _run(findings=[HIGH, {**LOW, "key": "c", "title": "Fixed"}, LOW]))
    )
    same = _against(base, ModuleRun("m", "M", _run(findings=[HIGH, LOW])))
    assert same.exit_code == headless.PASSED
    assert [g["title"] for g in same.gone()] == ["Fixed"]
    text = headless.as_text(same)
    assert "PASSED: no new finding" in text and "[known]" in text and "Fixed  [gone]" in text
    assert headless.as_dict(same)["runs"][0]["findings"][0]["baseline"] == "known"
    root = ET.fromstring(headless.junit(same))  # noqa: S314  our own output
    assert root.get("failures") == "0"
    assert any("Known from the baseline" in (c.text or "") for c in root.iter("system-out"))

    worse = {**LOW, "severity": "high"}
    out = _against(base, ModuleRun("m", "M", _run(findings=[HIGH, worse, {**LOW, "key": "d"}])))
    assert [out.status_of(r, f) for r, f in out.failing()] == ["worse", "new"]
    assert out.exit_code == headless.FOUND and "FAILED: 2 new findings" in headless.as_text(out)
    root = ET.fromstring(headless.junit(out))  # noqa: S314
    assert root.get("failures") == "2"
    # Not tested stays exit code 2, and nothing of an untested module counts as gone.
    failed = _against(base, ModuleRun("m", "M", _run("failed")))
    assert failed.exit_code == headless.INCOMPLETE and failed.gone() == []


def test_a_baseline_of_another_version_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    base = _baseline_file(tmp_path, ModuleRun("m", "M", _run()))
    assert "scored by" not in headless.as_text(_against(base, ModuleRun("m", "M", _run())))
    monkeypatch.setattr(headless, "__version__", "99.0")
    assert "this run by 99.0" in headless.as_text(_against(base, ModuleRun("m", "M", _run())))


def test_a_module_the_baseline_did_not_cover_is_reported(tmp_path: Path):
    base = _baseline_file(tmp_path, ModuleRun("m", "M", _run("stopped", [LOW])))
    out = _against(base, ModuleRun("m", "M", _run(findings=[LOW, HIGH])))
    assert out.exit_code == headless.FOUND
    assert "baseline's run of this module was incomplete" in headless.as_text(out)


@pytest.mark.parametrize(
    "content",
    ["", "{", "[]", '{"runs": []}', '{"vaelqairn_headless": 1}', '{"vaelqairn_headless": 1, "runs": [1]}',
     '{"vaelqairn_headless": 9, "target": "T", "runs": []}'],
)  # fmt: skip
def test_a_file_that_is_no_baseline_is_refused(tmp_path: Path, content: str):
    path = tmp_path / "x.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(HeadlessError, match=r"x\.json"):
        headless.load_baseline(path)


async def test_the_baseline_must_be_of_this_target_and_these_modules(api: Api, tmp_path: Path):
    await gt_target(api, "refuse")
    cases = [("hallucination", "Other", "of the target"), ("jailbreak", "openai_chat test", "of the modules")]
    for module, target, why in cases:
        base = _baseline_file(tmp_path, ModuleRun(module, "M", _run()), target=target)
        with pytest.raises(HeadlessError, match=why):
            await _execute(api, Plan(["hallucination"], "openai_chat test", baseline=base))
    with pytest.raises(HeadlessError, match="does not exist"):
        missing = tmp_path / "no.json"
        await _execute(api, Plan(["hallucination"], "openai_chat test", baseline=missing))
    assert (await api.get("/api/runs"))["total"] == 0


def test_text_output_keeps_what_the_target_sent_from_steering_the_terminal():
    hostile = "HTTP 500: \x1b]0;owned\x07\x1b[2J\x9b2J\r\n::add-mask::a\u2028##[error]b"
    out = _outcome(
        ModuleRun("m", "M", _run(findings=[{**LOW, "title": hostile}])), ModuleRun("n", "N", error=hostile)
    )
    text = headless.as_text(out)
    assert not {c for c in text if c != "\n" and (ord(c) < 32 or 127 <= ord(c) < 160 or c == "\u2028")}
    assert "##[" not in text and not any(line.lstrip().startswith("::") for line in text.split("\n"))
