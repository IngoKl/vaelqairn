from __future__ import annotations

import asyncio
import json
import shutil
from collections.abc import AsyncIterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest

from vaelqairn import first_run
from vaelqairn.app import create_app
from vaelqairn.db import Database
from vaelqairn.devtools.mock_common import MockConfig
from vaelqairn.devtools.mock_server import create_mock_app
from vaelqairn.plugins import load_builtins, load_plugin_file
from vaelqairn.settings import Settings

ROOT = Path(__file__).resolve().parents[1]
PLUGINS = ROOT / "plugins"
FINAL = {"completed", "failed", "cancelled", "stopped", "interrupted"}

load_builtins()
load_plugin_file(PLUGINS / "support_bot_example.py")


@pytest.fixture(autouse=True)
def _no_env_file(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """Commands under test must not load the developer's own .env (keys, data directory)."""
    monkeypatch.setattr(first_run, "ENV_FILE", tmp_path_factory.getbasetemp() / "no.env")


def fast_mock_config(**overrides: Any) -> MockConfig:
    # No simulated delays: on Windows every asyncio sleep rounds up to ~15.6 ms, per streamed word.
    # Tests that need timing pass their own values.
    base = {"latency_ms": 0, "chunk_delay_ms": 0, "support_latency_ms": 0, "seed": 1}
    base.update(overrides)
    return MockConfig(**base)


@pytest.fixture
def mock_cfg() -> MockConfig:
    return fast_mock_config()


@pytest.fixture
def mock_app(mock_cfg: MockConfig):
    return create_mock_app(mock_cfg)


@pytest.fixture
def transport(mock_app) -> httpx.ASGITransport:
    return httpx.ASGITransport(app=mock_app)


class Api:
    """Thin helper around the Vaelqairn API for tests."""

    def __init__(self, client: httpx.AsyncClient, app):
        self.client = client
        self.app = app

    async def post(self, url: str, body: Any = None, expect: int = 200) -> Any:
        r = await self.client.post(url, json=body)
        assert r.status_code == expect, r.text
        return r.json() if r.headers.get("content-type", "").startswith("application/json") else r

    async def get(self, url: str, expect: int = 200, **params: Any) -> Any:
        r = await self.client.get(url, params=params)
        assert r.status_code == expect, r.text
        return r.json() if r.headers.get("content-type", "").startswith("application/json") else r

    async def target(self, connector_type: str, config: dict[str, Any], **defaults: Any) -> dict[str, Any]:
        return await self.post(
            "/api/targets",
            {
                "name": f"{connector_type} test",
                "connector_type": connector_type,
                "config": config,
                "defaults": defaults or {},
            },
        )

    async def prompt_set(self, prompts: list[Any], **kw: Any) -> dict[str, Any]:
        items = [{"turns": p if isinstance(p, list) else [p]} for p in prompts]
        return await self.post("/api/prompt-sets", {"name": kw.pop("name", "set"), "prompts": items, **kw})

    async def run(
        self, module: str, target_id: str, prompt_set_id: str | None = None, **kw: Any
    ) -> dict[str, Any]:
        body = {"module": module, "target_id": target_id, "prompt_set_id": prompt_set_id, **kw}
        run = await self.post("/api/runs", body)
        await asyncio.wait_for(self.app.state.vq.runs.wait(run["id"]), timeout=60)
        run = await self.get(f"/api/runs/{run['id']}")
        assert run["status"] in FINAL
        return run

    async def results(self, run_id: str, full: bool = False) -> list[dict[str, Any]]:
        data = await self.get(f"/api/runs/{run_id}/results", full=str(full).lower())
        return data["items"]


@pytest.fixture(scope="session")
def empty_db(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """An initialized, empty database, built once per session: creating the schema costs every
    ``api`` test tens of milliseconds, copying the file almost nothing."""
    path = tmp_path_factory.mktemp("empty-db") / "vaelqairn.db"

    async def build() -> None:
        db = Database(path)
        await db.init()
        await db.dispose()

    # A thread of its own: a session fixture may be set up while a test's event loop is running.
    with ThreadPoolExecutor(1) as pool:
        pool.submit(asyncio.run, build()).result()
    return path


def seed_data_dir(data_dir: Path, empty_db: Path) -> Path:
    """``data_dir`` holding a copy of ``empty_db`` (``Database.init`` still checks and migrates it)."""
    data_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(empty_db, data_dir / "vaelqairn.db")
    return data_dir


@pytest.fixture
async def api(tmp_path: Path, transport: httpx.ASGITransport, empty_db: Path) -> AsyncIterator[Api]:
    settings = Settings(data_dir=seed_data_dir(tmp_path / "data", empty_db), plugins_dir=PLUGINS)
    app = create_app(settings, transport=transport)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://vq") as client,
    ):
        yield Api(client, app)


def parse_sse(text: str) -> list[dict[str, Any]]:
    return [
        json.loads(line.removeprefix("data: "))
        for block in text.split("\n\n")
        for line in block.splitlines()
        if line.startswith("data: ")
    ]
