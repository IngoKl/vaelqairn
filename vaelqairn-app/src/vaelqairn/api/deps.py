"""Shared API dependencies."""

from __future__ import annotations

import asyncio
import json
import re
import tempfile
import zipfile
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass, field
from typing import IO, Annotated, Any
from urllib.parse import quote

from fastapi import HTTPException, Path, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import ColumnElement, Select, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute, defer

from vaelqairn.autopilot.manager import AutopilotManager
from vaelqairn.db import Database
from vaelqairn.engine.chat import ChatManager
from vaelqairn.engine.runner import RunManager
from vaelqairn.helper_benchmark import HelperBenchmarks
from vaelqairn.models import LIGHT_RESULT_OPTIONS, Finding, Project, Result, Run
from vaelqairn.plugins import PluginLoad
from vaelqairn.project_scope import ProjectNotFoundError, resolve_project
from vaelqairn.prompts.sets import PromptSetError, create_prompt_set
from vaelqairn.schemas import SQLITE_INT_MAX, ProjectOut, PromptSetIn, PromptSetOut
from vaelqairn.serialize import finding_dict, project_view, prompt_set_dict, result_dict, run_dict
from vaelqairn.settings import Settings
from vaelqairn.util import jsonable

#: Load options for result listings that don't return the raw traffic (``result_dict(full=False)``).
WITHOUT_TRAFFIC = (*LIGHT_RESULT_OPTIONS, defer(Result.response_headers))


@dataclass
class AppState:
    """What every request handler reaches through ``Depends(state)``."""

    settings: Settings
    db: Database
    runs: RunManager
    chat: ChatManager
    autopilot: AutopilotManager
    benchmarks: HelperBenchmarks
    plugins: list[PluginLoad] = field(default_factory=list)


def state(request: Request) -> AppState:
    return request.app.state.vq


#: A result id that fits the database column: a larger one is a 422, not an overflow in the query.
ResultId = Annotated[int, Path(ge=-SQLITE_INT_MAX, le=SQLITE_INT_MAX)]


def not_found(what: str = "Not found") -> HTTPException:
    return HTTPException(status_code=404, detail=what)


def bad_request(detail: Any) -> HTTPException:
    return HTTPException(status_code=400, detail=detail)


#: The JSON escape of a UTF-16 surrogate (``\ud83d``): only a body with one can hold a lone surrogate.
_SURROGATE_ESCAPE = re.compile(rb"\\u[dD][89a-fA-F]")


async def well_formed_text(request: Request) -> None:
    """Refuse a JSON body that holds a lone UTF-16 surrogate (``"\\ud83d"``: half of an emoji, e.g. from
    text cut through one). Such text cannot be encoded as UTF-8: SQLite refuses it in a text column,
    and once stored in a JSON column every later response that includes it fails. Applied to the whole
    API (``api_router``); recorded responses and imported files are cleaned instead (``util.jsonable``)."""
    if getattr(request.scope.get("route"), "body_field", None) is None:
        return  # no parsed body: nothing was read (e.g. a raw file upload, which passes as it is)
    if not _SURROGATE_ESCAPE.search(await request.body()):
        return
    try:
        json.dumps(await request.json(), ensure_ascii=False).encode()
    except UnicodeEncodeError:
        raise bad_request(
            "The request contains a broken character (half of an emoji or another lone UTF-16 "
            "surrogate). Remove it and try again."
        ) from None
    except ValueError:  # not JSON after all: the endpoint's own validation answers
        return


async def get_or_404[M](s: AsyncSession, model: type[M], key: Any, what: str) -> M:
    """The row of ``model`` with that primary key, or an HTTP 404 "<what> not found": how every endpoint
    answers an id in its path that names nothing."""
    row = await s.get(model, key)
    if row is None:
        raise not_found(f"{what} not found")
    return row


async def body_project(s: AsyncSession, project_id: str | None, *, required: bool = False) -> Project:
    """The project a request body names, or an HTTP 400: an unknown id in a body is a bad request, as for
    every other id a body names (target, prompt set, run, result); 404 is for the path. Without an id it
    is the General project, unless the body has to name one (``required``)."""
    if required and not project_id:
        raise bad_request("Project not found")
    try:
        return await resolve_project(s, project_id)
    except ProjectNotFoundError as e:
        raise bad_request(str(e)) from e


async def finding_out(s: AsyncSession, f: Finding) -> dict[str, Any]:
    """A finding as the finding endpoints answer (with the name of its run)."""
    run = await s.get(Run, f.run_id) if f.run_id else None
    return finding_dict(f, run.name if run else None)


async def project_out(st: AppState, project_id: str) -> ProjectOut:
    """The project with its stats and report memberships, as the project endpoints answer (404 if it
    doesn't exist)."""
    async with st.db.session() as s:
        view = await project_view(s, project_id)
    if view is None:
        raise not_found("Project not found")
    return ProjectOut.model_validate(view)


async def add_prompt_set(st: AppState, body: PromptSetIn) -> PromptSetOut:
    """Create a prompt set (a new one, an imported file, a generated set) and answer with it; an invalid
    set is a 400. Text parsed from a file or written by a model may hold lone surrogates, which become
    U+FFFD here as in recorded responses (stored as they are, the set could never be read again)."""
    body = PromptSetIn.model_validate(jsonable(body))
    async with st.db.write() as s:
        try:
            ps = await create_prompt_set(s, body)
        except PromptSetError as e:
            raise bad_request(str(e)) from e
        return PromptSetOut(**prompt_set_dict(ps, with_prompts=True))


async def read_upload(request: Request, max_bytes: int) -> bytes:
    """The raw file a request carries as its body: a 413 for more than ``max_bytes`` (refused before the
    body is read when the client declares its length), a 400 for an empty one."""
    too_large = HTTPException(413, f"File too large (max {max_bytes // 1_000_000} MB)")
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > max_bytes:
        raise too_large
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > max_bytes:
            raise too_large
    if not data:
        raise bad_request("The file is empty")
    return bytes(data)


def contains_text(text: str, *columns: InstrumentedAttribute[Any]) -> ColumnElement[bool]:
    """Match a literal substring in any column, ignoring Unicode case differences."""
    needle = text.casefold()
    return or_(*(func.instr(func.casefold(col), needle) > 0 for col in columns))


def safe_filename(name: str, fallback: str = "run") -> str:
    """``name`` as a short download file stem (letters, digits, ``-`` and ``_``)."""
    return "".join(c if c.isalnum() or c in "-_" else "_" for c in name)[:60].strip("_") or fallback


def sse_event(data: dict[str, Any]) -> str:
    """One Server-Sent Events message carrying ``data`` as JSON."""
    return f"data: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"


#: Seconds without an event before a comment line keeps the connection (and its proxies) from idling out.
SSE_KEEP_ALIVE_S = 15


async def sse_live(
    request: Request, queue: asyncio.Queue[dict[str, Any]], is_last: Callable[[dict[str, Any]], bool]
) -> AsyncIterator[str]:
    """The events of a hub subscription as Server-Sent Events, until one ``is_last`` or the client is
    gone; a keep-alive comment whenever nothing happens for a while."""
    while not await request.is_disconnected():
        try:
            event = await asyncio.wait_for(queue.get(), timeout=SSE_KEEP_ALIVE_S)
        except TimeoutError:
            yield ": keep-alive\n\n"
            continue
        yield sse_event(event)
        if is_last(event):
            break


def sse_response(events: AsyncIterator[str]) -> StreamingResponse:
    """A streamed ``text/event-stream`` response that proxies must not buffer."""
    return StreamingResponse(
        events,
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def attachment(filename: str) -> dict[str, str]:
    """A download header. HTTP headers are latin-1, so a name such as "测试" needs the RFC 6266
    ``filename*`` form (with an ASCII fallback); writing it raw would crash the response."""
    fallback = "".join(c if c.isascii() and (c.isalnum() or c in "-_.") else "_" for c in filename)
    header = f'attachment; filename="{fallback or "download"}"'
    if fallback != filename:
        header += f"; filename*=UTF-8''{quote(filename, safe='')}"
    return {"Content-Disposition": header}


#: Rows turned into objects per step: each step is short enough not to freeze the event loop.
ROW_BATCH = 250


async def scalar_batches(s: AsyncSession, stmt: Select[Any]) -> AsyncIterator[Sequence[Any]]:
    """The scalars of ``stmt`` in batches of :data:`ROW_BATCH`, yielding to the event loop between them
    (``execute().scalars().all()`` builds every object in one go, seconds for a large run)."""
    result = await s.stream(stmt.execution_options(yield_per=ROW_BATCH))
    async for part in result.scalars().partitions(ROW_BATCH):
        yield part
        await asyncio.sleep(0)


async def result_dicts(s: AsyncSession, stmt: Select[Any], *, full: bool = False) -> list[dict[str, Any]]:
    """The results ``stmt`` selects as :func:`result_dict` s."""
    return [result_dict(r, full=full) async for part in scalar_batches(s, stmt) for r in part]


async def load_run(
    st: AppState, run_id: str, *, limit: int | None = None, full: bool = True
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """A run and its results (``limit``: only the first results, e.g. for a report sample;
    ``rd["result_count"]`` always holds the total)."""
    async with st.db.session() as s:
        run = await s.get(Run, run_id)
        if run is None:
            raise not_found("Run not found")
        rd = run_dict(run)
        rd["prompt_snapshot"] = run.prompt_snapshot
        rd["result_count"] = (
            await s.execute(select(func.count()).select_from(Result).where(Result.run_id == run_id))
        ).scalar_one()
        q = select(Result).where(Result.run_id == run_id).order_by(Result.seq, Result.id)
        if not full:
            q = q.options(*WITHOUT_TRAFFIC)
        if limit is not None:
            q = q.limit(limit)
        results = await result_dicts(s, q, full=full) if limit != 0 else []
    return rd, results


#: ZIP exports stay in memory up to this size, then spill to a temporary file.
SPOOL_BYTES = 32 * 1024 * 1024
#: Fastest deflate level: compression is most of an export's time, and the default level saves little.
ZIP_LEVEL = 1


async def zip_download(build: Any, filename: str) -> StreamingResponse:
    """Build a ZIP with ``await build(zf)`` and stream it out. ``build`` should do its heavy writing
    (compression, Parquet) in a worker thread, so live run events keep flowing meanwhile."""

    async def write(spool: IO[bytes]) -> None:
        with zipfile.ZipFile(spool, "w", zipfile.ZIP_DEFLATED, compresslevel=ZIP_LEVEL) as zf:
            await build(zf)

    return await spooled_download(write, filename, "application/zip")


async def spooled_download(write: Any, filename: str, media_type: str) -> StreamingResponse:
    """Write a file with ``await write(file)`` into a spooled temporary file and stream it out; the
    read-out happens in a worker thread."""
    # Not a context manager: the file outlives this function and is closed once streamed.
    spool = tempfile.SpooledTemporaryFile(max_size=SPOOL_BYTES)  # noqa: SIM115
    try:
        await write(spool)
        spool.seek(0)
    except BaseException:
        spool.close()
        raise

    async def chunks() -> AsyncIterator[bytes]:
        try:
            while chunk := await asyncio.to_thread(spool.read, 1 << 20):
                yield chunk
        finally:
            spool.close()

    return StreamingResponse(chunks(), media_type=media_type, headers=attachment(filename))
