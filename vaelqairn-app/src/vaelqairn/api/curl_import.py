"""Import a target from a cURL command or a HAR file, then learn how it answers with one real request.

``POST /api/targets/from-curl`` parses the paste (no network), ``POST /api/targets/from-har`` a browser's
recording, from which it also learns how the system answers (no network either). ``POST /api/targets/learn-response``
sends one message through the real connector code path (URL, headers, secrets, body template,
setup requests, TLS) and learns the reply / conversation-id / error paths from the answer; the
learned config is then checked by replaying the captured answer through the connector again, so
what it reports is what runs will do. Creating the target uses the normal ``POST /api/targets``.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import Field

from vaelqairn.api.deps import AppState, bad_request, state
from vaelqairn.browser.har import HarError
from vaelqairn.connectors.curl_import import CurlImportError, analyze_curl
from vaelqairn.engine.har_import import import_har
from vaelqairn.engine.learn import LearnIn, LearnInputError, learn
from vaelqairn.schemas import Strict

router = APIRouter(prefix="/targets", tags=["targets"])


class FromCurlIn(Strict):
    curl: str = Field(..., max_length=5_000_000)
    #: Which request of the paste to import (default: the most chat-like one).
    index: int | None = Field(default=None, ge=0)
    #: Keep (true) or drop (false) headers by name, overriding the defaults.
    keep: dict[str, bool] = Field(default_factory=dict)
    #: A WebSocket request: a frame the page sent for a message (the request itself has no body).
    ws_frame: str | None = Field(default=None, max_length=1_000_000)


@router.post("/from-curl")
async def from_curl(body: FromCurlIn) -> dict[str, Any]:
    try:
        return analyze_curl(body.curl, index=body.index, keep=body.keep, ws_frame=body.ws_frame).to_dict()
    except CurlImportError as e:
        raise bad_request(str(e)) from None
    except ValueError as e:  # e.g. a malformed URL somewhere in the paste: a 400, not a 500
        raise bad_request(f"Could not read the cURL command: {e}") from None
    except RecursionError:  # a JSON body or frame nested thousands of levels deep
        raise bad_request("Could not read the cURL command: its JSON is nested too deeply.") from None


class FromHarIn(Strict):
    #: The parsed HAR file (``{"log": {"entries": […]}}``).
    har: dict[str, Any]
    #: Which request to import, by its ``index`` in the answer's list (default: the most chat-like one).
    index: int | None = Field(default=None, ge=0)
    keep: dict[str, bool] = Field(default_factory=dict)
    #: A text typed into the chat while recording: finds the request that carried it.
    message: str = Field(default="", max_length=10_000)
    ws_frame: str | None = Field(default=None, max_length=1_000_000)


@router.post("/from-har")
async def from_har(body: FromHarIn) -> dict[str, Any]:
    try:
        return await import_har(
            body.har, index=body.index, keep=body.keep, message=body.message, ws_frame=body.ws_frame
        )
    except (CurlImportError, HarError) as e:
        raise bad_request(str(e)) from None
    except ValueError as e:  # e.g. a malformed URL
        raise bad_request(f"Could not read the HAR file: {e}") from None
    except RecursionError:
        raise bad_request("Could not read the HAR file: its JSON is nested too deeply.") from None


@router.post("/learn-response")
async def learn_response(body: LearnIn, st: AppState = Depends(state)) -> dict[str, Any]:
    """Send one message with a draft config and learn the reply / conversation-id / error paths.

    Never fails with a 500: network, TLS, HTTP and parsing problems come back as ``error`` + ``hint``."""
    try:
        return await learn(st.runs.transport, body)
    except LearnInputError as e:
        raise bad_request(str(e)) from None
