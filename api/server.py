"""
api/server.py

FastAPI server for TRUSTNET.

Run locally (from the project root):

    uvicorn api.server:app --reload

Endpoints
---------
GET  /api/health                 liveness check
POST /api/investigations         start an investigation -> 202 + job id
GET  /api/investigations/{id}    poll status / fetch result
GET  /api/investigations/{id}/report   download the raw JSON report
GET  /                           web dashboard (static files in web/)

An investigation makes many LLM calls and can take a minute or more, so it
runs in the background and the client polls for the result.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import traceback
import uuid
from collections import OrderedDict
from contextlib import asynccontextmanager
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from investigation_service import run_investigation  # noqa: E402


# ----------------------------------------------------------------------
# Settings (environment variables)
# ----------------------------------------------------------------------

MAX_QUERY_CHARS = int(os.getenv("TRUSTNET_MAX_QUERY_CHARS", "8000"))

# Jobs are kept in memory; the oldest finished ones are dropped past this.
MAX_STORED_JOBS = int(os.getenv("TRUSTNET_MAX_STORED_JOBS", "100"))

# Max investigations waiting in line before new ones are refused (429).
MAX_QUEUED_JOBS = int(os.getenv("TRUSTNET_MAX_QUEUED_JOBS", "10"))

# Comma-separated origins allowed to call the API from a browser, for a
# frontend hosted elsewhere (e.g. "https://trustnet.vercel.app").
# The bundled web/ dashboard is same-origin and needs nothing here.
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv("TRUSTNET_CORS_ORIGINS", "").split(",")
    if origin.strip()
]


# ----------------------------------------------------------------------
# Job store
# ----------------------------------------------------------------------

# One worker: the Coordinator and its shared memory are process-global,
# so investigations run one at a time and others wait in the queue.
_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="investigation")

_jobs: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
_jobs_lock = threading.Lock()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _active_count() -> int:
    return sum(1 for j in _jobs.values() if j["status"] in ("queued", "running"))


def _prune_jobs() -> None:
    """Drop the oldest finished jobs once the store is full."""

    finished = [
        job_id
        for job_id, job in _jobs.items()
        if job["status"] in ("completed", "failed")
    ]

    while len(_jobs) > MAX_STORED_JOBS and finished:
        _jobs.pop(finished.pop(0), None)


def _queue_position(job_id: str) -> Optional[int]:
    """1-based place in line among queued jobs, or None."""

    queued = [jid for jid, j in _jobs.items() if j["status"] == "queued"]

    return queued.index(job_id) + 1 if job_id in queued else None


def _update(job_id: str, **fields: Any) -> None:
    with _jobs_lock:
        if job_id in _jobs:
            _jobs[job_id].update(fields)


def _run_job(job_id: str, query: str) -> None:

    _update(job_id, status="running", started_at=_now())

    try:
        result = run_investigation(query)

        if result.get("ok"):
            _update(job_id, status="completed", finished_at=_now(), result=result)
        else:
            _update(
                job_id,
                status="failed",
                finished_at=_now(),
                result=result,
                error="The coordinator could not complete the investigation.",
            )

    except Exception as exc:  # noqa: BLE001 - report any failure to the client
        traceback.print_exc()
        _update(
            job_id,
            status="failed",
            finished_at=_now(),
            error=f"{type(exc).__name__}: {exc}",
        )


# ----------------------------------------------------------------------
# App
# ----------------------------------------------------------------------

@asynccontextmanager
async def _lifespan(_app: FastAPI):
    yield
    _executor.shutdown(wait=False, cancel_futures=True)


def _json(data: Any, headers: Optional[Dict[str, str]] = None) -> Response:
    """JSON response that tolerates datetimes and other odd values."""

    return Response(
        json.dumps(data, ensure_ascii=False, default=str),
        media_type="application/json",
        headers=headers,
    )


app = FastAPI(
    lifespan=_lifespan,
    title="TRUSTNET API",
    description="Multi-agent cybersecurity investigation API.",
    version="1.0.0",
)

if CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ORIGINS,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )


class InvestigationRequest(BaseModel):
    query: str = Field(
        ...,
        min_length=1,
        description="Email, URL, IOC, alert or incident description.",
    )


@app.get("/api/health")
def health() -> Dict[str, Any]:
    with _jobs_lock:
        active = _active_count()

    return {"status": "ok", "active_investigations": active}


@app.post("/api/investigations", status_code=202)
def create_investigation(body: InvestigationRequest) -> Dict[str, Any]:

    query = body.query.strip()

    if not query:
        raise HTTPException(422, "The investigation request is empty.")

    if len(query) > MAX_QUERY_CHARS:
        raise HTTPException(
            413,
            f"The investigation request is longer than {MAX_QUERY_CHARS} characters.",
        )

    job_id = uuid.uuid4().hex

    with _jobs_lock:

        if _active_count() >= MAX_QUEUED_JOBS:
            raise HTTPException(
                429,
                "Too many investigations are in progress. Try again shortly.",
            )

        _jobs[job_id] = {
            "id": job_id,
            "status": "queued",
            "query": query,
            "created_at": _now(),
            "started_at": None,
            "finished_at": None,
            "result": None,
            "error": None,
        }

        _prune_jobs()

    _executor.submit(_run_job, job_id, query)

    return {"id": job_id, "status": "queued"}


def _get_job(job_id: str) -> Dict[str, Any]:

    with _jobs_lock:
        job = _jobs.get(job_id)

        if job is None:
            raise HTTPException(404, "Investigation not found.")

        snapshot = dict(job)
        snapshot["queue_position"] = _queue_position(job_id)

    return snapshot


@app.get("/api/investigations/{job_id}")
def get_investigation(job_id: str, include_raw: bool = False) -> Response:

    job = _get_job(job_id)

    result = job.get("result")

    if result is not None and not include_raw:
        job["result"] = {k: v for k, v in result.items() if k != "raw"}

    return _json(job)


@app.get("/api/investigations/{job_id}/report")
def download_report(job_id: str) -> Response:

    job = _get_job(job_id)

    if job["status"] != "completed" or not job.get("result"):
        raise HTTPException(409, "The report is not ready yet.")

    return _json(
        job["result"]["raw"],
        headers={
            "Content-Disposition": f'attachment; filename="trustnet_report_{job_id[:8]}.json"'
        },
    )


# Static dashboard last, so /api/* routes take priority.
app.mount(
    "/",
    StaticFiles(directory=ROOT / "web", html=True),
    name="web",
)
