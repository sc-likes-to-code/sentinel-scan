"""
SentinelScan Backend — FastAPI Application
==========================================
Exposes the existing scanner (main.py) over a REST API.

Endpoints:
  POST /api/scans                          — start a new scan
  GET  /api/scans/{scan_id}               — get scan status + results
  GET  /api/scans/{scan_id}/reports/{fmt} — download JSON or CSV report
  GET  /api/demo/scenarios                 — list demo scenarios
  GET  /api/demo/scenarios/{slug}          — get a demo scenario's artifacts
  GET  /api/demo/artifacts/{slug}/{file}  — serve a demo artifact file
  GET  /health                             — health check

Design decisions
----------------
- run_scan() is called directly from main.py — no subprocess.
- Scans run in a ThreadPoolExecutor (blocking I/O, not CPU-bound).
- Scan history is in-memory only; clearly documented.
- Reports are written to backend/scan_reports/<scan_id>/ under server control.
- Demo artifacts are served from backend/demo_artifacts/ as read-only static data.
- Rate limiting: 10 scan requests / minute per IP (slowapi).
- CORS is configured narrowly for the local dev Next.js origin.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, Future
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import sys
# Make main.py importable from the parent directory
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, field_validator
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from main import (
    run_scan,
    validate_url,
    SafetyError,
    TOOL_VERSION,
)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("sentinelscan.backend")

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BACKEND_DIR = Path(__file__).resolve().parent
SCAN_REPORTS_DIR = BACKEND_DIR / "scan_reports"
DEMO_ARTIFACTS_DIR = BACKEND_DIR / "demo_artifacts"
SCAN_REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Rate limiter
# ---------------------------------------------------------------------------
limiter = Limiter(key_func=get_remote_address)

# ---------------------------------------------------------------------------
# In-memory scan store
# ---------------------------------------------------------------------------
# { scan_id: ScanRecord }
_scans: Dict[str, dict] = {}
_executor = ThreadPoolExecutor(max_workers=4)

SCAN_TIMEOUT_MIN = 5
SCAN_TIMEOUT_MAX = 30
SCAN_TIMEOUT_DEFAULT = 10

# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------
app = FastAPI(
    title="SentinelScan API",
    description="REST API for the SentinelScan web security configuration scanner.",
    version=TOOL_VERSION,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]

# CORS — allow the Next.js dev server and same-origin production
ALLOWED_ORIGINS = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


# ---------------------------------------------------------------------------
# Pydantic models
# ---------------------------------------------------------------------------
class ScanRequest(BaseModel):
    url: str
    timeout: int = SCAN_TIMEOUT_DEFAULT
    output: str = "both"

    @field_validator("url")
    @classmethod
    def url_must_be_safe(cls, v: str) -> str:
        try:
            return validate_url(v)
        except SafetyError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("timeout")
    @classmethod
    def timeout_in_range(cls, v: int) -> int:
        if not (SCAN_TIMEOUT_MIN <= v <= SCAN_TIMEOUT_MAX):
            raise ValueError(
                f"timeout must be between {SCAN_TIMEOUT_MIN} and {SCAN_TIMEOUT_MAX} seconds."
            )
        return v

    @field_validator("output")
    @classmethod
    def output_valid(cls, v: str) -> str:
        if v not in ("json", "csv", "both"):
            raise ValueError("output must be 'json', 'csv', or 'both'.")
        return v


# ---------------------------------------------------------------------------
# Scan execution
# ---------------------------------------------------------------------------
def _run_scan_task(scan_id: str, url: str, timeout: int, output: str) -> None:
    """Worker that runs the scan and updates the in-memory record."""
    record = _scans[scan_id]
    record["status"] = "running"
    record["started_at"] = datetime.now(tz=timezone.utc).isoformat()

    try:
        findings, meta = run_scan(url, timeout=timeout)
    except Exception as exc:
        logger.error("Scan %s failed with unhandled exception: %s", scan_id, exc)
        record["status"] = "failed"
        record["error"] = "Scan failed due to an internal error."
        record["finished_at"] = datetime.now(tz=timezone.utc).isoformat()
        return

    # Serialise
    findings_dicts = [asdict(f) for f in findings]
    meta_dict = asdict(meta)

    # Write report files
    report_dir = SCAN_REPORTS_DIR / scan_id
    report_dir.mkdir(parents=True, exist_ok=True)

    written: List[str] = []

    if output in ("json", "both"):
        json_path = report_dir / "report.json"
        data = {"meta": meta_dict, "findings": findings_dicts}
        json_path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        written.append("json")

    if output in ("csv", "both"):
        csv_path = report_dir / "report.csv"
        _write_csv(findings_dicts, meta_dict, str(csv_path))
        written.append("csv")

    record["status"] = "completed"
    record["finished_at"] = datetime.now(tz=timezone.utc).isoformat()
    record["meta"] = meta_dict
    record["findings"] = findings_dicts
    record["available_reports"] = written


def _write_csv(findings: List[dict], meta: dict, path: str) -> None:
    fieldnames = ["id", "check_name", "severity", "finding_type", "title",
                  "evidence", "explanation", "remediation", "limitation"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["# SentinelScan Report"])
        for key, value in meta.items():
            writer.writerow([f"# {key}", str(value)])
        writer.writerow([])
        writer.writerow(fieldnames)
        for f in findings:
            writer.writerow([f.get(col, "") for col in fieldnames])


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------

@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "version": TOOL_VERSION}


@app.post("/api/scans", status_code=202)
@limiter.limit("10/minute")
async def create_scan(request: Request, body: ScanRequest) -> dict:
    """
    Validate the target URL and queue a scan.
    Returns a scan_id immediately; poll GET /api/scans/{scan_id} for status.
    """
    scan_id = str(uuid.uuid4())
    record: dict = {
        "scan_id": scan_id,
        "url": body.url,
        "timeout": body.timeout,
        "output": body.output,
        "status": "queued",
        "queued_at": datetime.now(tz=timezone.utc).isoformat(),
        "started_at": None,
        "finished_at": None,
        "meta": None,
        "findings": None,
        "available_reports": [],
        "error": None,
    }
    _scans[scan_id] = record
    _executor.submit(_run_scan_task, scan_id, body.url, body.timeout, body.output)
    logger.info("Scan %s queued for %s", scan_id, body.url)
    return {"scan_id": scan_id, "status": "queued"}


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str) -> dict:
    """Return scan status and results (when completed)."""
    _validate_scan_id(scan_id)
    record = _scans.get(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return record


@app.get("/api/scans")
async def list_scans() -> dict:
    """Return all scans (summary, no findings body)."""
    summaries = []
    for r in _scans.values():
        summaries.append({
            "scan_id": r["scan_id"],
            "url": r["url"],
            "status": r["status"],
            "queued_at": r["queued_at"],
            "finished_at": r["finished_at"],
            "available_reports": r["available_reports"],
            "finding_counts": _count_findings(r.get("findings")),
        })
    # Most recent first
    summaries.sort(key=lambda x: x["queued_at"], reverse=True)
    return {
        "scans": summaries,
        "persistence_note": (
            "Scan history is stored in server memory only. "
            "It will be lost when the server restarts."
        ),
    }


@app.get("/api/scans/{scan_id}/reports/{fmt}")
async def download_report(scan_id: str, fmt: str) -> Response:
    """Download a JSON or CSV report for a completed scan."""
    _validate_scan_id(scan_id)
    if fmt not in ("json", "csv"):
        raise HTTPException(status_code=400, detail="Format must be 'json' or 'csv'.")

    record = _scans.get(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if record["status"] != "completed":
        raise HTTPException(status_code=409, detail=f"Scan status is '{record['status']}', not completed.")
    if fmt not in record.get("available_reports", []):
        raise HTTPException(status_code=404, detail=f"Report format '{fmt}' was not generated for this scan.")

    report_path = SCAN_REPORTS_DIR / scan_id / f"report.{fmt}"
    if not report_path.exists():
        raise HTTPException(status_code=404, detail="Report file not found on server.")

    # Derive a safe filename from the target URL
    url_hostname = re.sub(r"[^\w\-.]", "_", record.get("url", "scan"))
    ts = (record.get("finished_at") or "").replace(":", "").replace("-", "")[:15]
    filename = f"{url_hostname}_{ts}.{fmt}"

    media_type = "application/json" if fmt == "json" else "text/csv"
    return FileResponse(
        path=str(report_path),
        media_type=media_type,
        filename=filename,
    )


# ---------------------------------------------------------------------------
# Demo routes
# ---------------------------------------------------------------------------

# Scenario registry — sourced from the actual captured report artifacts
DEMO_SCENARIOS = [
    {
        "slug": "default-scan",
        "title": "Default Scan",
        "description": "Run SentinelScan against example.com with default settings (both JSON and CSV output).",
        "command": "python main.py https://example.com",
        "target": "https://example.com",
        "captured_at": "2026-10-21T12:37:26Z",
        "artifacts": {
            "json": "example.com_20261021T123726Z.json",
            "csv":  "example.com_20261021T123726Z.csv",
        },
    },
    {
        "slug": "json-only",
        "title": "JSON Output Only",
        "description": "Run SentinelScan and produce only a JSON report.",
        "command": "python main.py https://example.com --output json",
        "target": "https://example.com",
        "captured_at": "2026-10-21T12:37:49Z",
        "artifacts": {
            "json": "example.com_20261021T123750Z.json",
            "csv":  None,
        },
    },
    {
        "slug": "csv-only",
        "title": "CSV Output Only",
        "description": "Run SentinelScan and produce only a CSV report.",
        "command": "python main.py https://example.com --output csv",
        "target": "https://example.com",
        "captured_at": "2026-10-21T12:37:57Z",
        "artifacts": {
            "json": None,
            "csv":  "example.com_20261021T123758Z.csv",
        },
    },
    {
        "slug": "custom-timeout",
        "title": "Custom Timeout",
        "description": "Run SentinelScan with a 15-second timeout and both report formats.",
        "command": "python main.py https://example.com --output both --timeout 15",
        "target": "https://example.com",
        "captured_at": "2026-10-21T12:37:26Z",
        "artifacts": {
            "json": "example.com_20261021T123726Z.json",
            "csv":  "example.com_20261021T123726Z.csv",
        },
        "note": "This scenario reuses the default-scan captured output — a separate capture with --timeout 15 is not available.",
    },
]

_DEMO_SLUG_MAP = {s["slug"]: s for s in DEMO_SCENARIOS}


def _safe_demo_path(filename: str) -> Path:
    """Resolve a demo artifact filename safely, preventing path traversal."""
    # Only allow filenames matching known safe patterns
    if not re.fullmatch(r"[\w.\-]+\.(json|csv)", filename):
        raise HTTPException(status_code=400, detail="Invalid artifact filename.")
    path = (DEMO_ARTIFACTS_DIR / filename).resolve()
    # Ensure it stays inside the demo directory
    if not str(path).startswith(str(DEMO_ARTIFACTS_DIR.resolve())):
        raise HTTPException(status_code=400, detail="Path traversal rejected.")
    return path


@app.get("/api/demo/scenarios")
async def list_demo_scenarios() -> dict:
    return {"scenarios": DEMO_SCENARIOS}


@app.get("/api/demo/scenarios/{slug}")
async def get_demo_scenario(slug: str) -> dict:
    scenario = _DEMO_SLUG_MAP.get(slug)
    if scenario is None:
        raise HTTPException(status_code=404, detail="Demo scenario not found.")

    result = dict(scenario)

    # Attach JSON artifact content if available
    json_file = scenario["artifacts"].get("json")
    if json_file:
        jp = _safe_demo_path(json_file)
        if jp.exists():
            result["json_content"] = json.loads(jp.read_text(encoding="utf-8"))
        else:
            result["json_content"] = None
            result["json_missing"] = True

    # Attach CSV artifact content if available
    csv_file = scenario["artifacts"].get("csv")
    if csv_file:
        cp = _safe_demo_path(csv_file)
        if cp.exists():
            result["csv_content"] = cp.read_text(encoding="utf-8")
        else:
            result["csv_content"] = None
            result["csv_missing"] = True

    return result


@app.get("/api/demo/artifacts/{filename}")
async def download_demo_artifact(filename: str) -> Response:
    """Serve a captured demo artifact file as a download."""
    path = _safe_demo_path(filename)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Demo artifact not found.")

    media_type = "application/json" if filename.endswith(".json") else "text/csv"
    return FileResponse(path=str(path), media_type=media_type, filename=filename)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _validate_scan_id(scan_id: str) -> None:
    """Reject non-UUID scan IDs to prevent enumeration."""
    if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID format.")


def _count_findings(findings: Optional[List[dict]]) -> dict:
    if not findings:
        return {}
    counts: dict = {}
    for f in findings:
        sev = f.get("severity", "INFO")
        counts[sev] = counts.get(sev, 0) + 1
    return counts
