"""
tests/test_backend.py
=====================
pytest tests for the SentinelScan FastAPI backend (backend/app.py).

All tests use TestClient (HTTPX-based synchronous client) from FastAPI/Starlette.
No live network calls are made — scanner functions are patched where needed.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

# Ensure parent (SentinelScan/) is on the path so main.py can be imported
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from fastapi.testclient import TestClient
from main import Finding, ScanMeta

# Import app after path setup
from app import app, DEMO_SCENARIOS, _scans

client = TestClient(app)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_findings():
    return [
        Finding(
            id="csp-missing",
            check_name="Content-Security-Policy",
            severity="MEDIUM",
            finding_type="potential",
            title="CSP missing",
            evidence="content-security-policy: <not present>",
            explanation="No CSP.",
            remediation="Add CSP.",
            limitation="Limited.",
        ),
        Finding(
            id="tls-cert-valid",
            check_name="TLS Certificate",
            severity="INFO",
            finding_type="pass",
            title="TLS valid",
            evidence="expires 2027-01-01",
            explanation="Valid.",
            remediation="None.",
            limitation="Trust store only.",
        ),
    ]

def _make_meta(url="https://example.com/"):
    return ScanMeta(
        target_url=url,
        resolved_ips=["93.184.216.34"],
        timestamp_utc="2026-10-21T12:37:26+00:00",
        tool_version="1.0.0",
        completed_checks=["HTTPS Redirect", "TLS Certificate", "Security Headers"],
        skipped_checks=[],
        errors=[],
    )


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


# ---------------------------------------------------------------------------
# POST /api/scans — request validation
# ---------------------------------------------------------------------------

def test_create_scan_rejects_invalid_scheme():
    r = client.post("/api/scans", json={"url": "ftp://example.com"})
    assert r.status_code == 422

def test_create_scan_rejects_private_ip():
    r = client.post("/api/scans", json={"url": "http://192.168.1.1/"})
    assert r.status_code == 422

def test_create_scan_rejects_loopback():
    r = client.post("/api/scans", json={"url": "http://127.0.0.1/"})
    assert r.status_code == 422

def test_create_scan_rejects_timeout_too_low():
    r = client.post("/api/scans", json={"url": "https://example.com", "timeout": 1})
    assert r.status_code == 422

def test_create_scan_rejects_timeout_too_high():
    r = client.post("/api/scans", json={"url": "https://example.com", "timeout": 999})
    assert r.status_code == 422

def test_create_scan_rejects_invalid_output():
    r = client.post("/api/scans", json={"url": "https://example.com", "output": "xml"})
    assert r.status_code == 422

def test_create_scan_rejects_embedded_credentials():
    r = client.post("/api/scans", json={"url": "https://user:pass@example.com"})
    assert r.status_code == 422

def test_create_scan_rejects_missing_url():
    r = client.post("/api/scans", json={})
    assert r.status_code == 422

def test_create_scan_valid_queues_and_returns_scan_id():
    with patch("app.run_scan", return_value=(_make_findings(), _make_meta())):
        r = client.post("/api/scans", json={"url": "https://example.com"})
    assert r.status_code == 202
    data = r.json()
    assert "scan_id" in data
    assert data["status"] == "queued"


# ---------------------------------------------------------------------------
# GET /api/scans/{scan_id} — status and results
# ---------------------------------------------------------------------------

def test_get_scan_invalid_id_format():
    r = client.get("/api/scans/not-a-uuid")
    assert r.status_code == 400

def test_get_scan_not_found():
    r = client.get("/api/scans/00000000-0000-0000-0000-000000000000")
    assert r.status_code == 404

def test_get_scan_returns_completed_scan():
    with patch("app.run_scan", return_value=(_make_findings(), _make_meta())) as mock_run:
        r = client.post("/api/scans", json={"url": "https://example.com", "output": "json"})
    scan_id = r.json()["scan_id"]

    # Wait briefly for the thread to finish
    for _ in range(20):
        r2 = client.get(f"/api/scans/{scan_id}")
        if r2.json().get("status") == "completed":
            break
        time.sleep(0.1)

    data = r2.json()
    assert data["status"] == "completed"
    assert data["findings"] is not None
    assert data["meta"] is not None


# ---------------------------------------------------------------------------
# GET /api/scans — list
# ---------------------------------------------------------------------------

def test_list_scans_returns_persistence_note():
    r = client.get("/api/scans")
    assert r.status_code == 200
    assert "persistence_note" in r.json()

def test_list_scans_includes_queued_scan():
    with patch("app.run_scan", return_value=(_make_findings(), _make_meta())):
        post_r = client.post("/api/scans", json={"url": "https://example.com"})
    scan_id = post_r.json()["scan_id"]
    r = client.get("/api/scans")
    ids = [s["scan_id"] for s in r.json()["scans"]]
    assert scan_id in ids


# ---------------------------------------------------------------------------
# GET /api/scans/{scan_id}/reports/{fmt} — download
# ---------------------------------------------------------------------------

def test_download_report_invalid_format():
    # Use a valid scan ID format but non-existent scan
    r = client.get("/api/scans/00000000-0000-0000-0000-000000000001/reports/xml")
    assert r.status_code == 400

def test_download_report_not_found_scan():
    r = client.get("/api/scans/00000000-0000-0000-0000-000000000002/reports/json")
    assert r.status_code == 404

def test_download_report_json_after_completed_scan(tmp_path):
    """Full cycle: create scan → wait for completion → download JSON report."""
    with patch("app.run_scan", return_value=(_make_findings(), _make_meta())):
        r = client.post("/api/scans", json={"url": "https://example.com", "output": "json"})
    scan_id = r.json()["scan_id"]

    for _ in range(30):
        status_r = client.get(f"/api/scans/{scan_id}")
        if status_r.json().get("status") == "completed":
            break
        time.sleep(0.1)

    dl = client.get(f"/api/scans/{scan_id}/reports/json")
    assert dl.status_code == 200
    assert dl.headers["content-type"].startswith("application/json")
    payload = dl.json()
    assert "meta" in payload
    assert "findings" in payload

def test_download_csv_report_after_completed_scan():
    with patch("app.run_scan", return_value=(_make_findings(), _make_meta())):
        r = client.post("/api/scans", json={"url": "https://example.com", "output": "csv"})
    scan_id = r.json()["scan_id"]

    for _ in range(30):
        status_r = client.get(f"/api/scans/{scan_id}")
        if status_r.json().get("status") == "completed":
            break
        time.sleep(0.1)

    dl = client.get(f"/api/scans/{scan_id}/reports/csv")
    assert dl.status_code == 200
    assert "text/csv" in dl.headers["content-type"]
    assert "SentinelScan Report" in dl.text


# ---------------------------------------------------------------------------
# Demo routes
# ---------------------------------------------------------------------------

def test_list_demo_scenarios_returns_all():
    r = client.get("/api/demo/scenarios")
    assert r.status_code == 200
    data = r.json()
    assert "scenarios" in data
    assert len(data["scenarios"]) == len(DEMO_SCENARIOS)

def test_get_demo_scenario_default_scan():
    r = client.get("/api/demo/scenarios/default-scan")
    assert r.status_code == 200
    data = r.json()
    assert data["slug"] == "default-scan"
    assert data["command"] == "python main.py https://example.com"
    # JSON content should be loaded from real artifact
    assert data.get("json_content") is not None
    assert "findings" in data["json_content"]
    assert "meta" in data["json_content"]

def test_get_demo_scenario_csv_only():
    r = client.get("/api/demo/scenarios/csv-only")
    assert r.status_code == 200
    data = r.json()
    assert data["slug"] == "csv-only"
    assert data.get("csv_content") is not None
    assert "SentinelScan Report" in data["csv_content"]

def test_get_demo_scenario_not_found():
    r = client.get("/api/demo/scenarios/nonexistent-scenario")
    assert r.status_code == 404

def test_demo_artifact_download_json():
    r = client.get("/api/demo/artifacts/example.com_20261021T123726Z.json")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/json")

def test_demo_artifact_download_csv():
    r = client.get("/api/demo/artifacts/example.com_20261021T123726Z.csv")
    assert r.status_code == 200

def test_demo_artifact_path_traversal_rejected():
    # ../../main.py — FastAPI route matches only the last segment after final /
    # The regex rejects anything without a .json/.csv suffix → 400 or 404 are both safe outcomes
    r = client.get("/api/demo/artifacts/../../main.py")
    assert r.status_code in (400, 404, 422), f"Unexpected status {r.status_code}"

def test_demo_artifact_path_traversal_with_slash():
    # URL-encoded slashes: FastAPI decodes before routing; regex rejects non .json/.csv
    r = client.get("/api/demo/artifacts/%2F%2Fetc%2Fpasswd")
    assert r.status_code in (400, 404, 422), f"Unexpected status {r.status_code}"

def test_demo_scenario_does_not_call_run_scan():
    """Viewing a demo scenario must never trigger a live scan."""
    with patch("app.run_scan") as mock_scan:
        client.get("/api/demo/scenarios/default-scan")
        client.get("/api/demo/scenarios/json-only")
        client.get("/api/demo/artifacts/example.com_20261021T123726Z.json")
    mock_scan.assert_not_called()


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------

def test_scanner_exception_results_in_failed_status():
    """If run_scan raises unexpectedly, the scan must be marked failed."""
    with patch("app.run_scan", side_effect=RuntimeError("unexpected")):
        r = client.post("/api/scans", json={"url": "https://example.com"})
    scan_id = r.json()["scan_id"]

    for _ in range(30):
        status_r = client.get(f"/api/scans/{scan_id}")
        if status_r.json().get("status") in ("failed", "completed"):
            break
        time.sleep(0.1)

    assert status_r.json()["status"] == "failed"
    assert status_r.json()["error"] is not None

def test_report_not_available_when_not_generated():
    """Requesting a CSV report when only JSON was generated should 404."""
    with patch("app.run_scan", return_value=(_make_findings(), _make_meta())):
        r = client.post("/api/scans", json={"url": "https://example.com", "output": "json"})
    scan_id = r.json()["scan_id"]

    for _ in range(30):
        if client.get(f"/api/scans/{scan_id}").json().get("status") == "completed":
            break
        time.sleep(0.1)

    dl = client.get(f"/api/scans/{scan_id}/reports/csv")
    assert dl.status_code == 404
