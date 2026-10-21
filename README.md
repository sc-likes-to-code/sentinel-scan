# SentinelScan

**Automated Web Security Configuration Scanner**
IBM SkillsBuild Cyber Security 2026 — Course Project

---

## Overview

SentinelScan is a Python + web application that audits **authorised** websites for common HTTP security misconfigurations and basic TLS certificate issues. It performs read-only HTTP GET requests and inspects response headers and the TLS certificate. It does not exploit vulnerabilities, enumerate paths, or attempt authentication.

> **Authorised use only.** Only scan websites you own or have explicit written permission to test.

---

## Project Architecture

```
SentinelScan/
├── main.py                          # Core Python scanner — all check logic
├── requirements.txt                 # All Python runtime deps (scanner + backend)
├── README.md
├── CybersecurityProjectReport.docx
├── tests/
│   └── test_scanner.py              # 89 pytest tests for the scanner
├── reports/                         # CLI-generated reports + demo artifacts
│   ├── example.com_20261021T123726Z.json
│   ├── example.com_20261021T123726Z.csv
│   ├── example.com_20261021T123750Z.json
│   └── example.com_20261021T123758Z.csv
├── backend/
│   ├── app.py                       # FastAPI application
│   ├── demo_artifacts/              # Captured demo report files (served read-only)
│   ├── scan_reports/                # Per-scan generated reports (server-managed)
│   └── tests/
│       └── test_backend.py          # 30 pytest tests for the API
└── frontend/
    ├── src/
    │   ├── app/                     # Next.js App Router pages
    │   │   ├── page.tsx             # Dashboard / Home
    │   │   ├── scan/page.tsx        # Scan Workspace
    │   │   ├── scan/[scanId]/results/page.tsx  # Scan Results
    │   │   ├── history/page.tsx     # Scan History
    │   │   ├── demo/page.tsx        # Demo Lab
    │   │   └── help/page.tsx        # Help / Documentation
    │   ├── components/              # Reusable React components
    │   └── lib/                     # API client and utilities
    └── package.json
```

---

## Prerequisites

| Tool | Version |
|---|---|
| Python | 3.10+ |
| Node.js | 18+ (tested: 24.18.1) |
| npm | 9+ |

---

## Installation

### 1. Python dependencies (scanner + backend)

```bash
cd SentinelScan
pip install -r requirements.txt
pip install pytest httpx  # dev/test only
```

### 2. Frontend dependencies

```bash
cd SentinelScan/frontend
npm install
```

---

## Running the Application

### Start the backend

```bash
cd SentinelScan
python -m uvicorn backend.app:app --reload --port 8000
```

The API will be available at `http://localhost:8000`.
Interactive API docs: `http://localhost:8000/api/docs`

### Start the frontend (development)

```bash
cd SentinelScan/frontend
npm run dev
```

Open `http://localhost:3000` in your browser.

### Production frontend build

```bash
cd SentinelScan/frontend
npm run build
npm start
```

---

## CLI Usage

The original CLI remains fully functional:

```bash
cd SentinelScan
python main.py https://example.com
python main.py https://example.com --output json
python main.py https://example.com --output csv
python main.py https://example.com --output both --timeout 15
python main.py --help
```

CLI options:

| Flag | Default | Description |
|---|---|---|
| `--output` | `both` | Report format: `json`, `csv`, or `both` |
| `--report-dir` | `./reports` | Directory for report files |
| `--timeout` | `10` | Request timeout in seconds (5–30) |

---

## API Endpoints

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/scans` | Validate and queue a scan |
| `GET` | `/api/scans/{scan_id}` | Get scan status and results |
| `GET` | `/api/scans` | List all scans (in-memory only) |
| `GET` | `/api/scans/{scan_id}/reports/{fmt}` | Download JSON or CSV report |
| `GET` | `/api/demo/scenarios` | List demo scenarios |
| `GET` | `/api/demo/scenarios/{slug}` | Get scenario with artifact content |
| `GET` | `/api/demo/artifacts/{filename}` | Download a demo artifact file |
| `GET` | `/health` | Health check |

### POST /api/scans body

```json
{
  "url": "https://example.com",
  "timeout": 10,
  "output": "both"
}
```

`timeout` must be between 5 and 30 seconds. `output` must be `json`, `csv`, or `both`.

---

## Running Tests

### All tests

```bash
cd SentinelScan
python -m pytest tests/test_scanner.py backend/tests/test_backend.py -v
```

Expected: **119 passed** (89 scanner + 30 backend).

### Scanner tests only

```bash
python -m pytest tests/test_scanner.py -v
```

### Backend tests only

```bash
python -m pytest backend/tests/test_backend.py -v
```

### Frontend type check and build

```bash
cd SentinelScan/frontend
npx tsc --noEmit   # 0 errors
npm run build      # production build
```

---

## Website Pages

| Page | URL | Description |
|---|---|---|
| Dashboard | `/` | Hero, quick scan form, check overview |
| Scan Workspace | `/scan` | Configure and start a live scan |
| Scan Results | `/scan/{id}/results` | Live-polling results with findings |
| Scan History | `/history` | All scans from current server session |
| Demo Lab | `/demo` | Captured terminal commands and real report artifacts |
| Help | `/help` | Check explanations, CLI reference, limitations |

---

## Demo Lab

The Demo Lab showcases **genuine captured artifacts** from real SentinelScan runs against `example.com` on 2026-10-21. Four scenarios are available:

| Scenario | Artifacts |
|---|---|
| Default Scan | `example.com_20261021T123726Z.json` + `.csv` |
| JSON Only | `example.com_20261021T123750Z.json` |
| CSV Only | `example.com_20261021T123758Z.csv` |
| Custom Timeout | Reuses default scan artifacts (noted on the page) |

Demo artifacts are served from `backend/demo_artifacts/` as read-only static files. Viewing the Demo Lab **never** triggers a live scan.

To add new captured examples:
1. Run the scanner: `python main.py <URL> --output both`
2. Copy the generated files to `backend/demo_artifacts/`
3. Add a new entry to the `DEMO_SCENARIOS` list in `backend/app.py`

---

## Report Storage and History

- Scan reports are written to `backend/scan_reports/<scan_id>/report.{json,csv}` under server control.
- Scan history is stored **in server memory only** — it is lost when the server restarts.
- The history page displays a prominent notice about this limitation.
- To add durable persistence, replace the `_scans` dict in `backend/app.py` with a database (e.g. SQLite via `aiosqlite`).

---

## Security Limitations

1. **Configuration signals only** — cannot detect SQL injection, XSS, authentication weaknesses, or application-layer flaws.
2. **Single path** — only the user-supplied URL path is inspected.
3. **TLS trust store** — uses the OS trust store; internal CA certificates may appear as failures.
4. **No revocation check** — OCSP/CRL status is not inspected.
5. **No CSP policy audit** — CSP presence is detected but directives are not analysed.
6. **DNS rebinding window (TLS)** — the TLS check opens its own socket; a theoretical window exists with adversarially controlled DNS.
7. **In-memory scan history** — lost on server restart.
8. **Rate limiting** — 10 scan requests per minute per IP (slowapi). Insufficient for production at scale; consider a proper WAF or API gateway.
9. **CORS** — backend allows only `localhost:3000` by default. Update `ALLOWED_ORIGINS` in `backend/app.py` before deploying publicly.

---

## Safe Deployment Notes

For any public deployment:
- Run behind a reverse proxy (nginx, Caddy) with TLS.
- Restrict egress from the backend host to prevent SSRF to internal services.
- Update `ALLOWED_ORIGINS` in `backend/app.py` to your actual frontend domain.
- Consider replacing in-memory scan state with a persistent store.
- Review and tighten rate limits.
- Do not expose the backend directly to the internet without authentication.

---

## References

1. OWASP Secure Headers Project — https://owasp.org/www-project-secure-headers/
2. MDN HTTP Headers — https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers
3. RFC 6797 — HSTS — https://datatracker.ietf.org/doc/html/rfc6797
4. W3C CORS Specification — https://fetch.spec.whatwg.org/#cors-protocol
5. Python ssl module — https://docs.python.org/3/library/ssl.html
6. FastAPI — https://fastapi.tiangolo.com/
7. Next.js — https://nextjs.org/
8. Let's Encrypt — https://letsencrypt.org/
