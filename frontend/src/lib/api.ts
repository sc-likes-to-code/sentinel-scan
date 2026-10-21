export const API_BASE = 'http://localhost:8000'

// ---------------------------------------------------------------------------
// Types — match backend response shapes exactly
// ---------------------------------------------------------------------------

export interface Finding {
  id: string
  check_name: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
  finding_type: 'confirmed' | 'potential' | 'pass' | 'error'
  title: string
  evidence: string
  explanation: string
  remediation: string
  limitation: string
}

export interface ScanMeta {
  target_url: string
  resolved_ips: string[]
  timestamp_utc: string
  tool_version: string
  completed_checks: string[]
  skipped_checks: string[]
  errors: string[]
}

export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed'

export interface ScanRecord {
  scan_id: string
  url: string
  timeout: number
  output: string
  status: ScanStatus
  queued_at: string
  started_at: string | null
  finished_at: string | null
  meta: ScanMeta | null
  findings: Finding[] | null
  available_reports: string[]
  error: string | null
}

export interface ScanSummary {
  scan_id: string
  url: string
  status: ScanStatus
  queued_at: string
  finished_at: string | null
  available_reports: string[]
  finding_counts: Record<string, number>
}

export interface DemoScenario {
  slug: string
  title: string
  description: string
  command: string
  target: string
  captured_at: string
  artifacts: { json: string | null; csv: string | null }
  note?: string
  json_content?: Record<string, unknown>
  csv_content?: string
  json_missing?: boolean
  csv_missing?: boolean
}

export interface ScanRequest {
  url: string
  timeout?: number
  output?: string
}

// ---------------------------------------------------------------------------
// Internal fetch helper
// ---------------------------------------------------------------------------

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let detail = res.statusText
    try {
      const body = await res.json()
      if (body?.detail) detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail)
    } catch {
      // ignore parse error
    }
    throw new Error(detail)
  }
  return res.json() as Promise<T>
}

// ---------------------------------------------------------------------------
// Scan API
// ---------------------------------------------------------------------------

export async function createScan(req: ScanRequest): Promise<{ scan_id: string; status: string }> {
  const res = await fetch(`${API_BASE}/api/scans`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: req.url,
      timeout: req.timeout ?? 10,
      output: req.output ?? 'both',
    }),
  })
  return handleResponse<{ scan_id: string; status: string }>(res)
}

export async function getScan(scanId: string): Promise<ScanRecord> {
  const res = await fetch(`${API_BASE}/api/scans/${scanId}`)
  return handleResponse<ScanRecord>(res)
}

export async function listScans(): Promise<{ scans: ScanSummary[]; persistence_note: string }> {
  const res = await fetch(`${API_BASE}/api/scans`)
  return handleResponse<{ scans: ScanSummary[]; persistence_note: string }>(res)
}

/** Returns a direct download URL string (not async) */
export function getReportUrl(scanId: string, fmt: 'json' | 'csv'): string {
  return `${API_BASE}/api/scans/${scanId}/reports/${fmt}`
}

// ---------------------------------------------------------------------------
// Demo API
// ---------------------------------------------------------------------------

export async function getDemoScenarios(): Promise<{ scenarios: DemoScenario[] }> {
  const res = await fetch(`${API_BASE}/api/demo/scenarios`)
  return handleResponse<{ scenarios: DemoScenario[] }>(res)
}

export async function getDemoScenario(slug: string): Promise<DemoScenario> {
  const res = await fetch(`${API_BASE}/api/demo/scenarios/${slug}`)
  return handleResponse<DemoScenario>(res)
}

/** Returns a direct URL to a demo artifact file (not async) */
export function getDemoArtifactUrl(filename: string): string {
  return `${API_BASE}/api/demo/artifacts/${encodeURIComponent(filename)}`
}
