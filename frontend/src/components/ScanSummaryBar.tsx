'use client'

import { type Finding } from '@/lib/api'
import { countBySeverity, severityBadgeColor } from '@/lib/utils'

const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

interface ScanSummaryBarProps {
  findings?: Finding[]
  // Legacy prop accepted for compatibility with older call sites
  summary?: {
    total?: number
    by_severity?: Record<string, number>
  }
}

export function ScanSummaryBar({ findings, summary }: ScanSummaryBarProps) {
  // Resolve counts from either source
  let counts: Record<string, number> = {}
  let total = 0

  if (findings && findings.length > 0) {
    counts = countBySeverity(findings)
    total = findings.length
  } else if (summary?.by_severity) {
    counts = Object.fromEntries(
      Object.entries(summary.by_severity).map(([k, v]) => [k.toUpperCase(), v])
    )
    total = summary.total ?? Object.values(counts).reduce((a, b) => a + b, 0)
  }

  const entries = SEVERITY_ORDER.filter(s => (counts[s] ?? 0) > 0)

  if (entries.length === 0) {
    return (
      <div className="text-sm text-gray-500 italic">No findings to summarise.</div>
    )
  }

  return (
    <div className="flex flex-wrap gap-2 items-center">
      {entries.map(severity => (
        <span
          key={severity}
          className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold ${severityBadgeColor(severity)}`}
        >
          {severity}
          <span className="bg-black/20 rounded-full px-1.5 py-0.5 text-xs font-bold">
            {counts[severity]}
          </span>
        </span>
      ))}
      <span className="text-xs text-gray-500 ml-1">
        {total} total finding{total !== 1 ? 's' : ''}
      </span>
    </div>
  )
}

export default ScanSummaryBar
