'use client'

import { useState } from 'react'
import { type Finding } from '@/lib/api'
import { findingTypeLabel, severityColor } from '@/lib/utils'
import { SeverityBadge } from '@/components/SeverityBadge'
import { Card, CardContent } from '@/components/ui/card'

interface FindingCardProps {
  finding: Finding
  defaultOpen?: boolean
}

export function FindingCard({ finding, defaultOpen = false }: FindingCardProps) {
  const [open, setOpen] = useState(defaultOpen)
  const isPassOrError = finding.finding_type === 'pass' || finding.finding_type === 'error'

  return (
    <Card className={`border ${severityColor(finding.severity).split(' ').find(c => c.startsWith('border-')) ?? 'border-gray-800'}`}>
      <button
        className="w-full text-left px-4 py-3 flex items-start gap-3 focus:outline-none"
        onClick={() => setOpen(o => !o)}
        aria-expanded={open}
      >
        <div className="flex items-center gap-2 flex-shrink-0 mt-0.5">
          <SeverityBadge severity={finding.severity} />
          <span className="text-xs text-gray-400 border border-gray-700 rounded-full px-2 py-0.5">
            {findingTypeLabel(finding.finding_type)}
          </span>
        </div>
        <span className="flex-1 text-sm font-medium text-gray-100">{finding.title}</span>
        <span className="text-gray-500 text-sm ml-2 flex-shrink-0">{open ? '▲' : '▼'}</span>
      </button>

      {open && (
        <CardContent className="pt-0 pb-4 px-4 flex flex-col gap-3">
          {finding.evidence && (
            <div>
              <p className="text-xs font-semibold text-gray-400 uppercase tracking-wide mb-1">Evidence</p>
              <pre className="text-xs font-mono bg-black/60 text-green-400 rounded p-3 overflow-x-auto whitespace-pre-wrap break-all border border-gray-800">
                {finding.evidence}
              </pre>
            </div>
          )}

          {finding.explanation && (
            <div>
              <p className="text-xs font-semibold text-gray-400 uppercase tracking-wide mb-1">Explanation</p>
              <p className="text-sm text-gray-300 leading-relaxed">{finding.explanation}</p>
            </div>
          )}

          {!isPassOrError && finding.remediation && (
            <div>
              <p className="text-xs font-semibold text-gray-400 uppercase tracking-wide mb-1">Remediation</p>
              <p className="text-sm text-gray-300 leading-relaxed">{finding.remediation}</p>
            </div>
          )}

          {finding.limitation && (
            <div>
              <p className="text-xs font-semibold text-gray-400 uppercase tracking-wide mb-1">Limitation</p>
              <p className="text-sm text-gray-500 leading-relaxed italic">{finding.limitation}</p>
            </div>
          )}
        </CardContent>
      )}
    </Card>
  )
}

export default FindingCard
