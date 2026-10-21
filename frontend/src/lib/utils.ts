export function cn(...classes: (string | undefined | null | false)[]): string {
  return classes.filter(Boolean).join(' ')
}

export function severityColor(severity: string): string {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
      return 'text-red-400 bg-red-950/50 border-red-800'
    case 'HIGH':
      return 'text-orange-400 bg-orange-950/50 border-orange-800'
    case 'MEDIUM':
      return 'text-yellow-400 bg-yellow-950/50 border-yellow-800'
    case 'LOW':
      return 'text-blue-400 bg-blue-950/50 border-blue-800'
    case 'INFO':
      return 'text-green-400 bg-green-950/50 border-green-800'
    default:
      return 'text-gray-400 bg-gray-950/50 border-gray-800'
  }
}

export function severityBadgeColor(severity: string): string {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
      return 'text-red-300 bg-red-900'
    case 'HIGH':
      return 'text-orange-300 bg-orange-900'
    case 'MEDIUM':
      return 'text-yellow-300 bg-yellow-900'
    case 'LOW':
      return 'text-blue-300 bg-blue-900'
    case 'INFO':
      return 'text-green-300 bg-green-900'
    default:
      return 'text-gray-300 bg-gray-800'
  }
}

export function findingTypeLabel(type: string): string {
  switch (type) {
    case 'confirmed':
      return 'Confirmed Issue'
    case 'potential':
      return 'Potential Risk'
    case 'pass':
      return 'Pass'
    case 'error':
      return 'Check Error'
    default:
      return type
  }
}

export function formatDate(iso: string): string {
  const d = new Date(iso)
  return d.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    timeZone: 'UTC',
    timeZoneName: 'short',
  })
}

export function formatTimestamp(iso: string | null): string {
  if (!iso) return 'N/A'
  return formatDate(iso)
}

export function countBySeverity(findings: { severity: string }[]): Record<string, number> {
  const counts: Record<string, number> = {}
  for (const f of findings) {
    const key = f.severity.toUpperCase()
    counts[key] = (counts[key] ?? 0) + 1
  }
  return counts
}
