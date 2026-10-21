import { Badge } from '@/components/ui/badge'
import { severityBadgeColor } from '@/lib/utils'

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <Badge className={severityBadgeColor(severity)}>
      {severity}
    </Badge>
  )
}
