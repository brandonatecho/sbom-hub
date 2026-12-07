import { Badge } from "@/components/ui/badge"
import { TableCell } from "@/components/ui/table"
import type { Project, Source } from "@/lib/api"
import { sourceLocation } from "@/lib/link"
import { sevClass } from "@/lib/severity"

/** Type and Location cells shared by the Sources and Inventory tables. */
export function TypeCell({ source }: { source?: Source }) {
  if (!source)
    return (
      <TableCell className="text-muted-foreground" title="Not created from a source in SBOM Hub (for example uploaded with the CLI)">
        —
      </TableCell>
    )
  return (
    <TableCell>
      <div className="flex flex-wrap gap-1">
        <Badge variant="outline">{source.type}</Badge>
        {source.preferEcho && <Badge variant="secondary">prefer echo</Badge>}
      </div>
    </TableCell>
  )
}

export function LocationCell({ source }: { source?: Source }) {
  if (!source) return <TableCell className="text-muted-foreground">—</TableCell>
  const loc = sourceLocation(source)
  return (
    <TableCell className="max-w-64 truncate font-mono text-xs" title={loc}>
      {loc}
    </TableCell>
  )
}

/** Vulnerabilities cell from Dependency-Track project metrics. */
export function VulnCell({ project, metrics }: { project?: Project; metrics?: NonNullable<Project["metrics"]> }) {
  const m = metrics ?? project?.metrics
  if (!m) return <TableCell className="text-muted-foreground" title="Not uploaded yet, or still being analysed">—</TableCell>
  if (!m.vulnerabilities) return <TableCell className="text-muted-foreground">none found</TableCell>
  const parts: [string, number, string][] = [
    ["Critical", m.critical, sevClass.CRITICAL],
    ["High", m.high, sevClass.HIGH],
    ["Medium", m.medium, sevClass.MEDIUM],
    ["Low", m.low, sevClass.LOW],
  ]
  return (
    <TableCell>
      <div className="flex flex-wrap gap-1">
        {parts.filter(([, n]) => n > 0).map(([label, n, cls]) => (
          <span key={label} title={`${n} ${label.toLowerCase()}`} className={`rounded-full px-2 py-0.5 text-xs font-medium ${cls}`}>
            {n} {label}
          </span>
        ))}
      </div>
    </TableCell>
  )
}
