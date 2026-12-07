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

/** Tag pills; clicking any of them (or the + button) opens the tag editor. */
export function TagPills({ tags, onEdit }: { tags: string[]; onEdit?: () => void }) {
  return (
    <div className="flex flex-wrap items-center gap-1">
      {tags.map((t) => (
        <button
          key={t}
          type="button"
          disabled={!onEdit}
          onClick={onEdit}
          title={onEdit ? "Edit tags" : undefined}
          className="rounded-full outline-none transition-opacity focus-visible:ring-3 focus-visible:ring-ring/50 enabled:cursor-pointer enabled:hover:opacity-80"
        >
          <Badge variant="secondary">{t}</Badge>
        </button>
      ))}
      {onEdit && (
        <button
          type="button"
          onClick={onEdit}
          title="Add or edit tags"
          className="cursor-pointer rounded-full border border-dashed px-2 py-0.5 text-xs text-muted-foreground outline-none transition-colors hover:bg-muted focus-visible:ring-3 focus-visible:ring-ring/50"
        >
          {tags.length ? "Edit" : "+ tag"}
        </button>
      )}
    </div>
  )
}

/** Vulnerabilities cell from Dependency-Track project metrics. Pills open the details when onSelect is set. */
export function VulnCell({
  project, metrics, onSelect,
}: { project?: Project; metrics?: NonNullable<Project["metrics"]>; onSelect?: (severity: string) => void }) {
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
        {parts.filter(([, n]) => n > 0).map(([label, n, cls]) => {
          const pill = (
            <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${cls}`}>
              {n} {label}
            </span>
          )
          return onSelect ? (
            <button
              key={label}
              type="button"
              title={`Show the ${n} ${label.toLowerCase()} ${n === 1 ? "vulnerability" : "vulnerabilities"}`}
              onClick={() => onSelect(label.toUpperCase())}
              className="cursor-pointer rounded-full outline-none transition-opacity hover:opacity-80 focus-visible:ring-3 focus-visible:ring-ring/50"
            >
              {pill}
            </button>
          ) : (
            <span key={label} title={`${n} ${label.toLowerCase()}`}>{pill}</span>
          )
        })}
      </div>
    </TableCell>
  )
}
