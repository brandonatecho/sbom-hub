import type { Project } from "@/lib/api"

type Metrics = NonNullable<Project["metrics"]>

export type Row = {
  project: Project
  /** 1 for an application inside a portfolio, 0 otherwise. */
  depth: number
  /** Set on portfolio rows: how many applications they contain and their combined metrics. */
  portfolio?: { count: number; totals: Metrics; children: Project[] }
}

const sum = (ps: Project[]): Metrics =>
  ps.reduce<Metrics>(
    (t, p) => ({
      components: t.components + (p.metrics?.components ?? 0),
      vulnerabilities: t.vulnerabilities + (p.metrics?.vulnerabilities ?? 0),
      critical: t.critical + (p.metrics?.critical ?? 0),
      high: t.high + (p.metrics?.high ?? 0),
      medium: t.medium + (p.metrics?.medium ?? 0),
      low: t.low + (p.metrics?.low ?? 0),
    }),
    { components: 0, vulnerabilities: 0, critical: 0, high: 0, medium: 0, low: 0 },
  )

/** Orders projects so each portfolio is followed by its applications, with rolled-up totals on
 *  the portfolio row. Projects whose parent is not in the list are shown as top-level. */
export function groupProjects(projects: Project[] | null | undefined, collapsed: Set<string> = new Set()): Row[] {
  projects = projects ?? []
  const byUuid = new Set(projects.map((p) => p.uuid))
  const children = new Map<string, Project[]>()
  for (const p of projects) {
    if (p.parent && byUuid.has(p.parent.uuid)) {
      children.set(p.parent.uuid, [...(children.get(p.parent.uuid) ?? []), p])
    }
  }
  const byName = (a: Project, b: Project) => a.name.localeCompare(b.name)
  const rows: Row[] = []
  for (const p of projects.filter((p) => !(p.parent && byUuid.has(p.parent.uuid))).sort(byName)) {
    const kids = (children.get(p.uuid) ?? []).sort(byName)
    if (kids.length === 0) {
      rows.push({ project: p, depth: 0 })
      continue
    }
    rows.push({ project: p, depth: 0, portfolio: { count: kids.length, totals: sum(kids), children: kids } })
    if (!collapsed.has(p.uuid)) for (const k of kids) rows.push({ project: k, depth: 1 })
  }
  return rows
}
