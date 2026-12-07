import type { Project, Run, Source } from "@/lib/api"

/** The Dependency-Track project a source uploads to: its newest successful run knows the
 *  project; otherwise match by name and version. */
export function projectForSource(s: Source, runs?: Run[] | null, projects?: Project[] | null): Project | undefined {
  runs = runs ?? []
  projects = projects ?? []
  const lastRun = runs.find((r) => r.sourceId === s.id && r.status === "succeeded" && r.projectUuid)
  return (
    (lastRun && projects.find((p) => p.uuid === lastRun.projectUuid)) ||
    projects.find((p) => p.name === s.name && p.version === s.version)
  )
}

/** The source that feeds a project, if any (projects can also be uploaded with the CLI). */
export function sourceForProject(p: Project, runs?: Run[] | null, sources?: Source[] | null): Source | undefined {
  runs = runs ?? []
  sources = sources ?? []
  const run = runs.find((r) => r.projectUuid === p.uuid)
  return (
    (run && sources.find((s) => s.id === run.sourceId)) ||
    sources.find((s) => s.name === p.name && s.version === p.version)
  )
}

export const sourceLocation = (s: { path?: string; gitUrl?: string; repo?: string; image?: string; digest?: string }) =>
  s.path ?? s.gitUrl ?? s.repo ?? s.image ?? (s.digest ? s.digest.slice(0, 19) + "…" : "—")
