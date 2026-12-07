export type Source = {
  id: string
  name: string
  version: string
  type: string
  path?: string
  gitUrl?: string
  repo?: string
  digest?: string
  image?: string
  parent?: string
  tags?: string[]
  preferEcho?: boolean
  created: string
}

export type Run = {
  id: string
  sourceId: string
  sourceName: string
  status: "running" | "succeeded" | "failed"
  started: string
  finished?: string
  components: number
  projectUuid?: string
  error?: string
  warnings?: string[]
  echo?: EchoSummary
}

export type EchoSummary = {
  status: "full" | "partial" | "none" | "unknown"
  eligible: number
  covered: number
  unknown: number
  uncovered?: string[]
}

export type Generator = { name: string; tool: string; available: boolean }

export type Status = {
  dtrackConfigured: boolean
  dtrackUrl: string
  dtrackReachable?: boolean
  dtrackVersion?: string
  dtrackError?: string
  echoConfigured: boolean
  echoRoutingConfigured: boolean
  githubTokenConfigured: boolean
  vulnData?: { checked: boolean; nuget: boolean; maven: boolean }
}

export type Project = {
  uuid: string
  name: string
  version: string
  tags?: { name: string }[]
  parent?: { uuid: string; name: string } | null
  metrics?: {
    components: number
    vulnerabilities: number
    critical: number
    high: number
    medium: number
    low: number
  } | null
}

export type Guide = { slug: string; title: string; file: string }

async function reqText(path: string): Promise<string> {
  const res = await fetch(path)
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    throw new Error(body.error ?? `HTTP ${res.status}`)
  }
  return res.text()
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: init?.body ? { "Content-Type": "application/json" } : undefined,
  })
  if (res.status === 204) return undefined as T
  const body = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(body.error ?? `HTTP ${res.status}`)
  return body as T
}

export type VulnItem = { id: string; source: string; severity: string; score?: number; cve?: string }
export type EchoView = { status: "covered" | "not-covered" | "unknown"; echoBuilt?: boolean; latestPatched?: string }
export type ComponentView = {
  name: string
  group?: string
  version: string
  purl?: string
  ecosystem: string
  license?: string
  vulns: VulnItem[]
  echo?: EchoView
}
export type ComponentsResult = {
  components: ComponentView[]
  vulnAccess: boolean
  echoChecked: boolean
  warnings?: string[]
}

export type TagsResult = {
  tags: string[]
  sourceUpdated: boolean
  projectUpdated: boolean
  note?: string
}

export type Setting = {
  key: string
  label: string
  group: string
  help: string
  secret: boolean
  kind: "url" | "name" | "secret"
  /** env: set in the environment (wins), saved: saved from this UI, unset: nowhere. */
  source: "env" | "saved" | "unset"
  /** The effective value; never present for secrets. */
  value?: string
  /** A value is saved here but the environment overrides it. */
  shadowed?: boolean
}

export const api = {
  settings: () => req<Setting[]>("/api/settings"),
  saveSettings: (values: Record<string, string | null>) =>
    req<Setting[]>("/api/settings", { method: "PUT", body: JSON.stringify({ values }) }),
  setTags: (body: { sourceId?: string; projectUuid?: string; tags: string[] }) =>
    req<TagsResult>("/api/tags", { method: "PUT", body: JSON.stringify(body) }),
  guides: () => req<Guide[]>("/api/docs"),
  guide: (slug: string) => reqText(`/api/docs/${encodeURIComponent(slug)}`),
  status: () => req<Status>("/api/status"),
  generators: () => req<Generator[]>("/api/generators"),
  sources: () => req<Source[]>("/api/sources"),
  addSource: (s: Partial<Source>) => req<Source>("/api/sources", { method: "POST", body: JSON.stringify(s) }),
  deleteSource: (id: string) => req<void>(`/api/sources/${id}`, { method: "DELETE" }),
  runSource: (id: string) => req<Run>(`/api/sources/${id}/run`, { method: "POST" }),
  runs: () => req<Run[]>("/api/runs"),
  projects: () => req<Project[]>("/api/projects"),
  /** Echo coverage needs a catalog lookup per package, which is slow; ask for it only when it is shown. */
  components: (uuid: string, echo = true) => req<ComponentsResult>(`/api/projects/${uuid}/components${echo ? "?echo=1" : ""}`),
}
