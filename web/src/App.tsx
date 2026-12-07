import { lazy, Suspense, useState } from "react"
import { toast } from "sonner"
import { AddSourceDialog } from "@/components/add-source-dialog"
import { ThemeToggle } from "@/components/theme-toggle"
import { ProjectDetail } from "@/components/project-detail"
import { LocationCell, TypeCell, VulnCell } from "@/components/source-cells"
import { StatusBar } from "@/components/status-bar"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { Toaster } from "@/components/ui/sonner"
import { api, type Run, type Source } from "@/lib/api"
import { projectForSource, sourceForProject } from "@/lib/link"
import { groupProjects } from "@/lib/portfolio"
import { usePoll } from "@/lib/use-poll"
import logoDark from "@/assets/echo-logo-dark.svg"
import logoLight from "@/assets/echo-logo-light.svg"

// The Markdown renderer is only needed for the Docs tab, so it loads on demand.
const Docs = lazy(() => import("@/components/docs").then((m) => ({ default: m.Docs })))

const when = (s?: string) => (s && !s.startsWith("0001") ? new Date(s).toLocaleString() : "—")
function TabHint({ value, label, hint }: { value: string; label: string; hint: string }) {
  return (
    <Tooltip>
      <TooltipTrigger render={<TabsTrigger value={value} className="flex-1" />}>{label}</TooltipTrigger>
      <TooltipContent className="max-w-xs">{hint}</TooltipContent>
    </Tooltip>
  )
}

function RunBadge({ status }: { status: Run["status"] }) {
  const v = status === "failed" ? "destructive" : status === "running" ? "outline" : "secondary"
  return <Badge variant={v}>{status}</Badge>
}

export default function App() {
  const status = usePoll(api.status, 15000)
  const gens = usePoll(api.generators)
  const sources = usePoll(api.sources)
  const runs = usePoll(api.runs, 3000)
  const projects = usePoll(api.projects, 30000)
  const [tab, setTab] = useState("sources")
  const [doc, setDoc] = useState<{ slug: string; anchor?: string }>({ slug: "overview" })
  const openDoc = (slug: string, anchor?: string) => {
    setDoc({ slug, anchor })
    setTab("docs")
    setSelected(null)
  }
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set())
  const togglePortfolio = (uuid: string) =>
    setCollapsed((prev) => {
      const next = new Set(prev)
      if (next.has(uuid)) next.delete(uuid)
      else next.add(uuid)
      return next
    })
  const [selected, setSelected] = useState<{ uuid: string; name: string; version?: string; tags?: string[] } | null>(null)

  function openProject(uuid: string, name: string, version?: string, tags?: string[]) {
    setSelected({ uuid, name, version, tags })
    setTab("inventory")
  }

  /** Open a source's inventory: its newest successful run knows the Dependency-Track project;
   *  failing that, match the project by name and version. */
  function openSource(s: Source) {
    const project = projectForSource(s, runs.data, projects.data)
    const uuid = project?.uuid ?? runs.data?.find((r) => r.sourceId === s.id && r.status === "succeeded" && r.projectUuid)?.projectUuid
    if (!uuid) {
      toast.info(`${s.name} has not been uploaded yet. Press Run first.`)
      return
    }
    openProject(uuid, s.name, s.version, s.tags)
  }

  async function run(id: string, name: string) {
    try {
      await api.runSource(id)
      toast.success(`Started ${name}`)
      void runs.refresh()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Run failed to start")
    }
  }

  async function remove(id: string, name: string) {
    if (!window.confirm(`Remove ${name}? Its Dependency-Track project is not deleted.`)) return
    try {
      await api.deleteSource(id)
      void sources.refresh()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Delete failed")
    }
  }

  return (
    <TooltipProvider delay={250}>
    <div className="mx-auto grid max-w-6xl gap-6 p-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <a href="https://echohq.com" target="_blank" rel="noreferrer" aria-label="Echo">
            <img src={logoLight} alt="Echo" className="h-7 dark:hidden" />
            <img src={logoDark} alt="Echo" className="hidden h-7 dark:block" />
          </a>
          <span aria-hidden className="h-6 w-px bg-border" />
          <div className="grid gap-0.5">
            <h1 className="text-xl font-extrabold tracking-tight">SBOM Hub</h1>
            <p className="text-sm text-muted-foreground">One SBOM inventory for everything, including what Echo doesn’t serve.</p>
          </div>
        </div>
        <ThemeToggle />
      </header>
      <StatusBar status={status.data} generators={gens.data} onOpenDoc={openDoc} />

      <Tabs value={tab} onValueChange={(v) => { setTab(String(v)); if (v !== "inventory") setSelected(null) }}>
        <TabsList className="w-full">
          <TabHint value="sources" label="Sources" hint="Where SBOMs come from: repos, folders, images and Echo images. Add a source, then press Run to generate its SBOM and upload it." />
          <TabHint value="runs" label="Runs" hint="History of each generate-and-upload: status, component count, Echo coverage and any warnings." />
          <TabHint value="inventory" label="Inventory" hint="Everything now in Dependency-Track, one row per application, with its type, location and vulnerabilities. Click one for its components." />
          <TabHint value="docs" label="Docs" hint="Install, setup and usage guides, built into this app. Also available in a terminal with `sbom-hub docs`." />
        </TabsList>

        <TabsContent value="sources">
          <Card>
            <CardHeader className="flex-row items-start justify-between gap-4">
              <div className="grid gap-1">
                <CardTitle>Sources</CardTitle>
                <CardDescription>Repos, directories and Echo images that feed the inventory.</CardDescription>
              </div>
              <div className="shrink-0"><AddSourceDialog onAdded={() => void sources.refresh()} /></div>
            </CardHeader>
            <CardContent>
              {sources.error && <p className="text-sm text-destructive">{sources.error}</p>}
              <Table>
                <TableHeader>
                  <TableRow><TableHead>Name</TableHead><TableHead>Type</TableHead><TableHead>Location</TableHead><TableHead>Tags</TableHead><TableHead>Vulnerabilities</TableHead><TableHead className="text-right">Actions</TableHead></TableRow>
                </TableHeader>
                <TableBody>
                  {sources.data?.length === 0 && (
                    <TableRow><TableCell colSpan={6} className="text-center text-muted-foreground">No sources yet. Add one to get started, or read <button className="underline underline-offset-4" onClick={() => openDoc("using-the-ui")}>how it works</button>.</TableCell></TableRow>
                  )}
                  {sources.data?.map((s) => (
                    <TableRow key={s.id}>
                      <TableCell className="font-medium">
                        <button
                          className="text-left underline-offset-4 hover:underline"
                          title="Open this source's inventory"
                          onClick={() => openSource(s)}
                        >
                          {s.name} <span className="text-muted-foreground">{s.version}</span>
                        </button>
                        {s.parent && <div className="text-xs text-muted-foreground">{s.parent}</div>}
                      </TableCell>
                      <TypeCell source={s} />
                      <LocationCell source={s} />
                      <TableCell><div className="flex flex-wrap gap-1">{s.tags?.map((t) => <Badge key={t} variant="secondary">{t}</Badge>)}</div></TableCell>
                      <VulnCell project={projectForSource(s, runs.data, projects.data)} />
                      <TableCell className="text-right">
                        <div className="flex justify-end gap-2">
                          <Button size="sm" onClick={() => void run(s.id, s.name)}>Run</Button>
                          <Button size="sm" variant="outline" onClick={() => void remove(s.id, s.name)}>Remove</Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="runs">
          <Card>
            <CardHeader><CardTitle>Runs</CardTitle><CardDescription>Generate, then upload. Refreshes every few seconds.</CardDescription></CardHeader>
            <CardContent>
              <Table>
                <TableHeader><TableRow><TableHead>Source</TableHead><TableHead>Status</TableHead><TableHead>Components</TableHead><TableHead>Echo coverage</TableHead><TableHead>Started</TableHead><TableHead>Detail</TableHead></TableRow></TableHeader>
                <TableBody>
                  {runs.data?.length === 0 && <TableRow><TableCell colSpan={6} className="text-center text-muted-foreground">No runs yet.</TableCell></TableRow>}
                  {runs.data?.map((r) => (
                    <TableRow key={r.id}>
                      <TableCell className="font-medium">{r.sourceName}</TableCell>
                      <TableCell><RunBadge status={r.status} /></TableCell>
                      <TableCell>{r.status === "succeeded" ? r.components : "—"}</TableCell>
                      <TableCell>
                        {r.echo ? (
                          <Badge
                            variant={r.echo.status === "full" ? "secondary" : "outline"}
                            title={r.echo.uncovered?.length ? `Not vetted or built by Echo:\n${r.echo.uncovered.join("\n")}` : undefined}
                          >
                            {r.echo.covered}/{r.echo.eligible - r.echo.unknown} {r.echo.status}
                          </Badge>
                        ) : "—"}
                      </TableCell>
                      <TableCell>{when(r.started)}</TableCell>
                      <TableCell className="max-w-96 text-xs text-muted-foreground">
                        <div className="truncate" title={r.error}>{r.error ?? (r.projectUuid ? (
                          <button className="underline-offset-4 hover:underline" onClick={() => openProject(r.projectUuid!, r.sourceName)}>
                            View components →
                          </button>
                        ) : "")}</div>
                        {r.warnings?.map((w) => <div key={w} className="truncate text-amber-600 dark:text-amber-400" title={w}>⚠ {w}</div>)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="docs">
          <Suspense fallback={<p className="text-sm text-muted-foreground">Loading guides…</p>}>
            <Docs slug={doc.slug} anchor={doc.anchor} onNavigate={openDoc} />
          </Suspense>
        </TabsContent>

        <TabsContent value="inventory">
          {selected ? (
            <ProjectDetail {...selected} onBack={() => setSelected(null)} />
          ) : (
          <Card>
            <CardHeader><CardTitle>Inventory</CardTitle><CardDescription>Projects currently in Dependency-Track. Click one to see its components.</CardDescription></CardHeader>
            <CardContent>
              {projects.error && <p className="text-sm text-muted-foreground">{projects.error}</p>}
              <Table>
                <TableHeader><TableRow><TableHead>Project</TableHead><TableHead>Type</TableHead><TableHead>Location</TableHead><TableHead>Tags</TableHead><TableHead className="text-right">Components</TableHead><TableHead>Vulnerabilities</TableHead></TableRow></TableHeader>
                <TableBody>
                  {groupProjects(projects.data ?? [], collapsed).map(({ project: p, depth, portfolio }) => {
                    const src = portfolio ? undefined : sourceForProject(p, runs.data, sources.data)
                    return (
                      <TableRow key={p.uuid} className={portfolio ? "bg-muted/30" : undefined}>
                        <TableCell className="font-medium">
                          <div style={{ paddingLeft: depth * 20 }}>
                            {portfolio ? (
                              <button
                                className="text-left underline-offset-4 hover:underline"
                                title="A portfolio groups applications. Its numbers are the sum of its applications. Click to collapse or expand."
                                onClick={() => togglePortfolio(p.uuid)}
                              >
                                <span className="mr-1 text-muted-foreground">{collapsed.has(p.uuid) ? "▸" : "▾"}</span>
                                {p.name} <span className="text-muted-foreground">{p.version}</span>
                              </button>
                            ) : (
                              <button className="text-left underline-offset-4 hover:underline" onClick={() => openProject(p.uuid, p.name, p.version, p.tags?.map((t) => t.name))}>
                                {p.name} <span className="text-muted-foreground">{p.version}</span>
                              </button>
                            )}
                          </div>
                        </TableCell>
                        {portfolio ? (
                          <>
                            <TableCell><Badge variant="outline">portfolio</Badge></TableCell>
                            <TableCell className="text-xs text-muted-foreground">{portfolio.count} application{portfolio.count === 1 ? "" : "s"}</TableCell>
                          </>
                        ) : (
                          <>
                            <TypeCell source={src} />
                            <LocationCell source={src} />
                          </>
                        )}
                        <TableCell><div className="flex flex-wrap gap-1">{p.tags?.map((t) => <Badge key={t.name} variant="secondary">{t.name}</Badge>)}</div></TableCell>
                        <TableCell className="text-right">{portfolio ? portfolio.totals.components : p.metrics?.components ?? "—"}</TableCell>
                        <VulnCell project={p} metrics={portfolio?.totals} />
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
          )}
        </TabsContent>
      </Tabs>
      <footer className="flex flex-wrap items-center justify-between gap-2 border-t pt-4 text-xs text-muted-foreground">
        <span>Built by <a className="underline-offset-4 hover:underline" href="https://echohq.com" target="_blank" rel="noreferrer">Echo</a></span>
        <span className="flex gap-4">
          <a className="underline-offset-4 hover:underline" href="https://docs.echohq.com" target="_blank" rel="noreferrer">Echo docs</a>
          <a className="underline-offset-4 hover:underline" href="https://app.echohq.com" target="_blank" rel="noreferrer">Echo platform</a>
        </span>
      </footer>
      <Toaster />
    </div>
    </TooltipProvider>
  )
}
