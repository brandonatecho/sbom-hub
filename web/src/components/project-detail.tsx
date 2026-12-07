import { Fragment, useEffect, useMemo, useState } from "react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { SeverityPill, SeveritySummary } from "@/components/severity"
import { api, type ComponentsResult, type ComponentView, type VulnItem } from "@/lib/api"

function advisoryUrl(v: VulnItem): string | undefined {
  const id = v.cve || v.id
  if (id.startsWith("GHSA-")) return `https://github.com/advisories/${id}`
  if (id.startsWith("CVE-")) return `https://nvd.nist.gov/vuln/detail/${id}`
  return undefined
}

function EchoCell({ c, checked }: { c: ComponentView; checked: boolean }) {
  if (!checked) return <span className="text-muted-foreground">not checked</span>
  if (!c.echo) return <span className="text-muted-foreground" title="Echo's library catalog covers npm, PyPI, Maven, Go and NuGet">n/a</span>
  if (c.echo.status === "unknown") return <span className="text-muted-foreground">lookup failed</span>
  if (c.echo.status === "not-covered")
    return <Badge variant="outline" title="Echo does not vet or build this package">Not covered</Badge>
  return (
    <div className="grid gap-0.5">
      <Badge variant="secondary">Covered{c.echo.echoBuilt ? " · Echo-built" : ""}</Badge>
      {c.echo.latestPatched && (
        <span className="font-mono text-xs text-muted-foreground" title="Newest Echo build across all version lines">
          latest {c.echo.latestPatched}
        </span>
      )}
    </div>
  )
}

export function ProjectDetail({
  uuid, name, version, tags, onBack,
}: { uuid: string; name: string; version?: string; tags?: string[]; onBack: () => void }) {
  const [data, setData] = useState<ComponentsResult>()
  const [error, setError] = useState<string>()
  const [q, setQ] = useState("")
  const [onlyVuln, setOnlyVuln] = useState(false)
  const [onlyUncovered, setOnlyUncovered] = useState(false)
  const [open, setOpen] = useState<Set<string>>(new Set())

  useEffect(() => {
    let cancelled = false
    api.components(uuid).then(
      (d) => !cancelled && setData(d),
      (e) => !cancelled && setError(e instanceof Error ? e.message : String(e)),
    )
    return () => {
      cancelled = true
    }
  }, [uuid])

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return (data?.components ?? []).filter((c) => {
      if (onlyVuln && c.vulns.length === 0) return false
      if (onlyUncovered && !(c.echo && c.echo.status === "not-covered")) return false
      if (!needle) return true
      return [c.group, c.name, c.version, c.license, c.ecosystem].join(" ").toLowerCase().includes(needle)
    })
  }, [data, q, onlyVuln, onlyUncovered])

  const total = data?.components.length ?? 0
  const vulnerable = data?.components.filter((c) => c.vulns.length > 0).length ?? 0
  const allVulns = data?.components.flatMap((c) => c.vulns) ?? []
  const eligible = data?.components.filter((c) => c.echo && c.echo.status !== "unknown") ?? []
  const covered = eligible.filter((c) => c.echo?.status === "covered").length
  const key = (c: ComponentView) => `${c.ecosystem}|${c.group ?? ""}|${c.name}|${c.version}`

  const toggle = (k: string) =>
    setOpen((prev) => {
      const next = new Set(prev)
      if (next.has(k)) next.delete(k)
      else next.add(k)
      return next
    })

  return (
    <Card>
      <CardHeader className="gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <Button size="sm" variant="outline" onClick={onBack}>← All projects</Button>
          <CardTitle className="text-lg">
            {name} {version && <span className="font-normal text-muted-foreground">{version}</span>}
          </CardTitle>
          {tags?.map((t) => <Badge key={t} variant="secondary">{t}</Badge>)}
        </div>
        <CardDescription>Every component in this application's SBOM. Click a row for its vulnerabilities.</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        {error && <p className="text-sm text-destructive">{error}</p>}
        {data?.warnings?.map((w) => (
          <p key={w} className="text-sm text-amber-600 dark:text-amber-400">⚠ {w}</p>
        ))}
        {!data && !error && <p className="text-sm text-muted-foreground">Loading components…</p>}
        {data && (
          <>
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="rounded-lg border p-3">
                <div className="text-2xl font-semibold">{total}</div>
                <div className="text-xs text-muted-foreground">components</div>
              </div>
              <div className="rounded-lg border p-3">
                {data.vulnAccess ? (
                  <>
                    <div className="text-2xl font-semibold">{vulnerable}</div>
                    <div className="mb-1 text-xs text-muted-foreground">components with vulnerabilities</div>
                    <SeveritySummary items={allVulns} />
                  </>
                ) : (
                  <div className="text-xs text-muted-foreground">Vulnerabilities unavailable (see warning).</div>
                )}
              </div>
              <div className="rounded-lg border p-3">
                {data.echoChecked ? (
                  <>
                    <div className="text-2xl font-semibold">
                      {covered}<span className="text-base font-normal text-muted-foreground"> of {eligible.length}</span>
                    </div>
                    <div className="text-xs text-muted-foreground">library packages vetted or built by Echo</div>
                  </>
                ) : (
                  <div className="text-xs text-muted-foreground">Echo coverage not shown (see warning).</div>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-4">
              <Input className="max-w-64" placeholder="Search components…" value={q} onChange={(e) => setQ(e.target.value)} />
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="size-4 accent-foreground" checked={onlyVuln} onChange={(e) => setOnlyVuln(e.target.checked)} />
                Only vulnerable
              </label>
              {data.echoChecked && (
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" className="size-4 accent-foreground" checked={onlyUncovered} onChange={(e) => setOnlyUncovered(e.target.checked)} />
                  Only not covered by Echo
                </label>
              )}
              <span className="text-sm text-muted-foreground">{rows.length} shown</span>
            </div>

            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Component</TableHead>
                  <TableHead>Version</TableHead>
                  <TableHead>Type</TableHead>
                  <TableHead>License</TableHead>
                  <TableHead>Vulnerabilities</TableHead>
                  <TableHead>Echo</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.length === 0 && (
                  <TableRow><TableCell colSpan={6} className="text-center text-muted-foreground">No components match.</TableCell></TableRow>
                )}
                {rows.map((c) => {
                  const k = key(c)
                  const expanded = open.has(k)
                  return (
                    <Fragment key={k}>
                      <TableRow className={c.vulns.length ? "cursor-pointer" : undefined} onClick={() => c.vulns.length && toggle(k)}>
                        <TableCell className="font-medium">
                          {c.vulns.length > 0 && <span className="mr-1 text-muted-foreground">{expanded ? "▾" : "▸"}</span>}
                          {c.group && <span className="text-muted-foreground">{c.group}:</span>}
                          {c.name}
                        </TableCell>
                        <TableCell className="font-mono text-xs">{c.version}</TableCell>
                        <TableCell><Badge variant="outline">{c.ecosystem}</Badge></TableCell>
                        <TableCell className="text-xs">{c.license || <span className="text-muted-foreground">unknown</span>}</TableCell>
                        <TableCell>
                          {data.vulnAccess ? <SeveritySummary items={c.vulns} /> : <span className="text-muted-foreground">—</span>}
                        </TableCell>
                        <TableCell><EchoCell c={c} checked={data.echoChecked} /></TableCell>
                      </TableRow>
                      {expanded && (
                        <TableRow>
                          <TableCell colSpan={6} className="bg-muted/40">
                            <ul className="grid gap-1.5 py-1 text-sm">
                              {c.vulns.map((v) => {
                                const href = advisoryUrl(v)
                                return (
                                  <li key={v.source + v.id} className="flex flex-wrap items-center gap-2">
                                    <SeverityPill severity={v.severity} />
                                    {href ? (
                                      <a className="font-mono text-xs underline-offset-4 hover:underline" href={href} target="_blank" rel="noreferrer">{v.id}</a>
                                    ) : (
                                      <span className="font-mono text-xs">{v.id}</span>
                                    )}
                                    {v.cve && v.cve !== v.id && <span className="font-mono text-xs text-muted-foreground">{v.cve}</span>}
                                    {v.score ? <span className="text-xs text-muted-foreground">CVSS {v.score.toFixed(1)}</span> : null}
                                    <span className="text-xs text-muted-foreground">{v.source}</span>
                                  </li>
                                )
                              })}
                            </ul>
                          </TableCell>
                        </TableRow>
                      )}
                    </Fragment>
                  )
                })}
              </TableBody>
            </Table>
          </>
        )}
      </CardContent>
    </Card>
  )
}
