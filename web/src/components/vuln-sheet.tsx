import { useEffect, useMemo, useState } from "react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { SeverityPill } from "@/components/severity"
import { advisoryUrl } from "@/lib/advisory"
import { api, type ComponentView, type VulnItem } from "@/lib/api"
import { SEVERITIES, sevClass } from "@/lib/severity"

export type VulnTarget = {
  /** What the sheet is about: an application, or a portfolio's applications. */
  title: string
  projects: { uuid: string; name: string; version?: string }[]
  /** Severity to show first (the pill that was clicked). */
  severity?: string
}

type Row = { v: VulnItem; c: ComponentView; project: string }

const rank = (s: string) => SEVERITIES.indexOf(s as (typeof SEVERITIES)[number])

/** Side sheet with the vulnerabilities behind a severity pill. */
export function VulnSheet({
  target, onClose, onOpenProject,
}: { target: VulnTarget | null; onClose: () => void; onOpenProject: (uuid: string, name: string, version?: string) => void }) {
  return (
    <Sheet open={!!target} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-xl">
        {target && <VulnList key={JSON.stringify(target)} target={target} onClose={onClose} onOpenProject={onOpenProject} />}
      </SheetContent>
    </Sheet>
  )
}

function VulnList({
  target, onClose, onOpenProject,
}: { target: VulnTarget; onClose: () => void; onOpenProject: (uuid: string, name: string, version?: string) => void }) {
  const [rows, setRows] = useState<Row[] | null>(null)
  const [hidden, setHidden] = useState(false)
  const [error, setError] = useState<string>()
  const [filter, setFilter] = useState<string | undefined>(target.severity)

  useEffect(() => {
    let cancelled = false
    const load = (echo: boolean) =>
      Promise.all(target.projects.map((p) => api.components(p.uuid, echo).then((r) => ({ p, r })))).then((all) => ({
        hidden: all.some(({ r }) => !r.vulnAccess),
        rows: all
          .flatMap(({ p, r }) => r.components.flatMap((c) => c.vulns.map((v) => ({ v, c, project: p.name }))))
          .sort((a, b) => rank(a.v.severity) - rank(b.v.severity) || (b.v.score ?? 0) - (a.v.score ?? 0)),
      }))
    // Findings first (fast), then the same list again with Echo's newest builds filled in (slower).
    load(false)
      .then((first) => {
        if (cancelled) return
        setHidden(first.hidden)
        setRows(first.rows)
        // Echo hints are a bonus: if this pass fails, keep the findings already shown
        return load(true).then((full) => !cancelled && setRows(full.rows)).catch(() => undefined)
      })
      .catch((e) => !cancelled && setError(e instanceof Error ? e.message : String(e)))
    return () => {
      cancelled = true
    }
  }, [target])

  const counts = useMemo(() => {
    const m: Record<string, number> = {}
    for (const r of rows ?? []) m[r.v.severity] = (m[r.v.severity] ?? 0) + 1
    return m
  }, [rows])
  const shown = (rows ?? []).filter((r) => !filter || r.v.severity === filter)
  const multi = target.projects.length > 1

  return (
    <>
        <SheetHeader>
          <SheetTitle>Vulnerabilities</SheetTitle>
          <SheetDescription>{target.title}</SheetDescription>
        </SheetHeader>

        <div className="grid gap-3 overflow-y-auto px-4">
          {error && <p className="text-sm text-destructive">{error}</p>}
          {!rows && !error && <p className="text-sm text-muted-foreground">Loading…</p>}
          {hidden && (
            <p className="text-sm text-amber-600 dark:text-amber-400">
              ⚠ Vulnerabilities are hidden: give the Dependency-Track API key's team the VIEW_VULNERABILITY permission.
            </p>
          )}
          {rows && (
            <>
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={() => setFilter(undefined)}
                  className={`cursor-pointer rounded-full border px-2.5 py-0.5 text-xs ${!filter ? "bg-foreground text-background" : "hover:bg-muted"}`}
                >
                  All {rows.length}
                </button>
                {SEVERITIES.filter((s) => counts[s]).map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => setFilter(filter === s ? undefined : s)}
                    className={`cursor-pointer rounded-full px-2.5 py-0.5 text-xs font-medium transition-opacity ${sevClass[s]} ${
                      filter && filter !== s ? "opacity-40" : ""
                    }`}
                  >
                    {counts[s]} {s.charAt(0) + s.slice(1).toLowerCase()}
                  </button>
                ))}
              </div>

              {shown.length === 0 && !hidden && (
                <p className="text-sm text-muted-foreground">
                  {rows.length === 0
                    ? "Dependency-Track has no advisories for these components. That is only meaningful once vulnerability data is enabled for their ecosystem."
                    : "No vulnerabilities at this severity."}
                </p>
              )}

              <ul className="grid gap-2">
                {shown.map((r, i) => {
                  const href = advisoryUrl(r.v)
                  const e = r.c.echo
                  return (
                    <li key={`${r.project}|${r.c.name}|${r.v.id}|${i}`} className="grid gap-1 rounded-lg border p-3 text-sm">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityPill severity={r.v.severity} />
                        {href ? (
                          <a className="font-mono text-xs underline-offset-4 hover:underline" href={href} target="_blank" rel="noreferrer">
                            {r.v.id}
                          </a>
                        ) : (
                          <span className="font-mono text-xs">{r.v.id}</span>
                        )}
                        {r.v.cve && r.v.cve !== r.v.id && <span className="font-mono text-xs text-muted-foreground">{r.v.cve}</span>}
                        {r.v.score ? <span className="text-xs text-muted-foreground">CVSS {r.v.score.toFixed(1)}</span> : null}
                      </div>
                      <div>
                        <span className="text-muted-foreground">{r.c.group ? `${r.c.group}:` : ""}</span>
                        <span className="font-medium">{r.c.name}</span>{" "}
                        <span className="font-mono text-xs">{r.c.version}</span>
                        <Badge variant="outline" className="ml-2">{r.c.ecosystem}</Badge>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
                        {multi && <span>in {r.project}</span>}
                        <span>{r.v.source}</span>
                        {e?.status === "covered" && e.latestPatched && <span>Echo's newest build: {e.latestPatched}</span>}
                      </div>
                    </li>
                  )
                })}
              </ul>
            </>
          )}
        </div>

        <SheetFooter className="flex-row justify-end gap-2">
          {!multi && target.projects[0] && (
            <Button
              variant="outline"
              onClick={() => {
                const p = target.projects[0]
                onClose()
                onOpenProject(p.uuid, p.name, p.version)
              }}
            >
              Open all components
            </Button>
          )}
          <Button onClick={onClose}>Close</Button>
        </SheetFooter>
    </>
  )
}
