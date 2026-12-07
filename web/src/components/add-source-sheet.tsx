import { useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { api } from "@/lib/api"

const TYPES = [
  { value: "auto", label: "Local directory (auto-detect)" },
  { value: "maven", label: "Maven project (pom.xml)" },
  { value: "dotnet", label: ".NET project (.sln / .csproj / packages.config)" },
  { value: "syft", label: "Deployed folder or archive (Syft: IIS site, publish output, jar/war)" },
  { value: "image", label: "Container image (Syft, from a registry)" },
  { value: "github", label: "GitHub repo (dependency-graph export)" },
  { value: "echo-image", label: "Echo image (by digest)" },
]

const field = "grid gap-1.5"

/** "Add source" button and the side sheet with its form. */
export function AddSourceSheet({ onAdded }: { onAdded: () => void }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button onClick={() => setOpen(true)}>Add source</Button>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-lg">
          {/* mounted only while open, so every visit starts with an empty form */}
          {open && (
            <AddSourceForm
              onDone={() => {
                setOpen(false)
                onAdded()
              }}
              onCancel={() => setOpen(false)}
            />
          )}
        </SheetContent>
      </Sheet>
    </>
  )
}

function AddSourceForm({ onDone, onCancel }: { onDone: () => void; onCancel: () => void }) {
  const [busy, setBusy] = useState(false)
  const [f, setF] = useState({ type: "auto", name: "", version: "", location: "", parent: "", team: "", appId: "", risk: "", preferEcho: false })
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value })

  const locationLabel =
    f.type === "github"
      ? "Repository (owner/name)"
      : f.type === "echo-image"
        ? "Image digest (sha256:…)"
        : f.type === "image"
          ? "Image reference (e.g. ghcr.io/org/app:1.2)"
          : "Local path or git URL"

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    const tags = [f.team && `team:${f.team}`, f.appId && `appid:${f.appId}`, f.risk && `risk:${f.risk}`].filter(Boolean) as string[]
    const body: Parameters<typeof api.addSource>[0] = {
      name: f.name, version: f.version, type: f.type, parent: f.parent || undefined, tags, preferEcho: f.preferEcho || undefined,
    }
    if (f.type === "github") body.repo = f.location
    else if (f.type === "echo-image") body.digest = f.location
    else if (f.type === "image") body.image = f.location
    else if (/^(https:\/\/|ssh:\/\/|git@)/.test(f.location)) body.gitUrl = f.location
    else body.path = f.location
    try {
      await api.addSource(body)
      toast.success(`Added ${f.name}`)
      onDone()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to add source")
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="flex min-h-0 flex-1 flex-col gap-4">
      <SheetHeader>
        <SheetTitle>Add source</SheetTitle>
        <SheetDescription>A source is anything that can produce an SBOM. It is uploaded to Dependency-Track as one project.</SheetDescription>
      </SheetHeader>

      <div className="grid gap-4 overflow-y-auto px-4">
        <div className={field}>
          <Label htmlFor="type">Type</Label>
          <select
            id="type" value={f.type} onChange={set("type")}
            className="h-8 rounded-lg border border-input bg-transparent px-2.5 text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 dark:bg-input/30"
          >
            {TYPES.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
          </select>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div className={field}><Label htmlFor="name">Project name</Label><Input id="name" required value={f.name} onChange={set("name")} placeholder="payments-web" /></div>
          <div className={field}><Label htmlFor="version">Version</Label><Input id="version" required value={f.version} onChange={set("version")} placeholder="main" /></div>
        </div>
        <div className={field}><Label htmlFor="loc">{locationLabel}</Label><Input id="loc" required value={f.location} onChange={set("location")} /></div>
        <div className={field}><Label htmlFor="parent">Portfolio (parent project, optional)</Label><Input id="parent" value={f.parent} onChange={set("parent")} placeholder="Retail Banking" /></div>
        <div className="grid grid-cols-3 gap-3">
          <div className={field}><Label htmlFor="team">Owning team</Label><Input id="team" value={f.team} onChange={set("team")} /></div>
          <div className={field}><Label htmlFor="appid">App ID</Label><Input id="appid" value={f.appId} onChange={set("appId")} /></div>
          <div className={field}><Label htmlFor="risk">Risk rating</Label><Input id="risk" value={f.risk} onChange={set("risk")} placeholder="high" /></div>
        </div>
        <p className="-mt-2 text-xs text-muted-foreground">These three become tags (team:, appid:, risk:). You can add or change any tags later by clicking a tag.</p>
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox" className="mt-0.5 size-4 accent-foreground"
            checked={f.preferEcho} onChange={(e) => setF({ ...f, preferEcho: e.target.checked })}
          />
          <span>
            Prefer Echo
            <span className="block text-xs text-muted-foreground">
              Resolve Maven and NuGet dependencies through Echo when building the SBOM, and report which packages Echo vets or builds.
            </span>
          </span>
        </label>
      </div>

      <SheetFooter className="flex-row justify-end gap-2">
        <Button type="button" variant="outline" onClick={onCancel} disabled={busy}>Cancel</Button>
        <Button type="submit" disabled={busy}>{busy ? "Adding…" : "Add source"}</Button>
      </SheetFooter>
    </form>
  )
}
