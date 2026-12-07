import { useRef, useState } from "react"
import { toast } from "sonner"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { api } from "@/lib/api"

export type TagTarget = {
  sourceId?: string
  projectUuid?: string
  name: string
  version?: string
  /** Every tag currently shown, including the automatic echo:* ones. */
  tags: string[]
}

const PRESETS = ["team:", "appid:", "risk:"]
const isAuto = (t: string) => t.toLowerCase().startsWith("echo:")

/** Side sheet for editing the tags of a source and its Dependency-Track project. */
export function TagSheet({
  target, onClose, onSaved,
}: { target: TagTarget | null; onClose: () => void; onSaved: (target: TagTarget, tags: string[]) => void }) {
  return (
    <Sheet open={!!target} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-md">
        {/* keyed so the form starts from the clicked row's tags every time it opens */}
        {target && <TagForm key={JSON.stringify(target)} target={target} onClose={onClose} onSaved={onSaved} />}
      </SheetContent>
    </Sheet>
  )
}

function TagForm({
  target, onClose, onSaved,
}: { target: TagTarget; onClose: () => void; onSaved: (target: TagTarget, tags: string[]) => void }) {
  const [tags, setTags] = useState<string[]>(() => target.tags.filter((t) => !isAuto(t)))
  const [draft, setDraft] = useState("")
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const input = useRef<HTMLInputElement>(null)

  const auto = target.tags.filter(isAuto)
  const clean = (t: string) => t.trim()
  const has = (t: string) => tags.some((x) => x.toLowerCase() === t.toLowerCase())

  function add() {
    const t = clean(draft)
    if (!t) return
    if (isAuto(t)) return setError("Tags starting with echo: are set automatically from Echo coverage.")
    if (t.includes(",")) return setError("Tags cannot contain commas.")
    if (!has(t)) setTags([...tags, t])
    setDraft("")
    setError(undefined)
  }

  async function save() {
    // an unfinished entry in the box counts: nobody expects to lose what they just typed
    const pending = clean(draft)
    const next = pending && !isAuto(pending) && !has(pending) ? [...tags, pending] : tags
    setBusy(true)
    setError(undefined)
    try {
      const res = await api.setTags({ sourceId: target.sourceId, projectUuid: target.projectUuid, tags: next })
      toast.success(res.note ?? "Tags saved")
      onSaved(target, [...res.tags, ...auto])
      onClose()
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not save the tags")
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
        <SheetHeader>
          <SheetTitle>Edit tags</SheetTitle>
          <SheetDescription>
            {target.name} {target.version && <span>{target.version}</span>}
          </SheetDescription>
        </SheetHeader>

        <div className="grid gap-5 overflow-y-auto px-4">
          <div className="grid gap-2">
            <Label>Tags</Label>
            <div className="flex min-h-8 flex-wrap gap-1.5">
              {tags.length === 0 && <span className="text-sm text-muted-foreground">No tags yet.</span>}
              {tags.map((t) => (
                <Badge key={t} variant="secondary" className="gap-1 pr-1">
                  {t}
                  <button
                    type="button"
                    aria-label={`Remove ${t}`}
                    title="Remove"
                    onClick={() => setTags(tags.filter((x) => x !== t))}
                    className="grid size-4 cursor-pointer place-items-center rounded-full hover:bg-foreground/15"
                  >
                    ×
                  </button>
                </Badge>
              ))}
            </div>
          </div>

          <div className="grid gap-2">
            <Label htmlFor="new-tag">Add a tag</Label>
            <div className="flex gap-2">
              <Input
                id="new-tag"
                ref={input}
                value={draft}
                placeholder="team:payments"
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault()
                    add()
                  }
                }}
              />
              <Button type="button" variant="outline" onClick={add} disabled={!clean(draft)}>Add</Button>
            </div>
            <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
              Start with:
              {PRESETS.map((p) => (
                <button
                  key={p}
                  type="button"
                  className="cursor-pointer rounded-full border px-2 py-0.5 hover:bg-muted"
                  onClick={() => {
                    setDraft(p)
                    input.current?.focus()
                  }}
                >
                  {p}
                </button>
              ))}
            </div>
          </div>

          {auto.length > 0 && (
            <div className="grid gap-2">
              <Label>Set automatically</Label>
              <div className="flex flex-wrap gap-1.5">
                {auto.map((t) => <Badge key={t} variant="outline">{t}</Badge>)}
              </div>
              <p className="text-xs text-muted-foreground">These come from Echo coverage and update on every run. They cannot be edited.</p>
            </div>
          )}

          <p className="text-xs text-muted-foreground">
            Tags are saved on the source and, if it has been uploaded, on its Dependency-Track project right away. A source's
            tags are re-applied on every run. Dependency-Track stores tags in lower case.
          </p>
          {error && <p className="text-sm text-destructive">{error}</p>}
        </div>

        <SheetFooter className="flex-row justify-end gap-2">
          <Button variant="outline" onClick={onClose} disabled={busy}>Cancel</Button>
          <Button onClick={() => void save()} disabled={busy}>{busy ? "Saving…" : "Save tags"}</Button>
        </SheetFooter>
    </>
  )
}
