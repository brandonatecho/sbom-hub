import { useEffect, useState } from "react"
import { toast } from "sonner"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { api, type Setting } from "@/lib/api"
import { changedValues } from "@/lib/settings"

/** Side sheet for the configuration that otherwise comes from environment variables. */
export function SettingsSheet({
  open, onClose, onSaved, onOpenDoc,
}: { open: boolean; onClose: () => void; onSaved: () => void; onOpenDoc: (slug: string, anchor?: string) => void }) {
  return (
    <Sheet open={open} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-xl">
        {open && <SettingsForm onClose={onClose} onSaved={onSaved} onOpenDoc={onOpenDoc} />}
      </SheetContent>
    </Sheet>
  )
}

function SourceBadge({ s }: { s: Setting }) {
  if (s.source === "env")
    return <Badge variant="outline" title="This value is set in the environment that started SBOM Hub">From environment</Badge>
  if (s.source === "saved") return <Badge variant="secondary">Saved here</Badge>
  return <Badge variant="outline" className="text-muted-foreground">Not set</Badge>
}

function SettingsForm({
  onClose, onSaved, onOpenDoc,
}: { onClose: () => void; onSaved: () => void; onOpenDoc: (slug: string, anchor?: string) => void }) {
  const [settings, setSettings] = useState<Setting[] | null>(null)
  const [drafts, setDrafts] = useState<Record<string, string>>({})
  const [cleared, setCleared] = useState<Set<string>>(new Set())
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    api.settings().then(setSettings, (e) => setError(e instanceof Error ? e.message : String(e)))
  }, [])

  const values = settings ? changedValues(settings, drafts, cleared) : {}
  const dirty = Object.keys(values).length > 0

  async function save() {
    setBusy(true)
    setError(undefined)
    try {
      await api.saveSettings(values)
      toast.success("Settings saved")
      onSaved()
      onClose()
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not save the settings")
    } finally {
      setBusy(false)
    }
  }

  const groups = settings ? [...new Set(settings.map((s) => s.group))] : []

  return (
    <>
      <SheetHeader>
        <SheetTitle>Settings</SheetTitle>
        <SheetDescription>
          Connection details and keys. A value set in the environment that started SBOM Hub (.envrc, your shell profile, a service
          or container setting) always wins over one saved here.
        </SheetDescription>
      </SheetHeader>

      <div className="grid gap-6 overflow-y-auto px-4 pb-2">
        {!settings && !error && <p className="text-sm text-muted-foreground">Loading…</p>}
        {groups.map((g) => (
          <section key={g} className="grid gap-3">
            <h3 className="text-sm font-semibold tracking-tight">{g}</h3>
            {settings!.filter((s) => s.group === g).map((s) => {
              const fromEnv = s.source === "env"
              const isCleared = cleared.has(s.key)
              const draft = drafts[s.key]
              return (
                <div key={s.key} className="grid gap-1.5 rounded-lg border p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor={s.key} className="text-sm font-medium">{s.label}</label>
                    <SourceBadge s={s} />
                  </div>
                  <code className="text-xs text-muted-foreground">{s.key}</code>
                  <Input
                    id={s.key}
                    type={s.secret ? "password" : "text"}
                    autoComplete="off"
                    spellCheck={false}
                    disabled={fromEnv || isCleared}
                    value={
                      fromEnv ? (s.secret ? "••••••••••" : (s.value ?? "")) : isCleared ? "" : (draft ?? (s.secret ? "" : (s.value ?? "")))
                    }
                    placeholder={
                      s.source === "saved" && s.secret ? "Saved. Type to replace it." : s.kind === "url" ? "https://…" : ""
                    }
                    onChange={(e) => setDrafts({ ...drafts, [s.key]: e.target.value })}
                  />
                  <p className="text-xs text-muted-foreground">{s.help}</p>
                  {fromEnv && (
                    <p className="text-xs text-muted-foreground">
                      Set by <code>{s.key}</code> in the environment, so it cannot be changed here. Change it where it is set and restart SBOM Hub.
                    </p>
                  )}
                  {s.shadowed && (
                    <p className="text-xs text-amber-600 dark:text-amber-400">
                      A value saved here is ignored while the environment sets this.{" "}
                      <button
                        type="button"
                        className="underline underline-offset-4"
                        onClick={() => setCleared(new Set(cleared).add(s.key))}
                      >
                        Clear the saved value
                      </button>
                    </p>
                  )}
                  {!fromEnv && s.source === "saved" && !isCleared && (
                    <div>
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        onClick={() => {
                          setCleared(new Set(cleared).add(s.key))
                          const next = { ...drafts }
                          delete next[s.key]
                          setDrafts(next)
                        }}
                      >
                        Clear saved value
                      </Button>
                    </div>
                  )}
                  {isCleared && (
                    <p className="text-xs text-muted-foreground">
                      Will be cleared when you save.{" "}
                      <button
                        type="button"
                        className="underline underline-offset-4"
                        onClick={() => {
                          const next = new Set(cleared)
                          next.delete(s.key)
                          setCleared(next)
                        }}
                      >
                        Undo
                      </button>
                    </p>
                  )}
                </div>
              )
            })}
          </section>
        ))}

        <p className="text-xs text-muted-foreground">
          Values saved here are stored in <code>settings.json</code> in the data directory (readable only by you) and are never sent
          back to the browser: a saved key shows as “Saved”, never its value.{" "}
          <button type="button" className="underline underline-offset-4" onClick={() => { onClose(); onOpenDoc("configuration") }}>
            Read the configuration guide
          </button>
          .
        </p>
        {error && <p className="text-sm text-destructive">{error}</p>}
      </div>

      <SheetFooter className="flex-row justify-end gap-2">
        <Button variant="outline" onClick={onClose} disabled={busy}>Cancel</Button>
        <Button onClick={() => void save()} disabled={busy || !dirty}>{busy ? "Saving…" : "Save settings"}</Button>
      </SheetFooter>
    </>
  )
}
