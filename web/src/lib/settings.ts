import type { Setting } from "@/lib/api"

/** The request body for saving: only what the user changed.
 *  - a string saves (or replaces) a value; null clears the saved value.
 *  - a secret left blank is "keep what is saved", never "clear it".
 *  - a setting owned by the environment can only have its shadowed saved value cleared. */
export function changedValues(
  settings: Setting[],
  drafts: Record<string, string>,
  cleared: Set<string>,
): Record<string, string | null> {
  const out: Record<string, string | null> = {}
  for (const s of settings) {
    if (cleared.has(s.key)) {
      out[s.key] = null
      continue
    }
    if (s.source === "env") continue
    const raw = drafts[s.key]
    if (raw === undefined) continue
    const v = raw.trim()
    if (v === "") {
      if (!s.secret && s.source === "saved") out[s.key] = null // emptied a visible field: clear it
      continue
    }
    if (!s.secret && s.source === "saved" && v === s.value) continue // unchanged
    out[s.key] = v
  }
  return out
}
