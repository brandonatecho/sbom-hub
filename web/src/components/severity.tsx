export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const

export const sevClass: Record<string, string> = {
  CRITICAL: "bg-red-600 text-white",
  HIGH: "bg-orange-500 text-white",
  MEDIUM: "bg-amber-400 text-black",
  LOW: "bg-sky-500 text-white",
}

const label = (s: string) => s.charAt(0) + s.slice(1).toLowerCase()

export function SeverityPill({ severity, count }: { severity: string; count?: number }) {
  return (
    <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${sevClass[severity] ?? "bg-muted text-foreground"}`}>
      {count !== undefined ? `${count} ` : ""}
      {label(severity)}
    </span>
  )
}

/** Counts per severity, worst first, from a list of vulnerabilities. */
export function SeveritySummary({ items }: { items: { severity: string }[] }) {
  if (items.length === 0) return <span className="text-muted-foreground">none found</span>
  return (
    <div className="flex flex-wrap gap-1">
      {SEVERITIES.map((s) => {
        const n = items.filter((i) => i.severity === s).length
        return n > 0 ? <SeverityPill key={s} severity={s} count={n} /> : null
      })}
    </div>
  )
}
