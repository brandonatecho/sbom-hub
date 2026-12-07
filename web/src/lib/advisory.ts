import type { VulnItem } from "@/lib/api"

/** Public advisory page for a vulnerability, when we know where it lives. */
export function advisoryUrl(v: Pick<VulnItem, "id" | "cve">): string | undefined {
  const id = v.cve || v.id
  if (id.startsWith("GHSA-")) return `https://github.com/advisories/${id}`
  if (id.startsWith("CVE-")) return `https://nvd.nist.gov/vuln/detail/${id}`
  return undefined
}
