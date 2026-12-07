export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const

export const sevClass: Record<string, string> = {
  CRITICAL: "bg-red-600 text-white",
  HIGH: "bg-orange-500 text-white",
  MEDIUM: "bg-amber-400 text-black",
  LOW: "bg-sky-500 text-white",
}
