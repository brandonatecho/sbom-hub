import { describe, expect, it } from "vitest"
import type { Project } from "@/lib/api"
import { groupProjects } from "@/lib/portfolio"

const m = (components: number, critical = 0, high = 0) => ({ components, vulnerabilities: critical + high, critical, high, medium: 0, low: 0 })
const p = (uuid: string, name: string, extra: Partial<Project> = {}): Project => ({ uuid, name, version: "1", ...extra })

describe("groupProjects", () => {
  it("tolerates null and an empty list", () => {
    expect(groupProjects(null)).toEqual([])
    expect(groupProjects(undefined)).toEqual([])
    expect(groupProjects([])).toEqual([])
  })

  it("nests applications under their portfolio and rolls up their totals", () => {
    const rows = groupProjects([
      p("c2", "b-app", { parent: { uuid: "g", name: "Group" }, metrics: m(10, 1, 2) }),
      p("g", "Group"),
      p("c1", "a-app", { parent: { uuid: "g", name: "Group" }, metrics: m(5, 0, 1) }),
      p("solo", "solo", { metrics: m(3) }),
    ])
    expect(rows.map((r) => `${r.depth}:${r.project.name}`)).toEqual(["0:Group", "1:a-app", "1:b-app", "0:solo"])
    expect(rows[0].portfolio?.count).toBe(2)
    expect(rows[0].portfolio?.totals).toMatchObject({ components: 15, critical: 1, high: 3, vulnerabilities: 4 })
    expect(rows[3].portfolio).toBeUndefined()
  })

  it("hides the applications of a collapsed portfolio but keeps its totals", () => {
    const projects = [p("g", "Group"), p("c", "app", { parent: { uuid: "g", name: "Group" }, metrics: m(7) })]
    const rows = groupProjects(projects, new Set(["g"]))
    expect(rows).toHaveLength(1)
    expect(rows[0].portfolio?.totals.components).toBe(7)
  })

  it("shows an application whose portfolio is not in the list as top-level", () => {
    const rows = groupProjects([p("c", "orphan", { parent: { uuid: "missing", name: "Gone" } })])
    expect(rows.map((r) => `${r.depth}:${r.project.name}`)).toEqual(["0:orphan"])
  })
})
