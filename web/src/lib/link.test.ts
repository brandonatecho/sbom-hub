import { describe, expect, it } from "vitest"
import type { Project, Run, Source } from "@/lib/api"
import { projectForSource, sourceForProject } from "@/lib/link"

const src = (o: Partial<Source> = {}): Source => ({ id: "s1", name: "app", version: "1", type: "maven", created: "", ...o })
const proj = (o: Partial<Project> = {}): Project => ({ uuid: "p1", name: "app", version: "1", ...o })
const run = (o: Partial<Run> = {}): Run => ({
  id: "r1", sourceId: "s1", sourceName: "app", status: "succeeded", started: "", components: 1, projectUuid: "p1", ...o,
})

describe("null-safety (the API used to return null for an empty list, which blanked the page)", () => {
  it("projectForSource tolerates null and undefined lists", () => {
    expect(projectForSource(src(), null, null)).toBeUndefined()
    expect(projectForSource(src(), undefined, undefined)).toBeUndefined()
  })
  it("sourceForProject tolerates null and undefined lists", () => {
    expect(sourceForProject(proj(), null, null)).toBeUndefined()
    expect(sourceForProject(proj(), undefined, undefined)).toBeUndefined()
    // Dependency-Track has a project but SBOM Hub has no sources yet: a customer's first run
    expect(sourceForProject(proj(), [], null)).toBeUndefined()
  })
})

describe("matching", () => {
  it("finds a source's project through its newest successful run", () => {
    const p = proj({ uuid: "p9", name: "renamed" })
    expect(projectForSource(src(), [run({ projectUuid: "p9" })], [p])).toBe(p)
  })
  it("ignores failed runs and falls back to name and version", () => {
    const p = proj()
    expect(projectForSource(src(), [run({ status: "failed" })], [p])).toBe(p)
    expect(projectForSource(src({ version: "2" }), [], [p])).toBeUndefined()
  })
  it("finds a project's source by run, then by name and version", () => {
    const s = src()
    expect(sourceForProject(proj(), [run()], [s])).toBe(s)
    expect(sourceForProject(proj(), [], [s])).toBe(s)
    expect(sourceForProject(proj({ name: "other" }), [], [s])).toBeUndefined()
  })
})
