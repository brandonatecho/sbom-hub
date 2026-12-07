import { describe, expect, it } from "vitest"
import { resolveDocLink } from "@/lib/docs-links"

describe("resolveDocLink", () => {
  it("opens guides in the app, with or without the docs/ prefix and numeric order prefix", () => {
    expect(resolveDocLink("02-dependency-track.md")).toEqual({ kind: "guide", slug: "dependency-track", anchor: undefined })
    expect(resolveDocLink("docs/01-install.md")).toEqual({ kind: "guide", slug: "install", anchor: undefined })
    expect(resolveDocLink("./08-troubleshooting.md#symptoms")).toEqual({ kind: "guide", slug: "troubleshooting", anchor: "symptoms" })
  })
  it("maps the README to the overview", () => {
    expect(resolveDocLink("README.md")).toEqual({ kind: "guide", slug: "overview", anchor: undefined })
  })
  it("scrolls within the page for #anchors", () => {
    expect(resolveDocLink("#quick-start")).toEqual({ kind: "anchor", id: "quick-start" })
  })
  it("sends external links and GitHub-only files outside the app", () => {
    expect(resolveDocLink("https://example.com/x")).toEqual({ kind: "external", href: "https://example.com/x" })
    expect(resolveDocLink("CONTRIBUTING.md")).toMatchObject({ kind: "external", href: expect.stringContaining("/CONTRIBUTING.md") })
    expect(resolveDocLink("LICENSE")).toMatchObject({ kind: "external" })
  })
})
