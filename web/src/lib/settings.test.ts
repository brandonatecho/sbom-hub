import { describe, expect, it } from "vitest"
import type { Setting } from "@/lib/api"
import { changedValues } from "@/lib/settings"

const base = { label: "", group: "g", help: "" }
const url = (o: Partial<Setting> = {}): Setting => ({ ...base, key: "URL", secret: false, kind: "url", source: "unset", ...o })
const secret = (o: Partial<Setting> = {}): Setting => ({ ...base, key: "KEY", secret: true, kind: "secret", source: "unset", ...o })

describe("changedValues", () => {
  it("sends nothing when nothing changed", () => {
    expect(changedValues([url(), secret()], {}, new Set())).toEqual({})
  })
  it("saves typed values, trimmed", () => {
    expect(changedValues([url(), secret()], { URL: " http://x.example ", KEY: "abc" }, new Set())).toEqual({ URL: "http://x.example", KEY: "abc" })
  })
  it("skips an unchanged visible value", () => {
    expect(changedValues([url({ source: "saved", value: "http://x.example" })], { URL: "http://x.example" }, new Set())).toEqual({})
  })
  it("clears a saved visible field that was emptied", () => {
    expect(changedValues([url({ source: "saved", value: "http://x.example" })], { URL: "  " }, new Set())).toEqual({ URL: null })
  })
  it("treats a blank secret as keep, never as clear", () => {
    expect(changedValues([secret({ source: "saved" })], { KEY: "" }, new Set())).toEqual({})
  })
  it("clears on request", () => {
    expect(changedValues([secret({ source: "saved" })], {}, new Set(["KEY"]))).toEqual({ KEY: null })
  })
  it("never tries to override a value owned by the environment, but can clear its shadowed saved value", () => {
    const owned = url({ source: "env", value: "http://env.example", shadowed: true })
    expect(changedValues([owned], { URL: "http://other.example" }, new Set())).toEqual({})
    expect(changedValues([owned], {}, new Set(["URL"]))).toEqual({ URL: null })
  })
})
