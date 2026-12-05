import { useCallback, useEffect, useRef, useState } from "react"

/** Fetches on mount and every `ms`, exposing a manual refresh. */
export function usePoll<T>(fn: () => Promise<T>, ms = 0) {
  const [data, setData] = useState<T>()
  const [error, setError] = useState<string>()
  const [loading, setLoading] = useState(true)
  const fnRef = useRef(fn)
  useEffect(() => {
    fnRef.current = fn
  })

  const refresh = useCallback(async () => {
    try {
      setData(await fnRef.current())
      setError(undefined)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
    if (!ms) return
    const t = setInterval(() => void refresh(), ms)
    return () => clearInterval(t)
  }, [refresh, ms])

  return { data, error, loading, refresh }
}
