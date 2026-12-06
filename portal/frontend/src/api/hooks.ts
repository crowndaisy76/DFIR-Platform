import { useCallback, useEffect, useRef, useState } from "react"
import { ApiError } from "./client"

export function errorText(error: unknown) {
  if (error instanceof ApiError)
    return [error.message, error.route, error.status ? "HTTP " + error.status : ""]
      .filter(Boolean)
      .join(" · ")
  return error instanceof Error ? error.message : "요청을 처리하지 못했습니다."
}
export function useResource<T>(loader: () => Promise<T>, poll = 0) {
  const [data, setData] = useState<T>()
  const [error, setError] = useState("")
  const [loading, setLoading] = useState(true)
  const generation = useRef(0)
  const reload = useCallback(async () => {
    const current = ++generation.current
    setLoading(true)
    try {
      const value = await loader()
      if (current === generation.current) {
        setData(value)
        setError("")
      }
    } catch (reason) {
      if (current === generation.current) setError(errorText(reason))
    } finally {
      if (current === generation.current) setLoading(false)
    }
  }, [loader])
  useEffect(() => {
    let active = true
    let timer: ReturnType<typeof setTimeout>
    async function tick() {
      await reload()
      if (active && poll) timer = setTimeout(tick, poll)
    }
    void tick()
    return () => {
      active = false
      ++generation.current
      clearTimeout(timer)
    }
  }, [reload, poll])
  return { data, loading, error, reload }
}
export function useAction() {
  const lock = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  const run = async (action: () => Promise<void>) => {
    if (lock.current) return
    lock.current = true
    setBusy(true)
    setError("")
    try {
      await action()
    } catch (reason) {
      setError(errorText(reason))
    } finally {
      lock.current = false
      setBusy(false)
    }
  }
  return { busy, error, run }
}
