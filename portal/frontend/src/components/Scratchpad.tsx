import { useEffect, useRef, useState } from "react"
import { Save } from "lucide-react"
import { api } from "../api/client"
import { errorText } from "../api/hooks"
import { Diagnostic } from "./UI"

// Serialize writes per case, including a final write when navigating away.
const pending = new Map<string, Promise<void>>()
function enqueue(id: string, value: string) {
  const write = (pending.get(id) ?? Promise.resolve())
    .catch(() => {})
    .then(async () => {
      await api.saveNotes(id, value)
    })
  pending.set(id, write)
  void write
    .finally(() => {
      if (pending.get(id) === write) pending.delete(id)
    })
    .catch(() => {})
  return write
}
export function Scratchpad({ id, initial }: { id: string; initial: string }) {
  const key = "dfir-note-draft:" + id
  const draft = sessionStorage.getItem(key)
  const [text, setText] = useState(draft ?? initial)
  const [status, setStatus] = useState("저장됨")
  const [error, setError] = useState("")
  const current = useRef(text)
  const dirty = useRef(draft != null)
  const mounted = useRef(true)
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  const save = async () => {
    clearTimeout(timer.current)
    const value = current.current
    if (mounted.current) setStatus("저장 중…")
    try {
      await enqueue(id, value)
      if (sessionStorage.getItem(key) === value) sessionStorage.removeItem(key)
      if (current.current === value) {
        dirty.current = false
        if (mounted.current) {
          setStatus("저장됨")
          setError("")
        }
      }
    } catch (e) {
      if (mounted.current) {
        setError(errorText(e))
        setStatus("저장 대기")
      }
    }
  }
  useEffect(() => {
    mounted.current = true
    if (dirty.current) void save()
    else
      void (async () => {
        try {
          await pending.get(id)
          const notes = await api.notes(id)
          if (mounted.current && !dirty.current && current.current === initial) {
            current.current = notes.content
            setText(notes.content)
          }
        } catch (e) {
          if (mounted.current) setError(errorText(e))
        }
      })()
    return () => {
      mounted.current = false
      clearTimeout(timer.current)
      if (dirty.current) void save()
    }
  }, [id])
  return (
    <div className="scratchpad padded stack">
      <textarea
        aria-label="분석 메모"
        rows={6}
        value={text}
        placeholder="확인한 흔적이나 다음 조사 단계를 기록하세요."
        onChange={(e) => {
          current.current = e.target.value
          setText(e.target.value)
          dirty.current = true
          sessionStorage.setItem(key, e.target.value)
          setStatus("저장 대기")
          clearTimeout(timer.current)
          timer.current = setTimeout(() => void save(), 850)
        }}
      />
      <div className="between">
        <small role="status" className="scratch-status">
          <i aria-hidden="true" className={"dot " + (status === "저장됨" ? "good" : "")} />
          {status}
        </small>
        <button onClick={() => void save()} disabled={status === "저장 중…"}>
          <Save size={13} aria-hidden="true" />
          메모 저장
        </button>
      </div>
      <Diagnostic message={error} />
    </div>
  )
}
