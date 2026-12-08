import { useState } from "react"
import { Save } from "lucide-react"
import { api } from "../api/client"
import { useAction } from "../api/hooks"
import { Diagnostic, Modal } from "./UI"

export function RuleForm({
  name = "",
  spl = "",
  description = "",
  close,
  saved,
}: {
  name?: string
  spl?: string
  description?: string
  close: () => void
  saved: (name: string) => void
}) {
  const [title, setTitle] = useState(name)
  const [query, setQuery] = useState(spl)
  const [desc, setDesc] = useState(description)
  const action = useAction()
  return (
    <Modal
      title="dfir_base에 탐지 룰 저장"
      close={() => {
        if (!action.busy) close()
      }}
    >
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault()
          void action.run(async () => {
            await api.saveRule({ name: title.trim(), search: query.trim(), description: desc })
            saved(title.trim())
            close()
          })
        }}
      >
        <label>
          룰 이름
          <input required value={title} onChange={(e) => setTitle(e.target.value)} />
        </label>
        <small>같은 이름의 Saved Search가 있으면 내용을 갱신합니다.</small>
        <label>
          설명
          <input value={desc} onChange={(e) => setDesc(e.target.value)} />
        </label>
        <label>
          SPL
          <textarea
            required
            spellCheck={false}
            className="editor"
            rows={5}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </label>
        <Diagnostic message={action.error} />
        <button className="primary" disabled={action.busy || !title.trim() || !query.trim()}>
          <Save size={14} aria-hidden="true" />
          {action.busy ? "저장 중…" : "탐지 룰 저장"}
        </button>
      </form>
    </Modal>
  )
}
