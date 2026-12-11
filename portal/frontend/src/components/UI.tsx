import { Component, useEffect, useRef, useState } from "react"
import type { ReactNode } from "react"
import { AlertCircle, Check, Copy, Inbox, RefreshCw, X } from "lucide-react"
import type { Json, Row } from "../types/api"

export function bytes(n: number | undefined) {
  if (n == null || !Number.isFinite(n)) return "—"
  const i = n > 0 ? Math.min(4, Math.floor(Math.log(n) / Math.log(1024))) : 0
  return (
    (n / 1024 ** i).toLocaleString("en-US", { maximumFractionDigits: 1 }) +
    " " +
    ["B", "KiB", "MiB", "GiB", "TiB"][i]
  )
}
export function utc(value: string) {
  if (!value) return "—"
  const epoch = /^\d{10}(?:\.\d+)?$/.test(value)
  const iso = /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(value)
    ? value.replace(" ", "T") + "Z"
    : value
  const stamp = new Date(epoch ? Number(value) * 1000 : iso)
  return Number.isNaN(stamp.getTime()) ? value : stamp.toISOString().replace("T", " ").replace(".000Z", "Z")
}
export const valueText = (v: Json | undefined): string => {
  if (v == null) return "—"
  if (Array.isArray(v)) {
    const unique = [...new Set(v.map((item) => (typeof item === "object" ? JSON.stringify(item) : String(item))))]
    return unique.length === 1 ? unique[0] : unique.join(", ")
  }
  return typeof v === "object" ? JSON.stringify(v) : String(v)
}
export const cleanTitle = (s: string) => s.replace(/^\[MOCKUP\]\s*/i, "")
export const difficulty = (s: string) =>
  ({ beginner: "초급", intermediate: "중급", advanced: "고급" })[s] ?? s
const leafBlade = "M13 20c-3-.4-6-2-7-5 1.5.1 3 .7 4 1-1.6-1.5-4.3-3.8-4.7-6.4 1.8.3 3.4 1.3 4.8 2.4-1.5-2.2-2.3-4.8-2.1-6.5 1.7.7 3.1 2.5 4.1 4 .1-2.7.6-5 2.3-7.1 1.2 2.2 1.3 4.7.7 7.2 1.4-1.7 3.2-3 4.7-3.5-.3 2.4-1.6 4.6-3.2 6.5 1.7-.9 3.5-1.6 5.1-1.7-.8 2.8-3 4.8-5.8 6.2 1.5-.3 3-.5 4.1-.3-1.6 2.3-4.1 3.3-7 3.2Z"
const growthStages: Record<string, { label: string; ink: string; ground: string; edge: string }> = {
  beginner: { label: "초급 · 새싹 Lv.1", ink: "#3d8c4b", ground: "#eaf6e7", edge: "#bde0be" },
  intermediate: { label: "중급 · 쑥갓 잎 Lv.2", ink: "#2e6f40", ground: "#dff2df", edge: "#9ec9a6" },
  advanced: { label: "고급 · 쑥갓 단 Lv.3", ink: "#1b4728", ground: "#cfead0", edge: "#7db589" },
}
export function GrowthBadge({ difficulty: level, size = 26 }: { difficulty: string; size?: number }) {
  const { label, ink, ground, edge } = growthStages[level] ?? {
    label: difficulty(level) || "난이도 미정",
    ink: "var(--text-muted)",
    ground: "var(--bg-subtle)",
    edge: "var(--border)",
  }
  return (
    <svg width={size} height={size} viewBox="0 0 26 26" role="img" aria-label={label} fill={ink}>
      <title>{label}</title>
      <rect x=".5" y=".5" width="25" height="25" rx="7" fill={ground} stroke={edge} />
      {level === "beginner" ? (
        <>
          <path d="M13 15C7 16 5 12 4 8c5 0 9 2 9 7Zm0-2c0-6 4-8 9-9-1 6-4 10-9 9Z" />
          <path d="M13 21v-7l4-5" fill="none" stroke={ink} strokeWidth="1.6" strokeLinecap="round" />
        </>
      ) : level === "intermediate" ? (
        <>
          <path d={leafBlade} />
          <path d="m12 23 2-16" stroke={ink} strokeWidth="1.4" strokeLinecap="round" />
          <path d="m12.6 18 1.1-8" stroke={ground} fill="none" strokeLinecap="round" />
        </>
      ) : level === "advanced" ? (
        <g strokeLinecap="round">
          <path d={leafBlade} transform="translate(10 17) rotate(-29) scale(.43 .67) translate(-13 -20)" />
          <path d={leafBlade} transform="translate(16 17) rotate(29) scale(.43 .67) translate(-13 -20)" />
          <path d={leafBlade} transform="translate(13 16) scale(.43 .75) translate(-13 -20)" />
          <path d="m10 17 4 6m-1-8v8m3-6-4 6" fill="none" stroke={ink} strokeWidth="1.3" />
          <path d="m11 20 4 .5" fill="none" stroke={edge} strokeWidth="1.5" />
        </g>
      ) : (
        <path d="M9 13h8" fill="none" stroke={ink} strokeWidth="2" />
      )}
    </svg>
  )
}
export const TierShield = GrowthBadge
const technicalValue =
  /(\b(?:\d{4}-\d\d-\d\d[ T])?\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|\s*UTC)?\b|\b(?:[\da-f]{64}|[\da-f]{32})\b|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:Event(?:\s*ID|Code)|PID)\s*[=:]?\s*\d+\b)/i
export function TechnicalText({ text }: { text: string }) {
  return text.split(technicalValue).map((part, index) =>
    index % 2 ? (
      <span className="mono" key={index}>
        {part}
      </span>
    ) : (
      part
    ),
  )
}
export function Badge({ children, tone = "" }: { children: ReactNode; tone?: string }) {
  return <span className={"badge " + tone}>{children}</span>
}
export function Diagnostic({ message, retry }: { message?: string; retry?: () => void }) {
  if (!message) return null
  return (
    <div className="diagnostic" role="alert">
      <AlertCircle size={16} aria-hidden="true" />
      <span>{message}</span>
      {retry && <button onClick={retry}>다시 시도</button>}
    </div>
  )
}
export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="empty">
      <Inbox size={19} aria-hidden="true" />
      <span>{children}</span>
    </div>
  )
}
export function Load({
  resource,
}: {
  resource: { error: string; loading: boolean; data?: unknown; reload: () => void }
}) {
  return (
    <>
      <Diagnostic message={resource.error} retry={resource.reload} />
      {resource.loading && resource.data === undefined && (
        <p className="loading" role="status">
          불러오는 중…
        </p>
      )}
    </>
  )
}
export function Reload({ onClick, busy }: { onClick: () => void; busy?: boolean }) {
  return (
    <button onClick={onClick} disabled={busy}>
      <RefreshCw size={14} aria-hidden="true" />
      새로 고침
    </button>
  )
}
export function Header({
  section,
  title,
  subtitle,
  children,
}: {
  section?: string
  title: string
  subtitle?: string
  children?: ReactNode
}) {
  return (
    <header className="page-heading">
      {section && section !== title && <p className="heading-section">{section}</p>}
      <div className="title-line">
        <div>
          <h1>{title}</h1>
          {subtitle && <p className="heading-subtitle">{subtitle}</p>}
        </div>
        {children && <div className="actions">{children}</div>}
      </div>
    </header>
  )
}
export function Panel({
  title,
  icon,
  action,
  children,
  className = "",
}: {
  title: string
  icon?: ReactNode
  action?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <section className={"panel " + className}>
      <header className="panel-head">
        <h2>
          {icon}
          {title}
        </h2>
        {action}
      </header>
      {children}
    </section>
  )
}
export function Modal({ title, close, children }: { title: string; close: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const d = ref.current
    d?.showModal()
    return () => d?.close()
  }, [])
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault()
        close()
      }}
    >
      <div className="panel-head">
        <h2>{title}</h2>
        <button className="icon-btn" onClick={close} aria-label="닫기">
          <X size={16} aria-hidden="true" />
        </button>
      </div>
      <div className="padded">{children}</div>
    </dialog>
  )
}
export function CopyValue({ value, label }: { value: string; label: string }) {
  const [status, setStatus] = useState("")
  if (!value) return <span className="muted">미등록</span>
  return (
    <div className="hash">
      <code title={value}>{value}</code>
      <button
        className="icon-btn"
        title={label + " 복사"}
        aria-label={label + " 복사"}
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(value)
            setStatus("복사됨")
          } catch {
            setStatus("복사 실패")
          }
        }}
      >
        {status === "복사됨" ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
      </button>
      <small role="status">{status}</small>
    </div>
  )
}
const INTERNAL_LOG_FIELDS = new Set([
  "_bkt",
  "_cd",
  "_si",
  "_indextime",
  "_serial",
  "_sourcetype",
  "_kv",
  "_subsecond",
  "splunk_server",
  "linecount",
])
function parseRawJson(row: Row): Row | null {
  const raw = row._raw
  if (typeof raw !== "string" || !raw.startsWith("{")) return null
  try {
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === "object" ? (parsed as Row) : null
  } catch {
    return null
  }
}
export function Rows({ rows, fields }: { rows: Row[]; fields?: string[] }) {
  if (!rows.length) return <Empty>일치하는 이벤트가 없습니다.</Empty>
  const allKeys = fields?.length ? fields : [...new Set(rows.flatMap((row) => Object.keys(row)))]
  const visible = allKeys.filter((k) => !INTERNAL_LOG_FIELDS.has(k))
  const keys = visible.length ? visible : allKeys
  const parsedRaws = rows.map(parseRawJson)
  return (
    <div className="table-scroll event-scroll">
      <table className="logs">
        <thead>
          <tr>
            {keys.map((k) => (
              <th key={k}>{k === "_time" ? "_time (UTC)" : k}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => {
            const parsed = parsedRaws[i]
            return (
              <tr key={i}>
                {keys.map((k) => {
                  const val = row[k] !== undefined && row[k] !== "" ? row[k] : parsed?.[k]
                  return <td key={k}>{k === "_time" ? utc(valueText(val)) : valueText(val)}</td>
                })}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
export function Tabs<T extends string>({
  options,
  active,
  select,
  variant = "underline",
}: {
  options: readonly T[]
  active: T
  select: (t: T) => void
  variant?: "underline" | "pills"
}) {
  return (
    <div className={"tabs tabs-" + variant}>
      {options.map((o) => (
        <button
          key={o}
          aria-pressed={active === o}
          className={active === o ? "selected" : ""}
          onClick={() => select(o)}
        >
          {o}
        </button>
      ))}
    </div>
  )
}
export function Meter({ current, total }: { current: number; total: number }) {
  return <progress aria-label={current + " / " + total} value={current} max={total || 1} />
}
export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false }
  static getDerivedStateFromError() {
    return { failed: true }
  }
  render() {
    if (this.state.failed)
      return (
        <Diagnostic
          message="이 화면의 데이터를 표시할 수 없습니다. 서버 응답 형식을 확인하거나 다시 불러오세요."
          retry={() => this.setState({ failed: false })}
        />
      )
    return this.props.children
  }
}
