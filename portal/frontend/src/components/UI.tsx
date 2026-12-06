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
export const valueText = (v: Json | undefined): string =>
  v == null ? "—" : typeof v === "object" ? JSON.stringify(v) : String(v)
export const cleanTitle = (s: string) => s.replace(/^\[MOCKUP\]\s*/i, "")
export const difficulty = (s: string) =>
  ({ beginner: "초급", intermediate: "중급", advanced: "고급" })[s] ?? s
const tiers: Record<string, { rank: string; fill: string; edge: string }> = {
  beginner: { rank: "1", fill: "#59a96a", edge: "#4d9a34" },
  intermediate: { rank: "2", fill: "#cd7f57", edge: "#ac6444" },
  advanced: { rank: "3", fill: "#d99b26", edge: "#b27c19" },
}
export function TierShield({ difficulty: level, size = 24 }: { difficulty: string; size?: number }) {
  const { rank, fill, edge } = tiers[level] ?? { rank: "–", fill: "#8b96a6", edge: "#697586" }
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 28 30"
      role="img"
      aria-label={difficulty(level) || "난이도 미정"}
    >
      <path d="M14 1.5 25 6v14.8L14 28.5 3 22V6Z" fill={fill} stroke={edge} strokeWidth="1.5" />
      <path d="m14 2 10 4.4L14 11 4 6.4Z" fill="white" opacity=".32" />
      <path d="M4 7.5 8.5 11v9L14 27 4 21.5Z" fill="white" opacity=".19" />
      <text x="14.5" y="20.8" fill="white" fontSize="15" fontWeight="800" textAnchor="middle">
        {rank}
      </text>
    </svg>
  )
}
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
      <AlertCircle size={16} />
      <span>{message}</span>
      {retry && <button onClick={retry}>다시 시도</button>}
    </div>
  )
}
export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="empty">
      <Inbox size={19} />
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
      <RefreshCw size={14} />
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
          <X size={16} />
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
        {status === "복사됨" ? <Check size={13} /> : <Copy size={13} />}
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
