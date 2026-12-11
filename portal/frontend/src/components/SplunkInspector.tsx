import { useEffect, useMemo, useState } from "react"
import {
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Copy,
  Download,
  Filter,
  Minus,
  Plus,
  Search,
  WrapText,
  X,
} from "lucide-react"
import type { Json, Row } from "../types/api"
import { Badge, Empty, utc, valueText } from "./UI"

export const INTERNAL_SPLUNK_FIELDS = new Set([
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

const METADATA_NO_SPATH = new Set(["index", "sourcetype", "source", "host"])

const PRIORITY_FIELDS = [
  "_time",
  "event_uid",
  "sourcetype",
  "EventCode",
  "host",
  "User",
  "ProcessId",
  "ParentProcessId",
  "Image",
  "ParentImage",
  "CommandLine",
  "ParentCommandLine",
  "TargetObject",
  "Details",
  "TargetFilename",
  "method",
  "uri",
  "uri_path",
  "user_agent",
  "src_ip",
  "dest_ip",
  "dest_port",
  "bytes_in",
  "payload_sha256",
  "Hashes",
]

export function parseRawJson(row: Row): Row | null {
  const raw = row._raw
  if (typeof raw !== "string") return null
  const trimmed = raw.trim()
  if (!trimmed.startsWith("{")) return null
  try {
    const parsed = JSON.parse(trimmed)
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Row) : null
  } catch {
    return null
  }
}

export function cleanScalar(value: Json | undefined): Json | undefined {
  if (!Array.isArray(value)) return value
  const unique: Json[] = []
  const seen = new Set<string>()
  for (const item of value) {
    if (item == null || item === "") continue
    const key = typeof item === "object" ? JSON.stringify(item) : String(item)
    if (!seen.has(key)) {
      seen.add(key)
      unique.push(item)
    }
  }
  if (unique.length === 0) return ""
  if (unique.length === 1) return unique[0]
  return unique
}

export function cellText(key: string, value: Json | undefined): string {
  const cleaned = cleanScalar(value)
  if (cleaned == null || cleaned === "") return "—"
  const text = valueText(cleaned)
  return key === "_time" ? utc(text) : text
}

export function resolveField(row: Row, parsed: Row | null, key: string): Json | undefined {
  const direct = cleanScalar(row[key])
  if (direct !== undefined && direct !== "") return direct
  return cleanScalar(parsed?.[key])
}

export function mergedRowFields(row: Row): {
  primary: [string, Json][]
  internal: [string, Json][]
  parsedRaw: Row | null
} {
  const parsedRaw = parseRawJson(row)
  const merged = new Map<string, Json>()
  if (parsedRaw) {
    for (const [k, v] of Object.entries(parsedRaw)) {
      const cleaned = cleanScalar(v)
      if (cleaned !== undefined && cleaned !== "") merged.set(k, cleaned)
    }
  }
  for (const [k, v] of Object.entries(row)) {
    if (k === "_raw") continue
    const cleaned = cleanScalar(v)
    if (cleaned !== undefined && cleaned !== "") merged.set(k, cleaned)
  }
  const priorityIndex = (k: string) => {
    const idx = PRIORITY_FIELDS.indexOf(k)
    return idx === -1 ? PRIORITY_FIELDS.length : idx
  }
  const primary: [string, Json][] = []
  const internal: [string, Json][] = []
  for (const [k, v] of merged.entries()) {
    if (INTERNAL_SPLUNK_FIELDS.has(k)) internal.push([k, v])
    else primary.push([k, v])
  }
  primary.sort((a, b) => priorityIndex(a[0]) - priorityIndex(b[0]) || a[0].localeCompare(b[0]))
  internal.sort((a, b) => a[0].localeCompare(b[0]))
  return { primary, internal, parsedRaw }
}

export function rowSummaryLine(row: Row): string {
  const parsed = parseRawJson(row)
  const ec = resolveField(row, parsed, "EventCode")
  const cmd = resolveField(row, parsed, "CommandLine")
  const image = resolveField(row, parsed, "Image")
  const target = resolveField(row, parsed, "TargetObject")
  const details = resolveField(row, parsed, "Details")
  const targetFile = resolveField(row, parsed, "TargetFilename")
  const method = resolveField(row, parsed, "method")
  const uri = resolveField(row, parsed, "uri")
  const ua = resolveField(row, parsed, "user_agent")

  if (method && uri) {
    return `${valueText(method)} ${valueText(uri)}${ua ? " · " + valueText(ua) : ""}`
  }
  if (cmd) {
    return `${ec ? `[ID ${valueText(ec)}] ` : ""}${valueText(cmd)}`
  }
  if (target) {
    return `${ec ? `[ID ${valueText(ec)}] ` : ""}${valueText(target)}${details ? " = " + valueText(details) : ""}`
  }
  if (targetFile) {
    return `${ec ? `[ID ${valueText(ec)}] ` : ""}${valueText(targetFile)}`
  }
  if (image) {
    return `${ec ? `[ID ${valueText(ec)}] ` : ""}${valueText(image)}`
  }
  const fallback = Object.entries(row)
    .filter(([k]) => !INTERNAL_SPLUNK_FIELDS.has(k) && k !== "_time" && k !== "_raw" && k !== "host")
    .slice(0, 3)
    .map(([k, v]) => `${k}=${valueText(cleanScalar(v))}`)
    .join(" · ")
  if (fallback) return fallback
  if (typeof row._raw === "string") return row._raw.slice(0, 140)
  return "이벤트 상세 보기"
}

/**
 * Insert a Splunk field filter (`field="val"` or `field!="val"`) safely:
 * - Escapes Windows backslashes (`\\`) and double quotes (`\"`) for Splunk `search`
 * - Inserts `| spath` automatically when filtering a JSON field on a query without `spath`
 * - Places `| search` BEFORE trailing formatting/aggregation pipes (`table`, `sort`, `head`, `stats`, etc.)
 */
export function applySplFilter(
  spl: string,
  field: string,
  value: string,
  operator: "=" | "!=" = "=",
): string {
  const escaped = String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"')
  const clause = `${field}${operator}"${escaped}"`
  const trimmed = spl.trim()
  if (!trimmed) return `search ${clause}`

  const needsSpath = !METADATA_NO_SPATH.has(field) && !/\|\s*spath\b/i.test(trimmed)
  const tailMatch =
    /\s*\|\s*(?:table|fields|sort|head|tail|stats|timechart|chart|top|rare|dedup|fieldformat|rename)\b/i.exec(
      trimmed,
    )
  const prefix = tailMatch ? trimmed.slice(0, tailMatch.index).trimEnd() : trimmed
  const suffix = tailMatch ? " " + trimmed.slice(tailMatch.index).trimStart() : ""
  const spathPart = needsSpath ? " | spath" : ""
  return `${prefix}${spathPart} | search ${clause}${suffix}`
}

function escapeCsvCell(text: string): string {
  if (/[",\r\n]/.test(text)) return '"' + text.replace(/"/g, '""') + '"'
  return text
}

export function exportRowsCsv(rows: Row[], keys: string[], filename = "splunk-results.csv") {
  const parsedRaws = rows.map(parseRawJson)
  const header = keys.map(escapeCsvCell).join(",")
  const lines = rows.map((row, idx) =>
    keys
      .map((k) => {
        const val = resolveField(row, parsedRaws[idx], k)
        return escapeCsvCell(val == null ? "" : k === "_time" ? utc(valueText(val)) : valueText(val))
      })
      .join(","),
  )
  const blob = new Blob(["\uFEFF" + [header, ...lines].join("\r\n")], { type: "text/csv;charset=utf-8" })
  const url = URL.createObjectURL(blob)
  const a = document.createElement("a")
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      className="spl-micro-btn"
      title={copied ? "복사됨" : label}
      aria-label={copied ? "복사됨" : label}
      onClick={async (e) => {
        e.stopPropagation()
        try {
          await navigator.clipboard.writeText(value)
          setCopied(true)
          window.setTimeout(() => setCopied(false), 1400)
        } catch {
          // Clipboard may be unavailable in non-secure contexts
        }
      }}
    >
      {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
    </button>
  )
}

export function EventInspector({
  row,
  rowNumber,
  totalCount,
  onPrev,
  onNext,
  onClose,
  onFilter,
}: {
  row: Row
  rowNumber: number
  totalCount: number
  onPrev?: () => void
  onNext?: () => void
  onClose: () => void
  onFilter: (field: string, value: string, operator: "=" | "!=") => void
}) {
  const [mode, setMode] = useState<"fields" | "raw">("fields")
  const [fieldQuery, setFieldQuery] = useState("")
  const { primary, internal, parsedRaw } = useMemo(() => mergedRowFields(row), [row])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose()
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [onClose])

  const filteredPrimary = useMemo(() => {
    const q = fieldQuery.trim().toLowerCase()
    if (!q) return primary
    return primary.filter(([k, v]) => k.toLowerCase().includes(q) || valueText(v).toLowerCase().includes(q))
  }, [primary, fieldQuery])

  const timeVal = resolveField(row, parsedRaw, "_time")
  const sourcetypeVal = resolveField(row, parsedRaw, "sourcetype")
  const ecVal = resolveField(row, parsedRaw, "EventCode")
  const uidVal = resolveField(row, parsedRaw, "event_uid")

  const prettyRaw = useMemo(() => {
    if (parsedRaw) return JSON.stringify(parsedRaw, null, 2)
    if (typeof row._raw === "string") return row._raw
    return JSON.stringify(row, null, 2)
  }, [parsedRaw, row])

  const fullEventJson = useMemo(() => JSON.stringify(row, null, 2), [row])

  return (
    <section className="spl-inspector" aria-label="선택한 이벤트 상세 정보">
      <header className="spl-inspector-head">
        <div className="spl-inspector-meta">
          <Badge tone="good">#{rowNumber} / {totalCount}</Badge>
          {timeVal != null && <code className="spl-inspector-time">{utc(valueText(timeVal))}</code>}
          {sourcetypeVal != null && <Badge tone="tag">{valueText(sourcetypeVal)}</Badge>}
          {ecVal != null && <Badge>EventCode {valueText(ecVal)}</Badge>}
          {uidVal != null && <code className="case-id">{valueText(uidVal)}</code>}
        </div>
        <div className="spl-inspector-nav">
          <button type="button" onClick={onPrev} disabled={!onPrev} title="이전 이벤트 (↑)" aria-label="이전 이벤트">
            <ChevronLeft size={14} aria-hidden="true" />
            이전
          </button>
          <button type="button" onClick={onNext} disabled={!onNext} title="다음 이벤트 (↓)" aria-label="다음 이벤트">
            다음
            <ChevronRight size={14} aria-hidden="true" />
          </button>
          <button type="button" className="icon-btn" onClick={onClose} title="상세 닫기 (Esc)" aria-label="상세 닫기">
            <X size={15} aria-hidden="true" />
          </button>
        </div>
      </header>

      <div className="spl-inspector-bar">
        <div className="spl-inspector-tabs" role="tablist" aria-label="상세 보기 형식">
          <button
            type="button"
            role="tab"
            aria-selected={mode === "fields"}
            className={mode === "fields" ? "active" : ""}
            onClick={() => setMode("fields")}
          >
            파싱된 필드 ({primary.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "raw"}
            className={mode === "raw" ? "active" : ""}
            onClick={() => setMode("raw")}
          >
            원시 JSON / _raw
          </button>
        </div>
        {mode === "fields" ? (
          <label className="spl-mini-search">
            <Search size={13} aria-hidden="true" />
            <input
              type="search"
              placeholder="필드명 또는 값 필터…"
              aria-label="상세 필드 필터"
              value={fieldQuery}
              onChange={(e) => setFieldQuery(e.target.value)}
            />
          </label>
        ) : (
          <div className="actions">
            <CopyButton value={prettyRaw} label="원시 JSON 복사" />
            <small className="muted">원문 복사</small>
          </div>
        )}
      </div>

      {mode === "fields" ? (
        <div className="spl-inspector-body">
          <p className="spl-inspector-hint">
            각 필드의 <strong>+</strong>(포함) · <strong>-</strong>(제외) 버튼을 누르면 SPL 쿼리에 즉시 반영되어 재검색됩니다.
          </p>
          <div className="spl-kv-list">
            {filteredPrimary.map(([k, v]) => {
              const rawStr = valueText(v)
              const formatted = k === "_time" ? utc(rawStr) : rawStr
              const filterable = k !== "_time" && rawStr !== "" && rawStr !== "—"
              return (
                <div className="spl-kv-row" key={k}>
                  <code className="spl-kv-key">{k}</code>
                  <div className="spl-kv-val">
                    <code>{formatted}</code>
                  </div>
                  <div className="spl-kv-actions">
                    {filterable && (
                      <>
                        <button
                          type="button"
                          className="spl-micro-btn include"
                          title={`${k}="${rawStr}" 조건 추가 및 재검색`}
                          aria-label={`${k} 포함 필터`}
                          onClick={() => onFilter(k, rawStr, "=")}
                        >
                          <Plus size={12} aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          className="spl-micro-btn exclude"
                          title={`${k}!="${rawStr}" 제외 조건 추가 및 재검색`}
                          aria-label={`${k} 제외 필터`}
                          onClick={() => onFilter(k, rawStr, "!=")}
                        >
                          <Minus size={12} aria-hidden="true" />
                        </button>
                      </>
                    )}
                    <CopyButton value={formatted} label={`${k} 값 복사`} />
                  </div>
                </div>
              )
            })}
            {!filteredPrimary.length && <p className="muted">일치하는 필드가 없습니다.</p>}
          </div>
          {internal.length > 0 && (
            <details className="spl-internal-meta">
              <summary>Splunk 내부 메타데이터 ({internal.length})</summary>
              <div className="spl-kv-list">
                {internal.map(([k, v]) => (
                  <div className="spl-kv-row" key={k}>
                    <code className="spl-kv-key">{k}</code>
                    <div className="spl-kv-val">
                      <code>{valueText(v)}</code>
                    </div>
                    <div className="spl-kv-actions">
                      <CopyButton value={valueText(v)} label={`${k} 복사`} />
                    </div>
                  </div>
                ))}
              </div>
            </details>
          )}
        </div>
      ) : (
        <div className="spl-inspector-body stack">
          <div>
            <div className="between">
              <small className="muted">원시 이벤트 (_raw)</small>
              <CopyButton value={prettyRaw} label="_raw 복사" />
            </div>
            <pre className="spl-raw-pre">{prettyRaw}</pre>
          </div>
          <details>
            <summary>전체 Splunk 응답 객체 (JSON)</summary>
            <pre className="spl-raw-pre">{fullEventJson}</pre>
          </details>
        </div>
      )}
    </section>
  )
}

export function SplunkTable({
  rows,
  fields,
  bucketLabel,
  onClearBucket,
  onFilter,
}: {
  rows: Row[]
  fields?: string[]
  bucketLabel?: string
  onClearBucket?: () => void
  onFilter: (field: string, value: string, operator: "=" | "!=") => void
}) {
  const [quickFilter, setQuickFilter] = useState("")
  const [wrap, setWrap] = useState(false)
  const [sort, setSort] = useState<{ key: string; dir: "asc" | "desc" } | null>(null)
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null)

  const keys = useMemo(() => {
    const allKeys = fields?.length ? fields : [...new Set(rows.flatMap((row) => Object.keys(row)))]
    const hasRaw = allKeys.includes("_raw")
    const visible = allKeys.filter((k) => !INTERNAL_SPLUNK_FIELDS.has(k) && (!hasRaw || k !== "_raw"))
    const base = visible.length ? visible : allKeys
    // When full raw events are returned (not an explicit `| table`), surface key DFIR columns first
    if (!hasRaw) return base
    const rank = (k: string) => {
      const idx = PRIORITY_FIELDS.indexOf(k)
      return idx === -1 ? PRIORITY_FIELDS.length : idx
    }
    return [...base].sort((a, b) => rank(a) - rank(b) || a.localeCompare(b))
  }, [rows, fields])

  const indexedRows = useMemo(
    () => rows.map((row, idx) => ({ row, parsed: parseRawJson(row), origIdx: idx })),
    [rows],
  )

  const filtered = useMemo(() => {
    const q = quickFilter.trim().toLowerCase()
    if (!q) return indexedRows
    return indexedRows.filter(({ row, parsed }) => {
      if (typeof row._raw === "string" && row._raw.toLowerCase().includes(q)) return true
      for (const k of keys) {
        const val = resolveField(row, parsed, k)
        if (val != null && valueText(val).toLowerCase().includes(q)) return true
      }
      return false
    })
  }, [indexedRows, quickFilter, keys])

  const sorted = useMemo(() => {
    if (!sort) return filtered
    const { key, dir } = sort
    const mul = dir === "asc" ? 1 : -1
    return [...filtered].sort((a, b) => {
      const av = cellText(key, resolveField(a.row, a.parsed, key))
      const bv = cellText(key, resolveField(b.row, b.parsed, key))
      const an = Number(av)
      const bn = Number(bv)
      if (av !== "—" && bv !== "—" && !Number.isNaN(an) && !Number.isNaN(bn)) {
        return (an - bn) * mul
      }
      return av.localeCompare(bv) * mul
    })
  }, [filtered, sort])

  // Keep selected index valid when filter/rows change
  const activePos = selectedIndex != null && selectedIndex < sorted.length ? selectedIndex : null
  const activeEntry = activePos != null ? sorted[activePos] : null

  function toggleSort(k: string) {
    setSelectedIndex(null)
    setSort((curr) => {
      if (!curr || curr.key !== k) return { key: k, dir: "asc" }
      if (curr.dir === "asc") return { key: k, dir: "desc" }
      return null
    })
  }

  if (!rows.length) {
    return (
      <div className="padded">
        {bucketLabel && onClearBucket && (
          <div className="spl-active-filter">
            <Filter size={13} aria-hidden="true" />
            <span>시간 구간 필터: {bucketLabel}</span>
            <button type="button" onClick={onClearBucket}>
              필터 해제
            </button>
          </div>
        )}
        <Empty>일치하는 이벤트가 없습니다.</Empty>
      </div>
    )
  }

  return (
    <div className="spl-table-wrap">
      <div className="spl-table-toolbar">
        <label className="spl-mini-search grow">
          <Search size={14} aria-hidden="true" />
          <input
            type="search"
            placeholder="결과 내 즉시 검색 (명령어, 파일명, PID, URI 등)…"
            aria-label="결과 내 즉시 검색"
            value={quickFilter}
            onChange={(e) => {
              setQuickFilter(e.target.value)
              setSelectedIndex(null)
            }}
          />
        </label>
        <div className="spl-toolbar-actions">
          <span className="spl-row-counter">
            {sorted.length !== rows.length
              ? `표시 ${sorted.length.toLocaleString()} / ${rows.length.toLocaleString()}행`
              : `${rows.length.toLocaleString()}행`}
          </span>
          <button
            type="button"
            aria-pressed={wrap}
            className={wrap ? "active" : ""}
            onClick={() => setWrap((w) => !w)}
            title="긴 셀 줄바꿈 전환"
          >
            <WrapText size={13} aria-hidden="true" />
            {wrap ? "한 줄 보기" : "줄바꿈"}
          </button>
          <button
            type="button"
            onClick={() => exportRowsCsv(sorted.map((s) => s.row), keys)}
            title="현재 표시된 결과를 CSV로 다운로드"
          >
            <Download size={13} aria-hidden="true" />
            CSV
          </button>
        </div>
      </div>

      {bucketLabel && onClearBucket && (
        <div className="spl-active-filter">
          <Filter size={13} aria-hidden="true" />
          <span>
            시간 구간 필터 적용 중: <code>{bucketLabel}</code> ({rows.length}건)
          </span>
          <button type="button" onClick={onClearBucket}>
            <X size={12} aria-hidden="true" />
            구간 필터 해제
          </button>
        </div>
      )}

      {activeEntry == null && (
        <p className="spl-click-tip">
          행을 클릭하면 아래에 <strong>전체 파싱 필드 · 원시 JSON</strong>이 열리고, 각 필드에서 바로 <strong>+ 포함 / - 제외 / 복사</strong>할 수 있습니다.
        </p>
      )}

      {!sorted.length ? (
        <Empty>빠른 검색어 &ldquo;{quickFilter}&rdquo;에 일치하는 행이 없습니다.</Empty>
      ) : (
        <div className={"table-scroll event-scroll" + (activeEntry ? " has-inspector" : "")}>
          <table className={"logs spl-interactive-table" + (wrap ? " is-wrapped" : "")}>
            <thead>
              <tr>
                <th className="spl-col-idx" aria-label="행 번호">#</th>
                {keys.map((k) => {
                  const isSorted = sort?.key === k
                  return (
                    <th key={k} aria-sort={isSorted ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}>
                      <button
                        type="button"
                        className={"spl-sort-btn" + (isSorted ? " sorted" : "")}
                        onClick={() => toggleSort(k)}
                      >
                        <span>{k === "_time" ? "_time (UTC)" : k}</span>
                        {isSorted &&
                          (sort.dir === "asc" ? (
                            <ArrowUp size={12} aria-hidden="true" />
                          ) : (
                            <ArrowDown size={12} aria-hidden="true" />
                          ))}
                      </button>
                    </th>
                  )
                })}
              </tr>
            </thead>
            <tbody>
              {sorted.map(({ row, parsed, origIdx }, pos) => {
                const isSelected = activePos === pos
                return (
                  <tr
                    key={origIdx}
                    tabIndex={0}
                    aria-selected={isSelected}
                    className={isSelected ? "selected" : ""}
                    onClick={() => setSelectedIndex(isSelected ? null : pos)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault()
                        setSelectedIndex(isSelected ? null : pos)
                      } else if (e.key === "ArrowDown" && pos + 1 < sorted.length) {
                        e.preventDefault()
                        setSelectedIndex(pos + 1)
                      } else if (e.key === "ArrowUp" && pos > 0) {
                        e.preventDefault()
                        setSelectedIndex(pos - 1)
                      }
                    }}
                  >
                    <td className="spl-col-idx">
                      <span className="spl-row-num">
                        {isSelected ? (
                          <ChevronDown size={13} aria-hidden="true" />
                        ) : (
                          <ChevronRight size={13} aria-hidden="true" />
                        )}
                        {pos + 1}
                      </span>
                    </td>
                    {keys.map((k) => {
                      const val = resolveField(row, parsed, k)
                      const text = cellText(k, val)
                      return (
                        <td key={k} title={text.length > 40 ? text : undefined}>
                          {text}
                        </td>
                      )
                    })}
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}

      {activeEntry && activePos != null && (
        <EventInspector
          row={activeEntry.row}
          rowNumber={activePos + 1}
          totalCount={sorted.length}
          onPrev={activePos > 0 ? () => setSelectedIndex(activePos - 1) : undefined}
          onNext={activePos + 1 < sorted.length ? () => setSelectedIndex(activePos + 1) : undefined}
          onClose={() => setSelectedIndex(null)}
          onFilter={onFilter}
        />
      )}
    </div>
  )
}
