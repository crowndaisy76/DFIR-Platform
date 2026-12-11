import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import {
  ArrowUpRight,
  CalendarClock,
  Check,
  CirclePause,
  Clock3,
  Copy,
  History,
  Minus,
  Play,
  Plus,
  Radio,
  Save,
  Search,
  Trash2,
  Unplug,
} from "lucide-react"
import { api } from "../api/client"
import { useAction, useResource } from "../api/hooks"
import type { Row, Rule, RuleResult, SearchResult } from "../types/api"
import {
  Badge,
  Diagnostic,
  Empty,
  Header,
  Load,
  Panel,
  Reload,
  Tabs,
  utc,
  valueText,
} from "../components/UI"
import { RuleForm } from "../components/RuleForm"
import {
  applySplFilter,
  cleanScalar,
  INTERNAL_SPLUNK_FIELDS,
  parseRawJson,
  resolveField,
  rowSummaryLine,
  SplunkTable,
} from "../components/SplunkInspector"

const HISTORY_KEY = "sf.splunk.history.v1"
const MAX_HISTORY = 12

function loadHistory(): string[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : []
  } catch {
    return []
  }
}

function saveHistory(items: string[]) {
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, MAX_HISTORY)))
  } catch {
    // Ignore quota/storage errors
  }
}

function IndexForm({ saved, cancel }: { saved: (message: string) => void; cancel: () => void }) {
  const [name, setName] = useState("")
  const [size, setSize] = useState(2048)
  const action = useAction()
  return (
    <form
      className="spl-index-form"
      onSubmit={(e) => {
        e.preventDefault()
        void action.run(async () => {
          const created = await api.createIndex(name.trim(), size)
          saved(created.warning ?? created.name + " 인덱스를 생성했습니다.")
        })
      }}
    >
      <label>
        인덱스 이름
        <input
          required
          pattern="[a-z0-9_]+"
          title="영문 소문자, 숫자, 밑줄"
          className="mono"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </label>
      <label>
        용량 한도 (MB)
        <input
          required
          type="number"
          min={1}
          value={size || ""}
          onChange={(e) => setSize(Number(e.target.value))}
        />
      </label>
      <button className="primary" disabled={action.busy}>
        생성
      </button>
      <button type="button" disabled={action.busy} onClick={cancel}>
        취소
      </button>
      <Diagnostic message={action.error} />
    </form>
  )
}

const presets: [string, string][] = [
  ["전체 조회", " | head 50"],
  ["프로세스 생성 · ID 1", " | spath | search EventCode=1 | sort 0 _time"],
  ["레지스트리 변경 · ID 13", " | spath | search EventCode=13 | sort 0 _time"],
  ["파일 생성 · ID 11", " | spath | search EventCode=11 | sort 0 _time"],
  ["HTTP 로그", ' sourcetype="*http*" | sort 0 _time'],
  [
    "소스별 이벤트 수",
    ' | spath | fillnull value="(none)" EventCode | stats count by sourcetype EventCode',
  ],
]

const views = ["Table", "Events (Raw)", "API / SPL 실행 정보"] as const

const EXPLORER_PRIORITY = [
  "sourcetype",
  "EventCode",
  "host",
  "Image",
  "ParentImage",
  "method",
  "uri",
  "user_agent",
  "ProcessId",
  "TargetObject",
]

type FieldEntry = {
  field: string
  distinctCount: number
  values: { value: string; count: number }[]
}

// Merge Splunk's REST field_summary with JSON _raw extracted fields so Field Explorer stays rich
// even when users run plain `index=case_ir_00 | head 50` without `| spath`.
function buildFieldExplorer({ rows, field_summary }: SearchResult): FieldEntry[] {
  const counts = new Map<string, Map<string, number>>()
  const track = (field: string, val: string) => {
    if (!field || !val || INTERNAL_SPLUNK_FIELDS.has(field) || field === "_raw" || field === "_time") return
    let map = counts.get(field)
    if (!map) {
      map = new Map()
      counts.set(field, map)
    }
    map.set(val, (map.get(val) ?? 0) + 1)
  }

  for (const row of rows) {
    const parsed = parseRawJson(row)
    const keys = new Set<string>([
      ...Object.keys(row),
      ...(parsed ? Object.keys(parsed) : []),
    ])
    for (const k of keys) {
      if (INTERNAL_SPLUNK_FIELDS.has(k) || k === "_raw" || k === "_time") continue
      const val = resolveField(row, parsed, k)
      if (val == null || val === "") continue
      if (Array.isArray(val)) {
        for (const item of val) {
          if (item != null && item !== "") track(k, valueText(item))
        }
      } else {
        track(k, valueText(val))
      }
    }
  }

  const allFieldNames = new Set<string>([...Object.keys(field_summary), ...counts.keys()])
  const entries: FieldEntry[] = []

  for (const field of allFieldNames) {
    if (INTERNAL_SPLUNK_FIELDS.has(field) || field === "_raw" || field === "_time") continue
    const localMap = counts.get(field)
    const serverValues = field_summary[field]
    let topValues: { value: string; count: number }[]
    let distinctCount: number

    if (localMap && localMap.size > 0) {
      distinctCount = Math.max(localMap.size, serverValues?.length ?? 0)
      topValues = [...localMap.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .slice(0, 8)
        .map(([value, count]) => ({ value, count }))
    } else if (serverValues?.length) {
      distinctCount = serverValues.length
      topValues = serverValues.slice(0, 8)
    } else {
      continue
    }
    entries.push({ field, distinctCount, values: topValues })
  }

  const rank = (f: string) => {
    const idx = EXPLORER_PRIORITY.indexOf(f)
    return idx === -1 ? EXPLORER_PRIORITY.length : idx
  }
  entries.sort((a, b) => rank(a.field) - rank(b.field) || a.field.localeCompare(b.field))
  return entries
}

function parseRowEpochMs(row: Row): number {
  const raw = cleanScalar(row._time)
  if (raw == null) return Number.NaN
  const str = valueText(raw)
  if (/^\d{10}(?:\.\d+)?$/.test(str)) return Number(str) * 1000
  const norm = /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(str)
    ? str.replace(" ", "T") + "Z"
    : str
  return Date.parse(norm)
}

function Histogram({
  items,
  selectedBucket,
  onSelectBucket,
  normalize,
}: {
  items: SearchResult["histogram"]
  selectedBucket: number | null
  onSelectBucket: (index: number | null) => void
  normalize?: () => void
}) {
  const [hover, setHover] = useState<number | null>(null)
  const top = Math.max(1, ...items.map((i) => i.count))
  const times = items.map((i) => Date.parse(i.bucket))
  const intervals = times
    .slice(1)
    .map((t, i) => t - times[i])
    .filter((n) => n > 0)
  const interval = intervals.length ? Math.min(...intervals) : 60_000
  const span = times.length ? times[times.length - 1] - times[0] + interval : 1
  const step = (1000 * interval) / span
  const activeIdx = hover ?? selectedBucket
  const active = activeIdx === null ? undefined : items[activeIdx]

  return (
    <div className="spl-histogram">
      <div className="between">
        <div className="actions">
          <h3>시간대별 이벤트</h3>
          {items.length > 0 && (
            <small className="muted">막대를 클릭하면 해당 시간 구간만 테이블에 필터링됩니다</small>
          )}
        </div>
        <output className="spl-chart-readout mono" aria-live="polite">
          {active ? utc(active.bucket) + " · " + active.count + "건" : "UTC"}
        </output>
      </div>
      {items.length ? (
        <div className="spl-plot">
          <div className="spl-y-axis" aria-hidden="true">
            <code>{top}</code>
            <code>0</code>
          </div>
          <svg
            role="group"
            aria-label="시간대별 이벤트 수"
            viewBox="0 0 1000 78"
            preserveAspectRatio="none"
            onMouseLeave={() => setHover(null)}
          >
            {[2, 39, 76].map((y) => (
              <line
                key={y}
                x1="0"
                x2="1000"
                y1={y}
                y2={y}
                stroke="#dce8d7"
                strokeDasharray="4 4"
                vectorEffect="non-scaling-stroke"
              />
            ))}
            {items.map((item, i) => {
              const height = Math.max(3, (item.count / top) * 72)
              const label = utc(item.bucket) + " · " + item.count + "건"
              const isSelected = selectedBucket === i
              const isHover = hover === i
              return (
                <g
                  key={item.bucket}
                  role="button"
                  tabIndex={0}
                  aria-label={label + (isSelected ? " (선택됨)" : "")}
                  aria-pressed={isSelected}
                  onMouseEnter={() => setHover(i)}
                  onClick={() => onSelectBucket(isSelected ? null : i)}
                  onFocus={() => setHover(i)}
                  onBlur={() => setHover(null)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault()
                      onSelectBucket(isSelected ? null : i)
                    }
                  }}
                >
                  <title>{label} (클릭해 이 구간 필터링)</title>
                  <g transform={"translate(" + (1000 * (times[i] - times[0])) / span + ",0)"}>
                    <rect y={0} width={step} height={78} fill="transparent" />
                    <rect
                      x={0.08 * step}
                      width={step * 0.84}
                      height={height}
                      y={76 - height}
                      rx={2}
                      fill={
                        isSelected
                          ? "var(--color-primitive-ssukgat-800)"
                          : isHover
                            ? "var(--spl-active-ink)"
                            : selectedBucket != null
                              ? "#b9d9be"
                              : "var(--color-primitive-ssukgat-500)"
                      }
                    />
                  </g>
                </g>
              )
            })}
          </svg>
          <div className="spl-time-axis">
            <code>{utc(items[0].bucket)}</code>
            <code>{utc(items[items.length - 1].bucket)}</code>
          </div>
        </div>
      ) : (
        <div className="between">
          <small>
            서버가 이 검색의 시간 구간(<code>histogram</code>)을 반환하지 않았습니다.
          </small>
          {normalize && <button onClick={normalize}>시간 형식을 맞춰 다시 검색</button>}
        </div>
      )}
    </div>
  )
}

function RawEventCard({ row, index, defaultOpen }: { row: Row; index: number; defaultOpen: boolean }) {
  const [copied, setCopied] = useState(false)
  const parsed = useMemo(() => parseRawJson(row), [row])
  const pretty = useMemo(
    () => (parsed ? JSON.stringify(parsed, null, 2) : typeof row._raw === "string" ? row._raw : JSON.stringify(row, null, 2)),
    [parsed, row],
  )
  const sourcetype = resolveField(row, parsed, "sourcetype")
  const summary = useMemo(() => rowSummaryLine(row), [row])
  return (
    <details open={defaultOpen || undefined}>
      <summary className="spl-raw-summary">
        <span className="spl-raw-idx">#{index + 1}</span>
        <code className="spl-raw-time">{utc(valueText(cleanScalar(row._time)))}</code>
        {sourcetype != null && <Badge tone="tag">{valueText(sourcetype)}</Badge>}
        <span className="spl-raw-line">{summary}</span>
      </summary>
      <div className="spl-raw-content">
        <div className="between">
          <small className="muted">파싱된 원시 이벤트</small>
          <button
            type="button"
            className="spl-micro-btn"
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(pretty)
                setCopied(true)
                window.setTimeout(() => setCopied(false), 1400)
              } catch {
                // Ignore clipboard errors
              }
            }}
          >
            {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
            <span>{copied ? "복사됨" : "복사"}</span>
          </button>
        </div>
        <pre>{pretty}</pre>
      </div>
    </details>
  )
}

function SearchResults({
  result,
  onFilter,
  normalize,
}: {
  result: SearchResult
  onFilter: (key: string, value: string, operator: "=" | "!=") => void
  normalize?: () => void
}) {
  const [tab, setTab] = useState<(typeof views)[number]>("Table")
  const [selectedBucket, setSelectedBucket] = useState<number | null>(null)
  const [fieldSearch, setFieldSearch] = useState("")
  const [expandAllRaw, setExpandAllRaw] = useState(false)

  const explorer = useMemo(() => buildFieldExplorer(result), [result])
  const visibleFields = useMemo(() => {
    const q = fieldSearch.trim().toLowerCase()
    if (!q) return explorer
    return explorer.filter(
      (f) => f.field.toLowerCase().includes(q) || f.values.some((v) => v.value.toLowerCase().includes(q)),
    )
  }, [explorer, fieldSearch])

  // Compute time bucket boundaries for histogram click filtering
  const bucketBounds = useMemo(() => {
    if (selectedBucket == null || !result.histogram.length) return null
    const times = result.histogram.map((h) => Date.parse(h.bucket))
    const intervals = times
      .slice(1)
      .map((t, i) => t - times[i])
      .filter((n) => n > 0)
    const stepMs = intervals.length ? Math.min(...intervals) : 60_000
    const start = times[selectedBucket]
    const end = selectedBucket + 1 < times.length ? times[selectedBucket + 1] : start + stepMs
    return {
      start,
      end,
      label: utc(result.histogram[selectedBucket].bucket),
    }
  }, [selectedBucket, result.histogram])

  const bucketedRows = useMemo(() => {
    if (!bucketBounds) return result.rows
    return result.rows.filter((r) => {
      const ms = parseRowEpochMs(r)
      return !Number.isNaN(ms) && ms >= bucketBounds.start && ms < bucketBounds.end
    })
  }, [result.rows, bucketBounds])

  return (
    <Panel
      title="검색 결과"
      action={
        <code className="spl-summary">
          {result.total_rows.toLocaleString()}행 · {result.execution_ms} ms
        </code>
      }
    >
      <Histogram
        items={result.histogram}
        selectedBucket={selectedBucket}
        onSelectBucket={setSelectedBucket}
        normalize={normalize}
      />
      {result.truncated && (
        <p className="spl-notice">최대 행 수에 도달했습니다. 검색 조건을 좁히거나 최대 행 수를 늘리세요.</p>
      )}
      <div className="spl-results-split">
        <aside className="spl-fields" aria-label="필드 탐색기">
          <div className="between spl-fields-head">
            <h3>필드 탐색기</h3>
            <span className="counter">{explorer.length}</span>
          </div>
          <label className="spl-mini-search spl-field-search">
            <Search size={12} aria-hidden="true" />
            <input
              type="search"
              placeholder="필드 검색…"
              aria-label="필드 탐색기 검색"
              value={fieldSearch}
              onChange={(e) => setFieldSearch(e.target.value)}
            />
          </label>
          <p className="spl-fields-tip">값 클릭: 포함(+) · 우측 -: 제외</p>
          {visibleFields.map((entry, idx) => (
            <details key={entry.field} open={idx < 4 || fieldSearch.trim().length > 0}>
              <summary>
                <code>{entry.field}</code>
                <span className="counter" title={`검색 결과의 고유 값 수 · 상위 ${entry.values.length}개 표시`}>
                  {entry.distinctCount}
                </span>
              </summary>
              {entry.values.map((v, i) => (
                <div className="spl-field-row" key={i}>
                  <button
                    type="button"
                    className="spl-field-include"
                    title={`${entry.field}="${v.value}" 포함하여 바로 검색`}
                    onClick={() => onFilter(entry.field, v.value, "=")}
                  >
                    <span className="spl-field-value">{v.value}</span>
                    <span className="spl-field-count counter">{v.count}</span>
                  </button>
                  <button
                    type="button"
                    className="spl-field-exclude"
                    title={`${entry.field}!="${v.value}" 제외하여 바로 검색`}
                    aria-label={`${entry.field} ${v.value} 제외`}
                    onClick={() => onFilter(entry.field, v.value, "!=")}
                  >
                    <Minus size={11} aria-hidden="true" />
                  </button>
                </div>
              ))}
            </details>
          ))}
          {!visibleFields.length && (
            <small className="muted">
              {explorer.length ? "일치하는 필드가 없습니다." : "집계된 필드가 없습니다."}
            </small>
          )}
        </aside>
        <div className="spl-result-main">
          <div className="spl-result-tabs between">
            <Tabs options={views} active={tab} select={setTab} />
            {tab === "Events (Raw)" && bucketedRows.length > 0 && (
              <button
                type="button"
                className="spl-expand-btn"
                onClick={() => setExpandAllRaw((v) => !v)}
              >
                {expandAllRaw ? "모두 접기" : "모두 펼치기"}
              </button>
            )}
          </div>
          {tab === "Table" ? (
            <SplunkTable
              rows={bucketedRows}
              fields={result.fields}
              bucketLabel={bucketBounds?.label}
              onClearBucket={bucketBounds ? () => setSelectedBucket(null) : undefined}
              onFilter={onFilter}
            />
          ) : tab === "Events (Raw)" ? (
            <div className="spl-raw-list">
              {bucketedRows.map((r, i) => (
                <RawEventCard key={i + "-" + expandAllRaw} row={r} index={i} defaultOpen={expandAllRaw} />
              ))}
              {!bucketedRows.length && <Empty>일치하는 이벤트가 없습니다.</Empty>}
            </div>
          ) : (
            <div className="padded stack">
              <h3>Splunk REST</h3>
              <code className="spl-endpoint">{result.rest_endpoint}</code>
              <pre>{result.executed_spl}</pre>
              <code className="spl-summary">
                {result.total_rows.toLocaleString()}행 · {result.execution_ms} ms
              </code>
            </div>
          )}
        </div>
      </div>
    </Panel>
  )
}

function SavedRule({
  rule,
  activeIndex,
  onJumpFilter,
}: {
  rule: Rule
  activeIndex: string
  onJumpFilter: (spl: string) => void
}) {
  const action = useAction()
  const [result, setResult] = useState<RuleResult>()
  return (
    <article className="spl-saved-rule stack">
      <div className="between">
        <div className="tags">
          <strong className="mono">{rule.name}</strong>
          <Badge tone="tag">{rule.app}</Badge>
          {rule.disabled && (
            <Badge tone="warn">
              <CirclePause aria-hidden="true" size={13} />
              비활성
            </Badge>
          )}
          <Badge tone="tag">
            {rule.is_scheduled ? (
              <CalendarClock aria-hidden="true" size={13} />
            ) : (
              <Play aria-hidden="true" size={13} />
            )}
            {rule.is_scheduled ? "예약 실행" : "수동 실행"}
          </Badge>
        </div>
        <div className="actions">
          {activeIndex && (
            <button
              className="outline-brand"
              disabled={action.busy}
              onClick={() =>
                void action.run(async () => {
                  setResult(await api.runRule(rule.name, "0", "now", activeIndex))
                })
              }
            >
              <Play aria-hidden="true" size={13} />
              {action.busy ? "실행 중…" : `${activeIndex}에서 실행`}
            </button>
          )}
          <button
            disabled={action.busy}
            onClick={() =>
              void action.run(async () => {
                setResult(await api.runRule(rule.name))
              })
            }
          >
            <Play aria-hidden="true" size={13} />
            {action.busy ? "실행 중…" : "지금 실행"}
          </button>
        </div>
      </div>
      {rule.description && <p>{rule.description}</p>}
      <pre>{rule.search}</pre>
      <Diagnostic message={action.error} />
      {result && (
        <div className="spl-rule-result stack">
          <strong role="status">
            매칭 이벤트 <code>{result.hit_count}</code>건 · <code>{result.execution_ms} ms</code>
          </strong>
          {result.truncated && <small>처음 {result.rows.length}개 이벤트를 표시합니다.</small>}
          <pre>{result.executed_spl}</pre>
          <SplunkTable
            rows={result.rows}
            onFilter={(k, v, op) => onJumpFilter(applySplFilter(result.executed_spl, k, v, op))}
          />
        </div>
      )}
    </article>
  )
}

export function Splunk({ initialIndex }: { initialIndex: string | null }) {
  const health = useResource(api.splunkHealth, 30000)
  const indexes = useResource(api.indexes)
  const rules = useResource(api.rules)
  const [index, setIndex] = useState(initialIndex || "")
  const [spl, setSpl] = useState(index ? "index=" + index + " | head 50" : "")
  const [earliest, setEarliest] = useState("0")
  const [maxRows, setMaxRows] = useState(200)
  const [result, setResult] = useState<SearchResult>()
  const [lastQuery, setLastQuery] = useState("")
  const [history, setHistory] = useState<string[]>(loadHistory)
  const [showHistory, setShowHistory] = useState(false)
  const [indexForm, setIndexForm] = useState(false)
  const [indexMessage, setIndexMessage] = useState("")
  const [saveRule, setSaveRule] = useState(false)
  const [message, setMessage] = useState("")
  const [tab, setTab] = useState("SPL 검색")
  const action = useAction()
  const initialAutoRan = useRef(false)

  const recordHistory = useCallback((query: string) => {
    const trimmed = query.trim()
    if (!trimmed) return
    setHistory((prev) => {
      const next = [trimmed, ...prev.filter((q) => q !== trimmed)].slice(0, MAX_HISTORY)
      saveHistory(next)
      return next
    })
  }, [])

  const runQuery = useCallback(
    (query: string) => {
      const trimmed = query.trim()
      if (!trimmed) return
      recordHistory(trimmed)
      void action.run(async () => {
        setResult(await api.search({ spl: trimmed, earliest, latest: "now", max_rows: maxRows }))
        setLastQuery(trimmed)
      })
    },
    [action, earliest, maxRows, recordHistory],
  )

  // Pick initial index & run initial query once automatically so the user lands on live data
  useEffect(() => {
    const target =
      index ||
      (indexes.data?.length
        ? (indexes.data.find((item) => item.is_case_index) ?? indexes.data[0]).name
        : "")
    if (!target) return
    if (!index) setIndex(target)
    const initialSpl = spl || "index=" + target + " | head 50"
    if (!spl) setSpl(initialSpl)
    if (!initialAutoRan.current) {
      initialAutoRan.current = true
      runQuery(initialSpl)
    }
  }, [index, indexes.data, spl, runQuery])

  const run = () => runQuery(spl)

  const applyAndRunFilter = useCallback(
    (field: string, value: string, operator: "=" | "!=") => {
      const next = applySplFilter(spl, field, value, operator)
      setSpl(next)
      runQuery(next)
    },
    [spl, runQuery],
  )

  const timeFormat = ' | fieldformat _time=strftime(_time,"%Y-%m-%dT%H:%M:%S%z")'
  const normalizeTime =
    !action.busy &&
    result?.rows.some((row) => typeof row._time === "string" && row._time.endsWith(" GMT")) &&
    lastQuery === spl.trim() &&
    !spl.endsWith(timeFormat)
      ? () => {
          const query = spl.trimEnd() + timeFormat
          setSpl(query)
          runQuery(query)
        }
      : undefined
  const h = health.data
  const ConnectionIcon = h ? (h.reachable ? Radio : Unplug) : Clock3

  return (
    <div className="dh-container-wide spl-page">
      <Header
        section="Splunk SIEM"
        title="Splunk SIEM"
        subtitle="실시간 로컬 dfir-splunk REST 8089 검색 · 인덱스 관리 · dfir_base 탐지 룰 콘솔"
      >
        <a className="button" href="http://localhost:8000" target="_blank" rel="noreferrer">
          Splunk Web :8000
          <ArrowUpRight aria-hidden="true" size={14} />
        </a>
        <Reload
          busy={health.loading || indexes.loading || rules.loading}
          onClick={() => {
            void health.reload()
            void indexes.reload()
            void rules.reload()
          }}
        />
      </Header>
      <div className="stack large">
        <section className="panel" aria-label="Splunk 연결 및 인덱스">
          <div className="spl-health-strip">
            <div className="spl-server">
              <h2>{h?.server_name || "dfir-splunk"}</h2>
              <Badge tone={h ? (h.reachable ? "good" : "bad") : ""}>
                <ConnectionIcon aria-hidden="true" size={14} />
                {h ? (h.reachable ? "연결됨" : "Offline") : health.loading ? "조회 중" : "미확인"}
              </Badge>
            </div>
            <dl className="spl-health-values">
              <div>
                <dt>버전</dt>
                <dd>{h?.version ?? "—"}</dd>
              </div>
              <div>
                <dt>Splunkd</dt>
                <dd>{h?.splunkd_health ?? "—"}</dd>
              </div>
              <div>
                <dt>KVStore</dt>
                <dd>{h?.kvstore ?? "—"}</dd>
              </div>
            </dl>
          </div>
          <Load resource={health} />
          <Diagnostic message={h?.error ?? ""} />
          <div className="spl-index-bar">
            <div className="between">
              <h3>인덱스</h3>
              <button aria-expanded={indexForm} onClick={() => setIndexForm(!indexForm)}>
                <Plus size={13} />새 인덱스 생성
              </button>
            </div>
            <Load resource={indexes} />
            {indexForm && (
              <IndexForm
                cancel={() => setIndexForm(false)}
                saved={(msg) => {
                  setIndexForm(false)
                  setIndexMessage(msg)
                  void indexes.reload()
                }}
              />
            )}
            {indexMessage && (
              <p className="muted" role="status">
                {indexMessage}
              </p>
            )}
            <div className="spl-index-chips">
              {indexes.data?.map((i) => (
                <button
                  key={i.name}
                  className="spl-index-chip"
                  aria-pressed={index === i.name}
                  onClick={() => {
                    const next = "index=" + i.name + " | head 50"
                    setIndex(i.name)
                    setSpl(next)
                    setTab("SPL 검색")
                    runQuery(next)
                  }}
                >
                  <code>{i.name}</code>
                  <small>
                    {i.total_event_count.toLocaleString()}건 · {i.current_db_size_mb.toLocaleString()} MB
                  </small>
                </button>
              ))}
              {indexes.data?.length === 0 && <small>등록된 인덱스가 없습니다.</small>}
            </div>
          </div>
        </section>
        <Tabs variant="pills" options={["SPL 검색", "저장된 탐지 룰"]} active={tab} select={setTab} />
        {tab === "SPL 검색" ? (
          <>
            <Panel
              title="SPL 검색"
              action={
                <div className="actions">
                  <button
                    type="button"
                    aria-expanded={showHistory}
                    disabled={!history.length}
                    onClick={() => setShowHistory((v) => !v)}
                  >
                    <History size={13} aria-hidden="true" />
                    최근 검색 ({history.length})
                  </button>
                  <button
                    type="button"
                    disabled={!spl.trim()}
                    onClick={() => setSaveRule(true)}
                  >
                    <Save size={13} aria-hidden="true" />이 쿼리를 룰로 저장
                  </button>
                </div>
              }
            >
              <div className="padded stack">
                {showHistory && history.length > 0 && (
                  <div className="spl-history-box" role="region" aria-label="최근 실행한 SPL 쿼리">
                    <div className="between">
                      <strong>최근 실행한 쿼리</strong>
                      <button
                        type="button"
                        className="spl-micro-btn"
                        onClick={() => {
                          setHistory([])
                          saveHistory([])
                          setShowHistory(false)
                        }}
                      >
                        <Trash2 size={12} aria-hidden="true" />
                        <span>기록 비우기</span>
                      </button>
                    </div>
                    <div className="spl-history-list">
                      {history.map((q, i) => (
                        <button
                          key={i}
                          type="button"
                          className="spl-history-item"
                          onClick={() => {
                            setSpl(q)
                            setShowHistory(false)
                            runQuery(q)
                          }}
                        >
                          <code>{q}</code>
                        </button>
                      ))}
                    </div>
                  </div>
                )}
                <textarea
                  aria-label="SPL 검색식"
                  className="spl-editor"
                  aria-keyshortcuts="Control+Enter"
                  spellCheck={false}
                  rows={3}
                  value={spl}
                  onChange={(e) => setSpl(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.ctrlKey && e.key === "Enter") {
                      e.preventDefault()
                      run()
                    }
                  }}
                />
                <div className="spl-search-controls">
                  <div className="actions">
                    <label>
                      검색 기간
                      <select value={earliest} onChange={(e) => setEarliest(e.target.value)}>
                        {[
                          ["0", "All time"],
                          ["-24h", "-24h"],
                          ["-7d", "-7d"],
                          ["-1h", "-1h"],
                        ].map(([v, l]) => (
                          <option key={v} value={v}>
                            {l}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      최대 행
                      <select value={maxRows} onChange={(e) => setMaxRows(Number(e.target.value))}>
                        {[50, 100, 200, 500, 1000].map((n) => (
                          <option key={n}>{n}</option>
                        ))}
                      </select>
                    </label>
                  </div>
                  <button className="primary" disabled={!spl.trim() || action.busy} onClick={run}>
                    <Play size={14} />
                    {action.busy ? "검색 중…" : "검색 실행"}
                    <kbd aria-hidden="true">Ctrl ↵</kbd>
                  </button>
                </div>
                <div className="spl-presets" role="group" aria-label="빠른 분석 프리셋 (클릭 시 즉시 실행)">
                  {presets.map(([label, suffix]) => (
                    <button
                      key={label}
                      disabled={!index || action.busy}
                      onClick={() => {
                        const next = "index=" + index + suffix
                        setSpl(next)
                        runQuery(next)
                      }}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                {message && (
                  <p className="muted" role="status">
                    {message}
                  </p>
                )}
                <Diagnostic message={action.error} />
              </div>
            </Panel>
            {result ? (
              <SearchResults
                key={result.executed_spl + result.execution_ms}
                result={result}
                normalize={normalizeTime}
                onFilter={applyAndRunFilter}
              />
            ) : (
              <Panel title="검색 결과">
                <Empty>
                  {action.busy ? "Splunk에서 이벤트를 조회하는 중입니다…" : "검색을 실행하면 시간대별 이벤트와 필드가 표시됩니다."}
                </Empty>
              </Panel>
            )}
          </>
        ) : (
          <Panel
            title="저장된 탐지 룰"
            action={
              <button onClick={() => setSaveRule(true)}>
                <Plus size={14} />새 탐지 룰 저장
              </button>
            }
          >
            <Load resource={rules} />
            {message && (
              <p className="padded" role="status">
                {message}
              </p>
            )}
            {!!rules.data?.length && (
              <div className="spl-rule-list">
                {rules.data.map((r) => (
                  <SavedRule
                    key={r.app + r.name}
                    rule={r}
                    activeIndex={index}
                    onJumpFilter={(nextSpl) => {
                      setSpl(nextSpl)
                      setTab("SPL 검색")
                      runQuery(nextSpl)
                    }}
                  />
                ))}
              </div>
            )}
            {rules.data?.length === 0 && <Empty>저장된 룰이 없습니다.</Empty>}
          </Panel>
        )}
        {saveRule && (
          <RuleForm
            spl={spl}
            close={() => setSaveRule(false)}
            saved={(n) => {
              setMessage(n + " 저장됨")
              void rules.reload()
            }}
          />
        )}
      </div>
    </div>
  )
}
