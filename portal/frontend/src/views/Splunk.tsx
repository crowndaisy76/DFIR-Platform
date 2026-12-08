import { useEffect, useMemo, useState } from "react"
import { ArrowUpRight, CalendarClock, CirclePause, Clock3, Play, Plus, Radio, Unplug } from "lucide-react"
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
  Rows,
  Tabs,
  utc,
  valueText,
} from "../components/UI"
import { RuleForm } from "../components/RuleForm"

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
  ["프로세스 생성 · ID 1", " | spath | search EventCode=1"],
  ["레지스트리 변경 · ID 13", " | spath | search EventCode=13"],
  ["네트워크 연결 · ID 3", " | spath | search EventCode=3"],
  ["소스별 이벤트 수", ' | spath | fillnull value="(none)" EventCode | stats count by sourcetype EventCode'],
]
const views = ["Table", "Events (Raw)", "API / SPL 실행 정보"] as const

// Preserve fields produced by spath/stats, then apply a trailing row limit.
function addField(spl: string, field: string, value: string) {
  const clause = field + "=" + JSON.stringify(String(value))
  if (!spl.trim()) return "search " + clause
  const limit = /\s*\|\s*head\s+\d+\s*$/i.exec(spl)
  const base = limit ? spl.slice(0, limit.index) : spl
  return base.trimEnd() + " | search " + clause + (limit ? " " + limit[0].trim() : "")
}

// The REST summary lists only the most frequent values. Count distinct values in the returned events.
function distinctFieldValues({ rows, field_summary }: SearchResult) {
  const fields = new Map(Object.keys(field_summary).map((field) => [field, new Set<string>()]))
  for (const row of rows) {
    let raw: Row | undefined
    if (typeof row._raw === "string" && row._raw.trimStart().startsWith("{")) {
      try {
        raw = JSON.parse(row._raw)
      } catch {
        // A plain-text event can also start with a brace.
      }
    }
    for (const [field, unique] of fields) {
      const value = row[field] == null || row[field] === "" ? raw?.[field] : row[field]
      for (const item of Array.isArray(value) ? value : [value]) {
        if (item != null && item !== "") unique.add(valueText(item))
      }
    }
  }
  return fields
}

function Histogram({ items, normalize }: { items: SearchResult["histogram"]; normalize?: () => void }) {
  const [point, setPoint] = useState<number | null>(null)
  const top = Math.max(1, ...items.map((i) => i.count))
  const times = items.map((i) => Date.parse(i.bucket))
  const intervals = times
    .slice(1)
    .map((t, i) => t - times[i])
    .filter((n) => n > 0)
  const interval = intervals.length ? Math.min(...intervals) : 1
  const span = times.length ? times[times.length - 1] - times[0] + interval : 1
  const step = (1000 * interval) / span
  const active = point === null ? undefined : items[point]
  return (
    <div className="spl-histogram">
      <div className="between">
        <h3>시간대별 이벤트</h3>
        <output className="spl-chart-readout mono" aria-live="polite">
          {active ? utc(active.bucket) + " · " + active.count + "건" : "UTC"}
        </output>
      </div>
      {items.length ? (
        <>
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
                const height = (item.count / top) * 72
                const label = utc(item.bucket) + " · " + item.count + "건"
                return (
                  <g
                    key={item.bucket}
                    role="button"
                    tabIndex={0}
                    aria-label={label}
                    aria-pressed={point === i}
                    onMouseEnter={() => setPoint(i)}
                    onClick={() => setPoint(i)}
                    onFocus={() => setPoint(i)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault()
                        setPoint(i)
                      }
                    }}
                  >
                    <title>{label}</title>
                    <g transform={"translate(" + (1000 * (times[i] - times[0])) / span + ",0)"}>
                      <rect y={0} width={step} height={78} fill="transparent" />
                      <rect
                        x={0.08 * step}
                        width={step * 0.84}
                        height={height}
                        y={76 - height}
                        fill={point === i ? "var(--spl-active-ink)" : "var(--color-primitive-ssukgat-500)"}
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
        </>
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
function SearchResults({
  result,
  append,
  normalize,
}: {
  result: SearchResult
  append: (key: string, value: string) => void
  normalize?: () => void
}) {
  const [tab, setTab] = useState<(typeof views)[number]>("Table")
  const distinct = useMemo(() => distinctFieldValues(result), [result])
  return (
    <Panel
      title="검색 결과"
      action={
        <code className="spl-summary">
          {result.total_rows.toLocaleString()}행 · {result.execution_ms} ms
        </code>
      }
    >
      <Histogram items={result.histogram} normalize={normalize} />
      {result.truncated && (
        <p className="spl-notice">최대 행 수에 도달했습니다. 검색 조건을 좁히거나 최대 행 수를 늘리세요.</p>
      )}
      <div className="spl-results-split">
        <aside className="spl-fields" aria-label="필드 탐색기">
          <h3>필드 탐색기</h3>
          {Object.entries(result.field_summary).map(([field, values]) => (
            <details key={field} open>
              <summary>
                <code>{field}</code>
                <span className="counter" title={`검색 결과의 고유 값 수 · 상위 ${values.length}개 표시`}>
                  {Math.max(distinct.get(field)?.size ?? 0, values.length)}
                </span>
              </summary>
              {values.map((v, i) => (
                <button key={i} title={field + "=" + v.value} onClick={() => append(field, v.value)}>
                  <span className="spl-field-value">{v.value}</span>
                  <span className="spl-field-count counter">{v.count}</span>
                </button>
              ))}
            </details>
          ))}
          {!Object.keys(result.field_summary).length && <small>집계된 필드가 없습니다.</small>}
        </aside>
        <div className="spl-result-main">
          <div className="spl-result-tabs">
            <Tabs options={views} active={tab} select={setTab} />
          </div>
          {tab === "Table" ? (
            <Rows rows={result.rows} fields={result.fields} />
          ) : tab === "Events (Raw)" ? (
            <div className="spl-raw-list">
              {result.rows.map((r, i) => (
                <details key={i}>
                  <summary>
                    <code>
                      {utc(valueText(r._time))} · {valueText(r.host)}
                    </code>
                  </summary>
                  {r._raw != null && <pre>{valueText(r._raw)}</pre>}
                  <pre>{JSON.stringify(r, null, 2)}</pre>
                </details>
              ))}
              {!result.rows.length && <Empty>일치하는 이벤트가 없습니다.</Empty>}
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
function SavedRule({ rule, activeIndex }: { rule: Rule; activeIndex: string }) {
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
          <Rows rows={result.rows} />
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
  useEffect(() => {
    if (index || !indexes.data?.length) return
    const selected = (indexes.data.find((item) => item.is_case_index) ?? indexes.data[0]).name
    setIndex(selected)
    setSpl((draft) => draft || "index=" + selected + " | head 50")
  }, [index, indexes.data])
  const [earliest, setEarliest] = useState("0")
  const [maxRows, setMaxRows] = useState(200)
  const [result, setResult] = useState<SearchResult>()
  const [lastQuery, setLastQuery] = useState("")
  const [indexForm, setIndexForm] = useState(false)
  const [indexMessage, setIndexMessage] = useState("")
  const [saveRule, setSaveRule] = useState(false)
  const [message, setMessage] = useState("")
  const [tab, setTab] = useState("SPL 검색")
  const action = useAction()
  const runQuery = (query: string) => {
    if (query.trim())
      void action.run(async () => {
        setResult(await api.search({ spl: query.trim(), earliest, latest: "now", max_rows: maxRows }))
        setLastQuery(query)
      })
  }
  const run = () => runQuery(spl)
  const timeFormat = ' | fieldformat _time=strftime(_time,"%Y-%m-%dT%H:%M:%S%z")'
  const normalizeTime =
    !action.busy &&
    result?.rows.some((row) => typeof row._time === "string" && row._time.endsWith(" GMT")) &&
    lastQuery === spl &&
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
                saved={(message) => {
                  setIndexForm(false)
                  setIndexMessage(message)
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
                    setIndex(i.name)
                    setSpl("index=" + i.name + " | head 50")
                    setTab("SPL 검색")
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
            <Panel title="SPL 검색">
              <div className="padded stack">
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
                <div className="spl-presets" role="group" aria-label="검색 예시">
                  {presets.map(([label, suffix]) => (
                    <button key={label} disabled={!index} onClick={() => setSpl("index=" + index + suffix)}>
                      {label}
                    </button>
                  ))}
                </div>
                <Diagnostic message={action.error} />
              </div>
            </Panel>
            {result ? (
              <SearchResults
                key={result.executed_spl + result.execution_ms}
                result={result}
                normalize={normalizeTime}
                append={(f, v) => setSpl((current) => addField(current, f, v))}
              />
            ) : (
              <Panel title="검색 결과">
                <Empty>검색을 실행하면 시간대별 이벤트와 필드가 표시됩니다.</Empty>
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
                  <SavedRule key={r.app + r.name} rule={r} activeIndex={index} />
                ))}
              </div>
            )}
            {rules.data?.length === 0 && <Empty>저장된 룰이 없습니다.</Empty>}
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
          </Panel>
        )}
      </div>
    </div>
  )
}
