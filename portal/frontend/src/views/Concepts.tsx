import { useMemo, useState } from "react"
import {
  AlertTriangle,
  ArrowRight,
  BookOpen,
  Check,
  ChevronDown,
  Circle,
  CircleCheck,
  GraduationCap,
  Lock,
  LockOpen,
  Search,
  Terminal,
} from "lucide-react"
import { Badge, Empty, Meter, TechnicalText } from "../components/UI"
import type { ConceptItem, ConceptsData } from "../types/api"

function loadMastered(caseId: string): string[] {
  try {
    const raw = localStorage.getItem("sf.concepts." + caseId + ".v1")
    if (!raw) return []
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : []
  } catch {
    return []
  }
}

function saveMastered(caseId: string, ids: string[]) {
  try {
    localStorage.setItem("sf.concepts." + caseId + ".v1", JSON.stringify(ids))
  } catch {
    // Ignore storage quota errors
  }
}

function ConceptCard({
  item,
  index,
  mastered,
  expanded,
  onToggleExpand,
  onToggleMastered,
}: {
  item: ConceptItem
  index: number
  mastered: boolean
  expanded: boolean
  onToggleExpand: () => void
  onToggleMastered: () => void
}) {
  return (
    <article className={"cn-card" + (mastered ? " mastered" : "")} data-concept={item.id}>
      <header className="cn-card-head">
        <button
          type="button"
          className="cn-card-trigger"
          aria-expanded={expanded}
          onClick={onToggleExpand}
        >
          <span className="cn-num">{String(index + 1).padStart(2, "0")}</span>
          <div className="cn-head-text">
            <div className="tags">
              {item.step_ref && <code className="case-id">{item.step_ref}</code>}
              <Badge tone="tag">{item.category}</Badge>
            </div>
            <h3>{item.title}</h3>
            <p className="cn-summary">
              <TechnicalText text={item.summary} />
            </p>
          </div>
          <ChevronDown size={17} className={"cn-chevron" + (expanded ? " open" : "")} aria-hidden="true" />
        </button>
        <button
          type="button"
          className={"cn-master-btn" + (mastered ? " done" : "")}
          aria-pressed={mastered}
          onClick={onToggleMastered}
        >
          {mastered ? <CircleCheck size={15} aria-hidden="true" /> : <Circle size={15} aria-hidden="true" />}
          {mastered ? "체득 완료" : "이해 체크"}
        </button>
      </header>

      {expanded && (
        <div className="cn-card-body">
          <section className="cn-why">
            <h4>
              <BookOpen size={14} aria-hidden="true" />이 사건에서 왜 필요한가
            </h4>
            <p>
              <TechnicalText text={item.why_in_this_case} />
            </p>
          </section>

          {item.key_points.length > 0 && (
            <section className="cn-section">
              <h4>핵심 원리 정리</h4>
              <ul className="cn-points">
                {item.key_points.map((pt, i) => (
                  <li key={i}>
                    <strong>{pt.label}</strong>
                    <p>
                      <TechnicalText text={pt.detail} />
                    </p>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {item.comparison_table && item.comparison_table.rows.length > 0 && (
            <section className="cn-section">
              <h4>비교 정리</h4>
              <div className="table-scroll">
                <table className="cn-table">
                  <thead>
                    <tr>
                      {item.comparison_table.headers.map((h, i) => (
                        <th key={i}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {item.comparison_table.rows.map((row, ri) => (
                      <tr key={ri}>
                        {row.map((cell, ci) => (
                          <td key={ci}>
                            {ci === 0 ? <strong>{cell}</strong> : <TechnicalText text={cell} />}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {item.command_breakdown && item.command_breakdown.length > 0 && (
            <section className="cn-section">
              <h4>
                <Terminal size={14} aria-hidden="true" />구문 · 옵션 분해
              </h4>
              <dl className="cn-breakdown">
                {item.command_breakdown.map((b, i) => (
                  <div key={i}>
                    <dt>
                      <code>{b.token}</code>
                    </dt>
                    <dd>
                      <TechnicalText text={b.meaning} />
                    </dd>
                  </div>
                ))}
              </dl>
            </section>
          )}

          <div className="cn-callouts">
            {item.common_pitfall && (
              <div className="cn-callout pitfall">
                <AlertTriangle size={16} aria-hidden="true" />
                <div>
                  <strong>자주 하는 실수</strong>
                  <p>
                    <TechnicalText text={item.common_pitfall} />
                  </p>
                </div>
              </div>
            )}
            {item.exam_or_field_tip && (
              <div className="cn-callout tip">
                <GraduationCap size={16} aria-hidden="true" />
                <div>
                  <strong>실무 · 디포전 2급 포인트</strong>
                  <p>
                    <TechnicalText text={item.exam_or_field_tip} />
                  </p>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </article>
  )
}

export function Concepts({
  data,
  checkpointsSolved,
  checkpointsTotal,
  rulesPassed,
  rulesTotal,
  onJumpTab,
}: {
  data: ConceptsData
  checkpointsSolved: number
  checkpointsTotal: number
  rulesPassed: number
  rulesTotal: number
  onJumpTab: (name: string) => void
}) {
  const [mastered, setMastered] = useState<string[]>(() => loadMastered(data.case_id))
  const [category, setCategory] = useState("전체")
  const [query, setQuery] = useState("")
  const [openIds, setOpenIds] = useState<Set<string>>(() => new Set(data.concepts.slice(0, 2).map((c) => c.id)))
  const [previewUnlocked, setPreviewUnlocked] = useState(false)
  const [confirmPeek, setConfirmPeek] = useState(false)

  const caseSolved = checkpointsSolved >= checkpointsTotal && rulesPassed >= rulesTotal
  const isUnlocked = caseSolved || previewUnlocked
  const totalTasks = checkpointsTotal + rulesTotal
  const doneTasks = checkpointsSolved + rulesPassed

  const categories = useMemo(
    () => ["전체", ...new Set(data.concepts.map((c) => c.category))],
    [data.concepts],
  )

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return data.concepts.filter((c) => {
      if (category !== "전체" && c.category !== category) return false
      if (!q) return true
      const haystack = [
        c.title,
        c.summary,
        c.why_in_this_case,
        c.category,
        c.step_ref ?? "",
        c.common_pitfall ?? "",
        c.exam_or_field_tip ?? "",
        ...c.key_points.flatMap((p) => [p.label, p.detail]),
        ...(c.command_breakdown?.flatMap((b) => [b.token, b.meaning]) ?? []),
        ...(c.comparison_table?.rows.flat() ?? []),
      ]
        .join(" ")
        .toLowerCase()
      return haystack.includes(q)
    })
  }, [data.concepts, category, query])

  const masteredCount = data.concepts.filter((c) => mastered.includes(c.id)).length
  const allOpen = filtered.length > 0 && filtered.every((c) => openIds.has(c.id))

  function toggleMastered(id: string) {
    setMastered((prev) => {
      const next = prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
      saveMastered(data.case_id, next)
      return next
    })
  }

  function toggleExpand(id: string) {
    setOpenIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  function toggleAll() {
    if (allOpen) setOpenIds(new Set())
    else setOpenIds(new Set(filtered.map((c) => c.id)))
  }

  if (!isUnlocked) {
    return (
      <section className="cn-lock-card" aria-label="핵심 개념서 잠금 안내">
        <div className="cn-lock-icon" aria-hidden="true">
          <Lock size={24} />
        </div>
        <h2>사건을 모두 해결한 뒤에 핵심 개념서가 열립니다</h2>
        <p className="cn-lock-desc">
          풀이 전에 개념 목록이나 카테고리를 먼저 보면 어떤 도구와 아티팩트를 확인해야 하는지 스포일러가 될 수 있습니다.
          체크포인트와 탐지 룰을 모두 통과하면 <strong>{data.concepts.length}개의 핵심 개념서</strong>가 자동으로 해금됩니다.
        </p>

        <div className="cn-lock-progress">
          <div className="cn-lock-stats">
            <div>
              <span>체크포인트</span>
              <strong>
                {checkpointsSolved} / {checkpointsTotal}
              </strong>
            </div>
            <div>
              <span>탐지 룰 PASS</span>
              <strong>
                {rulesPassed} / {rulesTotal}
              </strong>
            </div>
          </div>
          <Meter current={doneTasks} total={Math.max(1, totalTasks)} />
        </div>

        <div className="cn-lock-actions">
          {checkpointsSolved < checkpointsTotal && (
            <button type="button" className="primary" onClick={() => onJumpTab("체크포인트")}>
              체크포인트 풀러 가기
              <ArrowRight size={14} aria-hidden="true" />
            </button>
          )}
          {rulesPassed < rulesTotal && (
            <button
              type="button"
              className={checkpointsSolved >= checkpointsTotal ? "primary" : "outline-brand"}
              onClick={() => onJumpTab("탐지 룰")}
            >
              탐지 룰 풀러 가기
              <ArrowRight size={14} aria-hidden="true" />
            </button>
          )}
        </div>

        <div className="cn-peek-zone">
          {!confirmPeek ? (
            <button type="button" className="cn-peek-link" onClick={() => setConfirmPeek(true)}>
              풀이 중 막혀서 스포일러를 감수하고 미리 보기
            </button>
          ) : (
            <div className="cn-peek-confirm" role="alert">
              <p>개념서에는 이 사건에서 다루는 아티팩트 종류와 분석 원리가 포함되어 있습니다. 정말 미리 열까요?</p>
              <div className="actions">
                <button type="button" onClick={() => setConfirmPeek(false)}>
                  취소 (잠금 유지)
                </button>
                <button
                  type="button"
                  className="outline-brand"
                  onClick={() => {
                    setPreviewUnlocked(true)
                    setConfirmPeek(false)
                  }}
                >
                  <LockOpen size={13} aria-hidden="true" />
                  스포일러 감수하고 열기
                </button>
              </div>
            </div>
          )}
        </div>
      </section>
    )
  }

  return (
    <div className="cn-page stack">
      {!caseSolved && previewUnlocked && (
        <div className="cn-preview-banner">
          <span>스포일러 미리 보기 상태입니다. 다시 잠그려면 우측 버튼을 누르세요.</span>
          <button type="button" onClick={() => setPreviewUnlocked(false)}>
            <Lock size={13} aria-hidden="true" />
            다시 잠그기
          </button>
        </div>
      )}
      <section className="cn-hero">
        <div className="cn-hero-head">
          <div>
            <h2>{data.title}</h2>
            <p>{data.subtitle}</p>
          </div>
          <div className="cn-hero-meta">
            <span className="cn-progress-badge">
              {masteredCount} / {data.concepts.length} 개념 체득 완료
            </span>
          </div>
        </div>
        <Meter current={masteredCount} total={data.concepts.length} />
      </section>

      <section className="cn-toolbar" aria-label="개념서 필터 및 검색">
        <div className="cn-cats tags" role="group" aria-label="주제별 필터">
          {categories.map((cat) => (
            <button
              key={cat}
              type="button"
              className="filter-pill"
              aria-pressed={category === cat}
              onClick={() => setCategory(cat)}
            >
              {category === cat && <Check size={12} aria-hidden="true" />}
              {cat}
            </button>
          ))}
        </div>
        <div className="cn-search-row">
          <label className="spl-mini-search grow">
            <Search size={14} aria-hidden="true" />
            <input
              type="search"
              placeholder="개념·키워드 검색 (예: spath, DEFAULT, 매직 바이트, FTK, Clock Skew)…"
              aria-label="핵심 개념 검색"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </label>
          <button type="button" onClick={toggleAll} disabled={!filtered.length}>
            {allOpen ? "모두 접기" : "모두 펼치기"}
          </button>
        </div>
      </section>

      {filtered.length ? (
        <div className="cn-list">
          {filtered.map((item) => {
            const origIdx = data.concepts.findIndex((c) => c.id === item.id)
            return (
              <ConceptCard
                key={item.id}
                item={item}
                index={origIdx}
                mastered={mastered.includes(item.id)}
                expanded={openIds.has(item.id) || query.trim().length > 0}
                onToggleExpand={() => toggleExpand(item.id)}
                onToggleMastered={() => toggleMastered(item.id)}
              />
            )
          })}
        </div>
      ) : (
        <Empty>검색어에 해당하는 개념 항목이 없습니다.</Empty>
      )}
    </div>
  )
}
