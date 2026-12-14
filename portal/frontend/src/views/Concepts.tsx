import { useMemo, useState } from "react"
import {
  AlertTriangle,
  ArrowRight,
  BookOpen,
  Check,
  ChevronDown,
  Circle,
  CircleCheck,
  ExternalLink,
  FileCode2,
  FileText,
  GraduationCap,
  Lock,
  LockOpen,
  MessageSquareText,
  Radar,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
} from "lucide-react"
import { Badge, Empty, Meter, TechnicalText } from "../components/UI"
import type { AttackDefenseNote, ConceptItem, ConceptsData, ProvenanceData } from "../types/api"

const nvdHref = (cve: string) => "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(cve)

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

function AttackNoteCard({
  note,
  index,
  mastered,
  expanded,
  onToggleExpand,
  onToggleMastered,
}: {
  note: AttackDefenseNote
  index: number
  mastered: boolean
  expanded: boolean
  onToggleExpand: () => void
  onToggleMastered: () => void
}) {
  const sevTone =
    note.severity === "Critical" ? "bad" : note.severity === "High" ? "warn" : "tag"
  return (
    <article className={"cn-card an-card" + (mastered ? " mastered" : "")} data-attack-note={note.id}>
      <header className="cn-card-head">
        <button
          type="button"
          className="cn-card-trigger"
          aria-expanded={expanded}
          onClick={onToggleExpand}
        >
          <span className="cn-num an-num">{String(index + 1).padStart(2, "0")}</span>
          <div className="cn-head-text">
            <div className="tags">
              <Badge tone="good">{note.mitre_tactic}</Badge>
              <code className="case-id">{note.mitre_technique}</code>
              {note.cve && (
                <a
                  className="cve-link-badge"
                  href={nvdHref(note.cve)}
                  target="_blank"
                  rel="noreferrer"
                  onClick={(e) => e.stopPropagation()}
                >
                  {note.cve}
                  <ExternalLink size={11} aria-hidden="true" />
                </a>
              )}
              {note.severity && <Badge tone={sevTone}>{note.severity}</Badge>}
            </div>
            <h3>{note.attack_name}</h3>
            <p className="cn-summary">
              <TechnicalText text={note.defender_summary} />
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
          {mastered ? "학습 완료" : "이해 체크"}
        </button>
      </header>

      {expanded && (
        <div className="cn-card-body">
          {note.mechanism_steps.length > 0 && (
            <section className="cn-section">
              <h4>
                <ShieldCheck size={14} aria-hidden="true" />
                내부 동작 메커니즘 (방어자 관점 구조 이해)
              </h4>
              <ol className="an-steps">
                {note.mechanism_steps.map((step, i) => (
                  <li key={i}>
                    <strong>{step.stage}</strong>
                    <p>
                      <TechnicalText text={step.detail} />
                    </p>
                  </li>
                ))}
              </ol>
            </section>
          )}

          {note.forensic_artifacts.length > 0 && (
            <section className="cn-section">
              <h4>포렌식 아티팩트 · 증거 위치 매핑</h4>
              <div className="table-scroll">
                <table className="cn-table">
                  <thead>
                    <tr>
                      <th>계층</th>
                      <th>로그 / 아티팩트 위치</th>
                      <th>방어자가 확인할 핵심 단서</th>
                    </tr>
                  </thead>
                  <tbody>
                    {note.forensic_artifacts.map((art, i) => (
                      <tr key={i}>
                        <td>
                          <strong>{art.layer}</strong>
                        </td>
                        <td>
                          <TechnicalText text={art.location} />
                        </td>
                        <td>
                          <TechnicalText text={art.what_to_look_for} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          <div className="an-grid-two">
            {note.detection_strategy.length > 0 && (
              <section className="an-box detect">
                <h4>
                  <Radar size={14} aria-hidden="true" />
                  탐지 전략 · 우회 주의점
                </h4>
                <ul>
                  {note.detection_strategy.map((line, i) => (
                    <li key={i}>
                      <TechnicalText text={line} />
                    </li>
                  ))}
                </ul>
              </section>
            )}
            {note.mitigation_actions.length > 0 && (
              <section className="an-box mitigate">
                <h4>
                  <Wrench size={14} aria-hidden="true" />
                  완화 · 패치 · 대응 조치
                </h4>
                <ul>
                  {note.mitigation_actions.map((line, i) => (
                    <li key={i}>
                      <TechnicalText text={line} />
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </div>

          {note.interview_qa && note.interview_qa.length > 0 && (
            <section className="cn-section">
              <h4>
                <MessageSquareText size={14} aria-hidden="true" />
                실무 · 면접 핵심 Q&A
              </h4>
              <div className="an-qa-list">
                {note.interview_qa.map((qa, i) => (
                  <div className="an-qa-item" key={i}>
                    <p className="an-qa-q">
                      <span>Q{i + 1}.</span> <TechnicalText text={qa.question} />
                    </p>
                    <p className="an-qa-a">
                      <TechnicalText text={qa.answer} />
                    </p>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}
    </article>
  )
}

function ProvenanceSection({ provenance }: { provenance: ProvenanceData }) {
  if (provenance.locked) return null
  const cves = provenance.cves ?? []
  const primaryReport = provenance.primary_incident_report
  const officialTools = provenance.official_tool_references ?? []
  const chainTable = provenance.chain_traceability_table
  const pocs = provenance.poc_sources ?? []
  const reports = provenance.threat_reports ?? []
  return (
    <section className="pv-panel stack" aria-label="실제 공격 출처 및 공개 참고 자료">
      <div className="pv-head">
        <div>
          <div className="tags">
            <Badge tone="good">실제 공격 출처 해금됨</Badge>
            {primaryReport && <Badge tone="tag">단일 핵심 보고서 기준: {primaryReport.advisory_id}</Badge>}
            {provenance.public_cves.map((cve) => (
              <a
                key={cve}
                className="cve-link-badge"
                href={nvdHref(cve)}
                target="_blank"
                rel="noreferrer"
              >
                {cve}
                <ExternalLink size={11} aria-hidden="true" />
              </a>
            ))}
          </div>
          <h2>공식 CVE · 도구 출처 · 단일 침해사고 보고서 근거</h2>
          {provenance.summary && (
            <p>
              <TechnicalText text={provenance.summary} />
            </p>
          )}
        </div>
      </div>

      {primaryReport && (
        <div className="pv-group">
          <h3>
            <FileText size={15} aria-hidden="true" />
            단일 핵심 침해사고 분석 보고서 (전체 후속 공격 체인의 유일한 원문 근거)
          </h3>
          <article className="pv-primary-card">
            <div className="between">
              <div className="tags">
                <Badge tone="good">{primaryReport.publisher}</Badge>
                <code className="case-id">{primaryReport.advisory_id}</code>
                <code className="muted">{primaryReport.published_date}</code>
                {primaryReport.table_or_section_ref && (
                  <Badge tone="tag">{primaryReport.table_or_section_ref}</Badge>
                )}
              </div>
              {/^https?:\/\//i.test(primaryReport.url) && (
                <a className="text-link" href={primaryReport.url} target="_blank" rel="noreferrer">
                  공식 보고서 원문
                  <ExternalLink size={12} aria-hidden="true" />
                </a>
              )}
            </div>
            <strong className="pv-primary-title">{primaryReport.title}</strong>
            <p className="pv-desc">
              <TechnicalText text={primaryReport.summary} />
            </p>
            <div className="pv-rationale">
              <strong>채택 근거 (단일 보고서 원칙)</strong>
              <p>
                <TechnicalText text={primaryReport.selection_rationale} />
              </p>
            </div>
            {primaryReport.mitre_techniques_from_report && primaryReport.mitre_techniques_from_report.length > 0 && (
              <div className="tags">
                {primaryReport.mitre_techniques_from_report.map((tid) => (
                  <code key={tid} className="case-id">
                    {tid}
                  </code>
                ))}
              </div>
            )}
          </article>
        </div>
      )}

      {cves.length > 0 && (
        <div className="pv-group">
          <h3>
            <ShieldAlert size={15} aria-hidden="true" />
            공식 CVE · 벤더 보안 권고 ({cves.length})
          </h3>
          <div className="pv-grid">
            {cves.map((c) => (
              <article className="pv-card" key={c.id}>
                <div className="between">
                  <div className="tags">
                    <code className="case-id">{c.id}</code>
                    {c.cvss && <Badge tone="warn">CVSS {c.cvss}</Badge>}
                    {c.cisa_kev && <Badge tone="bad">CISA KEV</Badge>}
                  </div>
                  <div className="tags">
                    <a
                      className="text-link"
                      href={c.nvd_url || nvdHref(c.id)}
                      target="_blank"
                      rel="noreferrer"
                    >
                      NVD
                      <ExternalLink size={12} aria-hidden="true" />
                    </a>
                    {c.vendor_advisory_url && /^https?:\/\//i.test(c.vendor_advisory_url) && (
                      <a
                        className="text-link"
                        href={c.vendor_advisory_url}
                        target="_blank"
                        rel="noreferrer"
                      >
                        벤더 권고
                        <ExternalLink size={12} aria-hidden="true" />
                      </a>
                    )}
                  </div>
                </div>
                <p className="pv-meta">
                  대상: <strong>{c.affected_software}</strong>
                  {c.fixed_version && (
                    <>
                      {" "}· 패치: <code>{c.fixed_version}</code>
                    </>
                  )}
                </p>
                <p className="pv-desc">
                  <TechnicalText text={c.summary} />
                </p>
              </article>
            ))}
          </div>
        </div>
      )}

      {officialTools.length > 0 && (
        <div className="pv-group">
          <h3>
            <FileCode2 size={15} aria-hidden="true" />
            공식 프레임워크 · 모듈 출처 ({officialTools.length})
          </h3>
          <div className="pv-grid">
            {officialTools.map((tool) => (
              <article className="pv-card" key={tool.framework + tool.module_path}>
                <div className="between">
                  <div className="tags">
                    <Badge tone="tag">{tool.framework}</Badge>
                    <code className="case-id">{tool.module_path}</code>
                  </div>
                  <div className="tags">
                    {/^https?:\/\//i.test(tool.url) && (
                      <a className="text-link" href={tool.url} target="_blank" rel="noreferrer">
                        소스 원문
                        <ExternalLink size={12} aria-hidden="true" />
                      </a>
                    )}
                    {tool.docs_url && /^https?:\/\//i.test(tool.docs_url) && (
                      <a className="text-link" href={tool.docs_url} target="_blank" rel="noreferrer">
                        공식 문서
                        <ExternalLink size={12} aria-hidden="true" />
                      </a>
                    )}
                  </div>
                </div>
                <strong>{tool.title}</strong>
                {tool.key_options && tool.key_options.length > 0 && (
                  <div className="tags">
                    {tool.key_options.map((opt) => (
                      <code key={opt} className="muted">
                        {opt}
                      </code>
                    ))}
                  </div>
                )}
                <p className="pv-desc">
                  <TechnicalText text={tool.role_in_case} />
                </p>
              </article>
            ))}
          </div>
        </div>
      )}

      {chainTable && chainTable.rows.length > 0 && (
        <div className="pv-group">
          <h3>
            <ShieldCheck size={15} aria-hidden="true" />
            단일 보고서 원문 ↔ 격리 랩 실행 ↔ 포렌식 증거 1:1 추적 표
          </h3>
          <div className="table-scroll">
            <table className="cn-table">
              <thead>
                <tr>
                  {chainTable.headers.map((h, i) => (
                    <th key={i}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {chainTable.rows.map((row, ri) => (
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
        </div>
      )}

      {pocs.length > 0 && (
        <div className="pv-group">
          <h3>
            <FileCode2 size={15} aria-hidden="true" />
            공개 PoC · 퍼플팀 테스트 출처 ({pocs.length})
          </h3>
          <div className="pv-grid">
            {pocs.map((p) => (
              <article className="pv-card" key={p.ref_id + p.url}>
                <div className="between">
                  <div className="tags">
                    <Badge tone="tag">{p.source}</Badge>
                    <code className="case-id">{p.ref_id}</code>
                  </div>
                  {/^https?:\/\//i.test(p.url) && (
                    <a className="text-link" href={p.url} target="_blank" rel="noreferrer">
                      원문 보기
                      <ExternalLink size={12} aria-hidden="true" />
                    </a>
                  )}
                </div>
                <strong>{p.title}</strong>
                <p className="pv-desc">
                  <TechnicalText text={p.how_used_in_case} />
                </p>
              </article>
            ))}
          </div>
        </div>
      )}

      {reports.length > 0 && (
        <div className="pv-group">
          <h3>
            <FileText size={15} aria-hidden="true" />
            {primaryReport ? `보조 참고 문헌 (${reports.length})` : `실제 침해사고 · 보안 기관 분석 보고서 (${reports.length})`}
          </h3>
          <div className="pv-grid">
            {reports.map((r) => (
              <article className="pv-card" key={r.publisher + r.title}>
                <div className="between">
                  <div className="tags">
                    <Badge>{r.publisher}</Badge>
                    {r.published_date && <code className="muted">{r.published_date}</code>}
                  </div>
                  {/^https?:\/\//i.test(r.url) && (
                    <a className="text-link" href={r.url} target="_blank" rel="noreferrer">
                      보고서 열기
                      <ExternalLink size={12} aria-hidden="true" />
                    </a>
                  )}
                </div>
                <strong>{r.title}</strong>
                <p className="pv-desc">
                  <TechnicalText text={r.relevant_ttps} />
                </p>
              </article>
            ))}
          </div>
        </div>
      )}

      {provenance.lab_adaptation && provenance.lab_adaptation.rows.length > 0 && (
        <div className="pv-group">
          <h3>실제 공개 출처 vs 격리 랩 구현 범위</h3>
          <div className="table-scroll">
            <table className="cn-table">
              <thead>
                <tr>
                  {provenance.lab_adaptation.headers.map((h, i) => (
                    <th key={i}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {provenance.lab_adaptation.rows.map((row, ri) => (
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
        </div>
      )}
    </section>
  )
}

export function Concepts({
  caseId,
  data,
  provenance,
  checkpointsSolved,
  checkpointsTotal,
  rulesPassed,
  rulesTotal,
  previewUnlocked,
  onUnlockPreview,
  onRelockPreview,
  onJumpTab,
}: {
  caseId: string
  data: ConceptsData | null
  provenance?: ProvenanceData | null
  checkpointsSolved: number
  checkpointsTotal: number
  rulesPassed: number
  rulesTotal: number
  previewUnlocked: boolean
  onUnlockPreview: () => void
  onRelockPreview: () => void
  onJumpTab: (name: string) => void
}) {
  const concepts = data?.concepts ?? []
  const attackNotes = data?.attack_notes ?? []
  const [mastered, setMastered] = useState<string[]>(() => loadMastered(caseId))
  const [category, setCategory] = useState("전체")
  const [query, setQuery] = useState("")
  const [openIds, setOpenIds] = useState<Set<string>>(
    () => new Set([...attackNotes.slice(0, 1).map((n) => n.id), ...concepts.slice(0, 2).map((c) => c.id)]),
  )
  const [confirmPeek, setConfirmPeek] = useState(false)

  const caseSolved =
    checkpointsTotal + rulesTotal > 0 && checkpointsSolved >= checkpointsTotal && rulesPassed >= rulesTotal
  const isUnlocked = caseSolved || previewUnlocked
  const totalTasks = checkpointsTotal + rulesTotal
  const doneTasks = checkpointsSolved + rulesPassed

  const categories = useMemo(
    () => ["전체", ...new Set(concepts.map((c) => c.category))],
    [concepts],
  )

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return concepts.filter((c) => {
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
  }, [concepts, category, query])

  const masteredCount = concepts.filter((c) => mastered.includes(c.id)).length
  const attackMasteredCount = attackNotes.filter((n) => mastered.includes(n.id)).length
  const allOpen = filtered.length > 0 && filtered.every((c) => openIds.has(c.id))

  function toggleMastered(id: string) {
    setMastered((prev) => {
      const next = prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
      saveMastered(caseId, next)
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
    const unlockItems: string[] = []
    if (provenance) {
      if (provenance.has_primary_report) unlockItems.push("단일 공식 침해사고 보고서 1건")
      else if (provenance.counts.reports > 0) unlockItems.push(`공개 분석 보고서 ${provenance.counts.reports}건`)
      if ((provenance.official_tools_count ?? 0) > 0) {
        unlockItems.push(`공식 도구·모듈 출처 ${provenance.official_tools_count}건`)
      } else if (provenance.counts.pocs > 0) {
        unlockItems.push(`공개 PoC 출처 ${provenance.counts.pocs}건`)
      }
      if ((provenance.chain_steps_count ?? 0) > 0) {
        unlockItems.push(`1:1 체인 추적표 ${provenance.chain_steps_count}단계`)
      }
    }
    if (attackNotes.length > 0) unlockItems.push(`방어 관점 공격 노트 ${attackNotes.length}개`)
    if (concepts.length > 0) unlockItems.push(`핵심 개념서 ${concepts.length}개`)
    return (
      <section className="cn-lock-card" aria-label="핵심 개념서 및 실제 출처 잠금 안내">
        <div className="cn-lock-icon" aria-hidden="true">
          <Lock size={24} />
        </div>
        <h2>사건을 모두 해결한 뒤에 {provenance ? "실제 출처와 핵심 개념서" : "핵심 개념서"}가 열립니다</h2>
        <p className="cn-lock-desc">
          풀이 전에 PoC 원문·분석 보고서·개념 목록을 먼저 보면 침투 경로와 조사 포인트가 미리 노출됩니다.
          체크포인트와 탐지 룰을 모두 통과하면 <strong>{unlockItems.join(" · ") || "학습 자료"}</strong>가 자동으로
          해금됩니다.
        </p>

        {provenance && provenance.public_cves.length > 0 && (
          <div className="pv-public-cves">
            <span>풀이 중 직접 조사 가능한 공개 CVE:</span>
            <div className="tags">
              {provenance.public_cves.map((cve) => (
                <a
                  key={cve}
                  className="cve-link-badge"
                  href={nvdHref(cve)}
                  target="_blank"
                  rel="noreferrer"
                >
                  {cve}
                  <ExternalLink size={11} aria-hidden="true" />
                </a>
              ))}
            </div>
          </div>
        )}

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
              <p>
                {provenance
                  ? "실제 PoC 출처, 공격 분석 보고서, 사건 개념서가 모두 공개됩니다. 정말 미리 열까요?"
                  : "개념서에는 이 사건에서 다루는 아티팩트 종류와 분석 원리가 포함되어 있습니다. 정말 미리 열까요?"}
              </p>
              <div className="actions">
                <button type="button" onClick={() => setConfirmPeek(false)}>
                  취소 (잠금 유지)
                </button>
                <button
                  type="button"
                  className="outline-brand"
                  onClick={() => {
                    onUnlockPreview()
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
          <button type="button" onClick={onRelockPreview}>
            <Lock size={13} aria-hidden="true" />
            다시 잠그기
          </button>
        </div>
      )}

      {provenance && <ProvenanceSection provenance={provenance} />}

      {attackNotes.length > 0 && (
        <section className="an-panel stack" aria-label="방어 관점 공격 메커니즘 학습 노트">
          <div className="cn-hero-head">
            <div>
              <div className="tags">
                <Badge tone="good">방어 관점 공격 학습 노트</Badge>
                <Badge tone="tag">탐지 · 아티팩트 · 완화 · 면접</Badge>
              </div>
              <h2>이 사건에 사용된 공격 메커니즘 이해 (방어자 관점)</h2>
              <p>
                공격 절차를 모방하기보다, 취약점과 기법이 내부적으로 어떻게 동작해 어떤 포렌식 흔적을 남기며 어떻게
                탐지·차단해야 하는지를 정리했습니다.
              </p>
            </div>
            <div className="cn-hero-meta">
              <span className="cn-progress-badge">
                {attackMasteredCount} / {attackNotes.length} 공격 노트 학습 완료
              </span>
            </div>
          </div>
          <Meter current={attackMasteredCount} total={Math.max(1, attackNotes.length)} />
          <div className="cn-list">
            {attackNotes.map((note, idx) => (
              <AttackNoteCard
                key={note.id}
                note={note}
                index={idx}
                mastered={mastered.includes(note.id)}
                expanded={openIds.has(note.id)}
                onToggleExpand={() => toggleExpand(note.id)}
                onToggleMastered={() => toggleMastered(note.id)}
              />
            ))}
          </div>
        </section>
      )}

      {data && (
        <>
          <section className="cn-hero">
            <div className="cn-hero-head">
              <div>
                <h2>{data.title}</h2>
                <p>{data.subtitle}</p>
              </div>
              <div className="cn-hero-meta">
                <span className="cn-progress-badge">
                  {masteredCount} / {concepts.length} 개념 체득 완료
                </span>
              </div>
            </div>
            <Meter current={masteredCount} total={Math.max(1, concepts.length)} />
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
                const origIdx = concepts.findIndex((c) => c.id === item.id)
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
        </>
      )}
    </div>
  )
}
