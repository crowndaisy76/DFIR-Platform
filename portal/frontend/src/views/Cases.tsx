import { useCallback, useRef, useState } from "react"
import {
  ArrowLeft,
  ArrowRight,
  ArrowUpRight,
  Check,
  ChevronRight,
  Copy,
  ExternalLink,
  HardDrive,
  RotateCcw,
  Search,
} from "lucide-react"
import Markdown, { RuleType } from "markdown-to-jsx"
import { api } from "../api/client"
import { useResource } from "../api/hooks"
import type { AcquisitionMode, Artifact, CaseDetail, CaseSummary, Modes } from "../types/api"
import {
  Badge,
  bytes,
  cleanTitle,
  CopyValue,
  difficulty,
  Empty,
  GrowthBadge,
  Header,
  Load,
  Meter,
  Panel,
  Reload,
  Tabs,
  TechnicalText,
} from "../components/UI"
import { CaseVMControl } from "../components/VMControl"
import { Scratchpad } from "../components/Scratchpad"
import { Checkpoints, Detection, Reports } from "./Investigation"
import { Benchmark } from "./AI"
import { Walkthrough } from "./Walkthrough"
import { Concepts } from "./Concepts"

const modeLabels: [keyof Modes, string][] = [
  ["offline_evidence", "Offline"],
  ["live_vm_instance", "Live VM"],
  ["live_splunk", "Splunk"],
]
const acquisitionMeta: Record<AcquisitionMode, { label: string; tone: string }> = {
  live_acquisition: { label: "라이브 직접 채증", tone: "live" },
  pre_acquired: { label: "사전 채증", tone: "" },
  hybrid: { label: "하이브리드", tone: "tag" },
}
function AcquisitionBadge({ mode }: { mode?: AcquisitionMode }) {
  if (!mode) return null
  const info = acquisitionMeta[mode]
  return info ? <Badge tone={info.tone}>{info.label}</Badge> : null
}
const trackName = (s: string) =>
  ({ "enterprise-ir": "Enterprise IR", "digital-forensics": "Digital Forensics" })[s] ?? s
function ModesList({ modes }: { modes: Modes }) {
  return (
    <div className="tags">
      {modeLabels
        .filter(([k]) => modes[k])
        .map(([k, l]) => (
          <Badge key={k}>{l}</Badge>
        ))}
    </div>
  )
}
function caseProgress(c: CaseSummary) {
  return {
    done: c.checkpoints_solved + c.detection_rules_passed,
    total: c.checkpoints_total + c.detection_rules_total,
  }
}
function fraction(done: number, total: number) {
  return total > 0 ? done / total : 0
}
function completion(c: CaseSummary) {
  const { done, total } = caseProgress(c)
  return fraction(done, total)
}
const caseHref = (id: string) => "#/cases/" + encodeURIComponent(id)
const nvdHref = (cve: string) => "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(cve)
const levelOrder: Record<string, number> = { beginner: 1, intermediate: 2, advanced: 3 }
const quickFilters = [
  "전체",
  "입문용 (초급)",
  "라이브 직접 채증",
  "Live VM 포함",
  "Splunk SIEM 포함",
  "MOCKUP",
] as const
type QuickFilter = (typeof quickFilters)[number]
function matchesQuick(c: CaseSummary, filter: QuickFilter) {
  switch (filter) {
    case "입문용 (초급)":
      return c.difficulty === "beginner"
    case "라이브 직접 채증":
      return c.acquisition_mode === "live_acquisition"
    case "Live VM 포함":
      return c.delivery_modes.live_vm_instance
    case "Splunk SIEM 포함":
      return c.delivery_modes.live_splunk
    case "MOCKUP":
      return c.is_mockup
    default:
      return true
  }
}
const orders = ["최신순", "난이도순", "진행률순"] as const
function compareCases(a: CaseSummary, b: CaseSummary, order: (typeof orders)[number]) {
  let difference = 0
  if (order === "난이도순") difference = (levelOrder[a.difficulty] ?? 4) - (levelOrder[b.difficulty] ?? 4)
  if (order === "진행률순") difference = completion(b) - completion(a)
  return difference || b.created_at.localeCompare(a.created_at) || a.case_id.localeCompare(b.case_id)
}
function FilterPill({ label, selected, onClick }: { label: string; selected: boolean; onClick: () => void }) {
  return (
    <button type="button" className="filter-pill" aria-pressed={selected} onClick={onClick}>
      {selected && <Check size={12} aria-hidden="true" />}
      {label}
    </button>
  )
}
function CaseTags({ c }: { c: CaseSummary }) {
  return (
    <div className="tags">
      {[c.track, ...c.target_oses].map((tag) => (
        <span className="dh-tag" key={tag}>
          {tag.toLowerCase()}
        </span>
      ))}
    </div>
  )
}
function ChallengeTable({ cases }: { cases: CaseSummary[] }) {
  return (
    <div className="table-scroll sf-case-list">
      <table className="case-table">
        <thead>
          <tr>
            {["사건 정보", "분야 · OS", "진행 현황", "실행 환경"].map((title) => (
              <th key={title}>{title}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {cases.map((c) => {
            const { done, total } = caseProgress(c)
            return (
              <tr
                key={c.case_id}
                onClick={(e) => {
                  if (!(e.target as Element).closest("a")) location.hash = caseHref(c.case_id)
                }}
              >
                <td>
                  <div className="challenge-info">
                    <GrowthBadge difficulty={c.difficulty} />
                    <div>
                      <a className="challenge-title" href={caseHref(c.case_id)}>
                        {cleanTitle(c.title)}
                      </a>
                      <div className="case-byline">
                        <code>{c.case_id}</code>
                        <AcquisitionBadge mode={c.acquisition_mode} />
                        {c.is_mockup && <Badge tone="warn">MOCKUP</Badge>}
                        {c.based_on_real_world && <Badge tone="good">실제 PoC 기반</Badge>}
                        {c.public_cves?.map((cve) => (
                          <a
                            key={cve}
                            className="cve-link-badge"
                            href={nvdHref(cve)}
                            target="_blank"
                            rel="noreferrer"
                            onClick={(e) => e.stopPropagation()}
                            title={cve + " NVD 상세 조회"}
                          >
                            {cve}
                            <ExternalLink size={10} aria-hidden="true" />
                          </a>
                        ))}
                      </div>
                    </div>
                  </div>
                </td>
                <td>
                  <CaseTags c={c} />
                </td>
                <td>
                  <div className="row-progress">
                    <span>
                      체크포인트 {c.checkpoints_solved}/{c.checkpoints_total} · 룰 {c.detection_rules_passed}/
                      {c.detection_rules_total}
                    </span>
                    <Meter current={done} total={total} />
                  </div>
                </td>
                <td>
                  <div className="delivery-cell">
                    <ModesList modes={c.delivery_modes} />
                    <ChevronRight size={14} aria-hidden="true" />
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
function Dashboard({ cases }: { cases: CaseSummary[] }) {
  return (
    <div className="stack large">
      <section className="sf-farm-banner">
        <img
          src="/brand/ssukgat-farm-banner.webp"
          alt="햇살이 비치는 쑥갓 농장 온실 재배상 일러스트"
          width="1280"
          height="714"
        />
        <div className="sf-banner-copy">
          <h1>쑥갓 농장 침해사고 분석 대시보드</h1>
          <p>오프라인 증거에서 찾은 흔적을 라이브 VM에서 확인하고, Splunk 탐지 룰로 검증하세요.</p>
          <a className="button primary" href="#/splunk">
            Splunk SIEM 열기 <ArrowRight size={14} aria-hidden="true" />
          </a>
        </div>
      </section>
      <section>
        <h2 className="card-list-title">분석할 사건</h2>
        <div className="challenge-cards">
          {cases.map((c) => {
            const { done, total } = caseProgress(c)
            return (
              <a className="dh-card challenge-card" href={caseHref(c.case_id)} key={c.case_id}>
                <div className="challenge-info">
                  <GrowthBadge difficulty={c.difficulty} />
                  <strong>{cleanTitle(c.title)}</strong>
                </div>
                <div className="between">
                  <CaseTags c={c} />
                  <span className="card-score">
                    진행 {done}/{total}
                  </span>
                </div>
              </a>
            )
          })}
        </div>
      </section>
    </div>
  )
}
function CatalogSidebar({ cases }: { cases?: CaseSummary[] }) {
  const all = cases ?? []
  const tracks = [...new Set(["enterprise-ir", "digital-forensics", ...all.map((c) => c.track)])]
  const sum = (
    field: "checkpoints_solved" | "checkpoints_total" | "detection_rules_passed" | "detection_rules_total",
  ) => all.reduce((n, c) => n + c[field], 0)
  const checkpoints = sum("checkpoints_solved")
  const rules = sum("detection_rules_passed")
  const ruleTotal = sum("detection_rules_total")
  const progress = tracks.map((track) => {
    const group = all.filter((c) => c.track === track)
    return {
      label: trackName(track),
      done: group.filter((c) => completion(c) === 1).length,
      total: group.length,
    }
  })
  progress.push({ label: "Detection Rules", done: rules, total: ruleTotal })
  const done = checkpoints + rules
  const total = sum("checkpoints_total") + ruleTotal
  const percent = Math.round(100 * fraction(done, total))
  const stage = !cases ? "진행률 미확인" : done === 0 ? "새싹 단계" : done === total ? "수확 완료" : "생육 중"
  return (
    <aside className="catalog-sidebar">
      <section className="lab-note">
        <p>로컬 VMware 복제본(Linked Clone)에서 증거를 확인하고, Docker의 Splunk에서 로그를 검색하세요.</p>
        <a className="text-link" href="#/splunk">
          Splunk SIEM 콘솔 열기 <ArrowRight size={14} aria-hidden="true" />
        </a>
      </section>
      <section className="dh-card sidebar-card">
        <h2>진행 현황</h2>
        <div className="track-progress">
          {progress.map(({ label, done, total }) => (
            <div key={label}>
              <span>{label}</span>
              <Meter current={done} total={total} />
              <span className="track-count">{cases ? done + "/" + total : "—"}</span>
            </div>
          ))}
        </div>
      </section>
      <section className="dh-card sidebar-card">
        <h2>분석 분포</h2>
        <div className="distribution-metrics">
          <div>
            <span>체크포인트</span>
            <strong>{cases ? checkpoints : "—"}</strong>
          </div>
          <div>
            <span>탐지 룰 PASS</span>
            <strong>{cases ? rules : "—"}</strong>
          </div>
        </div>
        <figure className="progress-ring">
          <svg
            viewBox="0 0 120 120"
            role="img"
            aria-label={"전체 진행률 " + (cases ? percent + "%" : "미확인")}
          >
            <circle cx="60" cy="60" r="51" fill="none" stroke="var(--progress-track)" strokeWidth="9" />
            {percent > 0 && (
              <circle
                cx="60"
                cy="60"
                r="51"
                fill="none"
                stroke="var(--brand)"
                strokeWidth="9"
                pathLength="100"
                strokeDasharray={percent + " 100"}
                transform="rotate(-90 60 60)"
              />
            )}
            <text x="60" y="60" dominantBaseline="central" textAnchor="middle">
              {cases ? percent + "%" : "—"}
            </text>
          </svg>
          <figcaption>{stage}</figcaption>
        </figure>
      </section>
    </aside>
  )
}
const catalogTabs = ["사건 탐색", "대시보드"] as const
export function Cases() {
  const cases = useResource(api.cases)
  const [tab, setTab] = useState<(typeof catalogTabs)[number]>(catalogTabs[0])
  const [quick, setQuick] = useState<QuickFilter>("전체")
  const [query, setQuery] = useState("")
  const [track, setTrack] = useState("")
  const [modes, setModes] = useState<(keyof Modes)[]>([])
  const [os, setOs] = useState("")
  const [order, setOrder] = useState<(typeof orders)[number]>("최신순")
  const [unsolved, setUnsolved] = useState(true)
  const [solved, setSolved] = useState(true)
  const [stage, setStage] = useState("")
  const all = cases.data ?? []
  const availableFilters = all.some((c) => c.is_mockup) ? quickFilters : quickFilters.filter((q) => q !== "MOCKUP")
  const activeQuick = availableFilters.some((q) => q === quick) ? quick : "전체"
  const filtered = all
    .filter((c) => {
      const { done, total } = caseProgress(c)
      const complete = total > 0 && done === total
      const includeStage = complete ? solved : unsolved && (!stage || stage === (done ? "진행 중" : "미시작"))
      return (
        includeStage &&
        matchesQuick(c, activeQuick) &&
        (!track || c.track === track) &&
        (!os || c.target_oses.includes(os)) &&
        (!modes.length || modes.some((k) => c.delivery_modes[k])) &&
        (c.case_id + " " + c.title).toLowerCase().includes(query.trim().toLowerCase())
      )
    })
    .sort((a, b) => compareCases(a, b, order))
  function reset() {
    setQuick("전체")
    setQuery("")
    setTrack("")
    setModes([])
    setOs("")
    setOrder("최신순")
    setUnsolved(true)
    setSolved(true)
    setStage("")
  }
  const catalog = tab === catalogTabs[0]
  return (
    <div className="dh-container catalog-layout">
      <div className="catalog-main">
        <div className="catalog-nav between">
          <Tabs options={catalogTabs} active={tab} select={setTab} variant="pills" />
          <Reload onClick={cases.reload} busy={cases.loading} />
        </div>
        <Load resource={cases} />
        {catalog ? (
          <>
            <Header
              title="사건을 선택하고, 실제 증거와 Splunk로 침해사고를 분석하세요"
              subtitle="분야와 실행 환경을 골라 내게 맞는 사건을 찾아보세요."
            />
            <div className="catalog-quick tags" role="group" aria-label="빠른 필터">
              {availableFilters.map((q) => (
                <FilterPill key={q} label={q} selected={activeQuick === q} onClick={() => setQuick(q)} />
              ))}
            </div>
            <label className="catalog-search">
              <Search size={17} aria-hidden="true" />
              <input
                type="search"
                aria-label="사건 검색"
                placeholder="찾고 싶은 사건 ID 또는 제목을 검색하세요."
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </label>
            <div className="filter-matrix">
              <div role="group" aria-label="분야">
                <span>분야</span>
                <div className="tags">
                  {["", ...new Set(all.map((c) => c.track))].map((t) => (
                    <FilterPill
                      key={t}
                      label={t ? trackName(t) : "전체"}
                      selected={t === track}
                      onClick={() => setTrack(t)}
                    />
                  ))}
                </div>
              </div>
              <div role="group" aria-label="실행 방식">
                <span>실행 방식</span>
                <div className="tags">
                  {modeLabels.map(([k, label]) => (
                    <FilterPill
                      key={k}
                      label={label}
                      selected={modes.includes(k)}
                      onClick={() =>
                        setModes((prev) => (prev.includes(k) ? prev.filter((m) => m !== k) : [...prev, k]))
                      }
                    />
                  ))}
                  <button className="filter-reset" onClick={reset}>
                    <RotateCcw size={13} aria-hidden="true" />
                    다시 선택하기
                  </button>
                </div>
              </div>
              <div role="group" aria-label="대상 OS">
                <span>대상 OS</span>
                <div className="tags">
                  {["", ...new Set(all.flatMap((c) => c.target_oses))].map((s) => (
                    <FilterPill key={s} label={s || "전체"} selected={s === os} onClick={() => setOs(s)} />
                  ))}
                </div>
              </div>
              <div role="group" aria-label="정렬">
                <span>정렬</span>
                <div className="sort-options">
                  {orders.map((s) => (
                    <label className="check-row" key={s}>
                      <input
                        type="radio"
                        name="catalog-sort"
                        checked={order === s}
                        onChange={() => setOrder(s)}
                      />
                      {s}
                    </label>
                  ))}
                </div>
              </div>
            </div>
            <div className="catalog-results">
              <p role="status">
                {cases.data ? (
                  <>
                    총 <strong>{filtered.length}</strong>개의 사건이 있습니다.
                  </>
                ) : cases.error ? (
                  "사건 수를 확인할 수 없습니다."
                ) : (
                  "사건 수 확인 중"
                )}
              </p>
              <div className="status-options">
                <label className="check-row">
                  <input type="checkbox" checked={unsolved} onChange={(e) => setUnsolved(e.target.checked)} />
                  미해결 사건
                </label>
                <label className="check-row">
                  <input type="checkbox" checked={solved} onChange={(e) => setSolved(e.target.checked)} />
                  완료한 사건
                </label>
                <select
                  aria-label="미해결 사건 진행 상태"
                  value={stage}
                  disabled={!unsolved}
                  onChange={(e) => setStage(e.target.value)}
                >
                  <option value="">미해결 전체</option>
                  <option>미시작</option>
                  <option>진행 중</option>
                </select>
              </div>
            </div>
            <ChallengeTable cases={filtered} />
          </>
        ) : (
          <Dashboard cases={[...all].sort((a, b) => compareCases(a, b, "최신순"))} />
        )}
        {!cases.loading && !(catalog ? filtered : all).length && (
          <Empty>
            {cases.error
              ? "서버 연결 후 사건 목록을 확인할 수 있습니다."
              : all.length
                ? "선택한 조건에 맞는 사건이 없습니다."
                : "등록된 사건이 없습니다."}
          </Empty>
        )}
      </div>
      <CatalogSidebar cases={cases.data} />
    </div>
  )
}
type WorkspaceTab =
  | "실습 가이드"
  | "핵심 개념"
  | "핵심 개념 · 출처"
  | "티켓 · 증거물"
  | "체크포인트"
  | "탐지 룰"
  | "IR 보고서"
  | "AI 벤치마크"
export function Workspace({ id }: { id: string }) {
  const [previewProvenance, setPreviewProvenance] = useState(false)
  const detail = useResource(useCallback(() => api.case(id, previewProvenance), [id, previewProvenance]))
  const c = detail.data
  const index = c?.manifest.live_environment?.splunk?.index
  const conceptTab: WorkspaceTab | null = c?.provenance
    ? "핵심 개념 · 출처"
    : c?.concepts
      ? "핵심 개념"
      : null
  const options: readonly WorkspaceTab[] = [
    ...(c?.walkthrough ? (["실습 가이드"] as const) : []),
    "티켓 · 증거물",
    "체크포인트",
    "탐지 룰",
    "IR 보고서",
    ...(conceptTab ? [conceptTab] : []),
    "AI 벤치마크",
  ]
  const [selection, setSelection] = useState<WorkspaceTab>()
  const [visited, setVisited] = useState<Set<WorkspaceTab>>(new Set())
  const tab = selection && options.includes(selection) ? selection : options[0]
  const workMain = useRef<HTMLDivElement>(null)
  function selectTab(name: string) {
    const next = options.find((option) => option === name)
    if (!next) return
    setVisited((current) => new Set([...current, tab]))
    setSelection(next)
  }
  function jumpToTab(name: string) {
    selectTab(name)
    requestAnimationFrame(() => {
      const active = workMain.current?.querySelector<HTMLButtonElement>('.tabs > button[aria-pressed="true"]')
      active?.focus({ preventScroll: true })
      active?.scrollIntoView({ block: "start", inline: "nearest" })
    })
  }
  return (
    <div className="dh-container">
      <a href="#/cases" className="back-link">
        <ArrowLeft size={14} aria-hidden="true" />
        사건 목록
      </a>
      <Load resource={detail} />
      {c && (
        <>
          <div className="case-heading">
            <div className="tags">
              <GrowthBadge difficulty={c.manifest.difficulty} />
              <code className="case-id">{id}</code>
              <AcquisitionBadge mode={c.manifest.acquisition_mode} />
              {c.is_mockup && <Badge tone="warn">MOCKUP</Badge>}
              {c.manifest.based_on_real_world && <Badge tone="good">실제 PoC 기반</Badge>}
              {c.manifest.public_cves?.map((cve) => (
                <a
                  key={cve}
                  className="cve-link-badge"
                  href={nvdHref(cve)}
                  target="_blank"
                  rel="noreferrer"
                  title={cve + " NVD 상세 조회"}
                >
                  {cve}
                  <ExternalLink size={11} aria-hidden="true" />
                </a>
              ))}
              <Badge>{difficulty(c.manifest.difficulty)}</Badge>
            </div>
            <h1>{cleanTitle(c.manifest.title)}</h1>
            <div className="metadata">
              {trackName(c.manifest.track)}
              <i /> <code>{c.manifest.created_at}</code>
              <i />
              <ModesList modes={c.manifest.delivery_modes} />
            </div>
          </div>
          <div className="workspace">
            <div className="work-main" ref={workMain}>
              <Tabs options={options} active={tab} select={selectTab} />
              {options.map(
                (name) =>
                  (name === tab || visited.has(name)) && (
                    <div key={name} hidden={tab !== name}>
                      {name === "실습 가이드" && c.walkthrough ? (
                        <Walkthrough
                          data={c.walkthrough}
                          checkpoints={c.checkpoints}
                          detections={c.detection_challenges}
                          splunkIndex={index}
                          onJumpTab={jumpToTab}
                        />
                      ) : (name === "핵심 개념" || name === "핵심 개념 · 출처") && (c.concepts || c.provenance) ? (
                        <Concepts
                          caseId={id}
                          data={c.concepts ?? null}
                          provenance={c.provenance ?? null}
                          checkpointsSolved={c.checkpoints.filter((cp) => cp.solved).length}
                          checkpointsTotal={c.checkpoints.length}
                          rulesPassed={c.detection_challenges.filter((r) => r.passed).length}
                          rulesTotal={c.detection_challenges.length}
                          previewUnlocked={previewProvenance}
                          onUnlockPreview={() => setPreviewProvenance(true)}
                          onRelockPreview={() => setPreviewProvenance(false)}
                          onJumpTab={jumpToTab}
                        />
                      ) : name === "티켓 · 증거물" ? (
                        <Ticket c={c} />
                      ) : name === "체크포인트" ? (
                        <Checkpoints id={id} items={c.checkpoints} refresh={detail.reload} />
                      ) : name === "탐지 룰" ? (
                        <Detection id={id} items={c.detection_challenges} refresh={detail.reload} />
                      ) : name === "IR 보고서" ? (
                        <Reports id={id} latest={c.latest_report} sections={c.remediation_rubric_sections} />
                      ) : (
                        <Benchmark caseId={id} />
                      )}
                    </div>
                  ),
              )}
            </div>
            <aside className="rail">
              <Panel title="VM 인스턴스">
                <CaseVMControl key={id} caseId={id} vms={c.manifest.live_environment?.vm_instances ?? []} />
              </Panel>
              <Panel title="Splunk 바로가기" className="sf-splunk-link">
                <div className="padded stack">
                  {index ? (
                    <>
                      <code className="code-preview">index={index} | head 50</code>
                      <a
                        className="button outline-brand"
                        href={"#/splunk?index=" + encodeURIComponent(index)}
                      >
                        SPL 검색 열기
                        <ArrowUpRight size={14} aria-hidden="true" />
                      </a>
                    </>
                  ) : (
                    <p className="muted">연결된 인덱스가 없습니다.</p>
                  )}
                  <a href="http://localhost:8000" target="_blank" rel="noreferrer" className="text-link">
                    Splunk Web :8000 <ExternalLink size={13} aria-hidden="true" />
                  </a>
                </div>
              </Panel>
              <Panel title="분석 메모" className="sf-notes">
                <Scratchpad id={id} initial={c.notes} />
              </Panel>
            </aside>
          </div>
        </>
      )}
    </div>
  )
}
function toolsForArtifact(a: Artifact, tools: string[]) {
  if (a.recommended_tools?.length) return a.recommended_tools
  const names: Record<string, RegExp> = {
    splunk_export: /splunk/i,
    disk_image: /ftk|autopsy|hxd/i,
    memory_dump: /volatility/i,
    kape_triage: /kape|pecmd|lecmd|mftecmd|evtxecmd|registryexplorer|hayabusa|chainsaw/i,
    pcap: /wireshark|tshark/i,
    apk_package: /jadx|adb/i,
    android_image: /autopsy|adb/i,
    mobile_backup: /sqlite|autopsy/i,
  }
  const matches = tools.filter((name) => names[a.type]?.test(name))
  return matches.length ? matches : ["개별 도구 미지정"]
}
function CopyCodeBlock({ label, code }: { label: string; code: string }) {
  const [status, setStatus] = useState("")
  return (
    <div className="live-acq-code">
      <div className="live-acq-code-head">
        <span>{label}</span>
        <button
          type="button"
          className="live-acq-copy-btn"
          aria-label={label + " 복사"}
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(code)
              setStatus("복사됨")
              window.setTimeout(() => setStatus(""), 1500)
            } catch {
              setStatus("복사 실패")
            }
          }}
        >
          {status === "복사됨" ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
          <span>{status || "복사"}</span>
        </button>
      </div>
      <pre>{code}</pre>
    </div>
  )
}
function Ticket({ c }: { c: CaseDetail }) {
  const manifest = c.manifest
  const guide = manifest.live_acquisition_guide
  return (
    <div className="stack">
      <Panel title="조사 티켓" action={<code className="muted">ticket.md</code>}>
        <article className="markdown">
          <Markdown
            options={{
              disableParsingRawHTML: true,
              renderRule: (next, node, _children, state) =>
                node.type === RuleType.text ? <TechnicalText key={state.key} text={node.text} /> : next(),
              overrides: {
                img: ({ alt }: { alt?: string }) => <span>{alt}</span>,
                a: ({ children, href }: { children?: React.ReactNode; href?: string }) =>
                  href && /^https?:\/\//i.test(href) ? (
                    <a className="text-link" href={href} target="_blank" rel="noreferrer">
                      {children}
                    </a>
                  ) : (
                    <span>{children}</span>
                  ),
              },
            }}
          >
            {c.ticket_markdown || "등록된 티켓이 없습니다."}
          </Markdown>
        </article>
        {manifest.public_cves && manifest.public_cves.length > 0 && (
          <div className="mitre">
            <strong>공개 참조 CVE</strong>
            {manifest.public_cves.map((cve) => (
              <a
                key={cve}
                className="cve-link-badge"
                href={nvdHref(cve)}
                target="_blank"
                rel="noreferrer"
                title={cve + " NVD 원문 조회"}
              >
                {cve}
                <ExternalLink size={11} aria-hidden="true" />
              </a>
            ))}
            <span className="muted">세부 PoC·공개 분석 보고서는 사건 완주 후 해금됩니다.</span>
          </div>
        )}
        <div className="mitre">
          <strong>MITRE ATT&amp;CK</strong>
          {[...manifest.mitre_attack.tactics, ...manifest.mitre_attack.techniques].map((t) => (
            <Badge key={t}>{t}</Badge>
          ))}
        </div>
      </Panel>
      <Panel
        title="Chain of Custody"
        action={<span className="counter">{manifest.evidence_artifacts.length}</span>}
      >
        {manifest.acquisition_mode === "live_acquisition" && (
          <div className="live-acq-card stack">
            <div className="live-acq-head between">
              <div className="live-acq-title">
                <HardDrive size={16} aria-hidden="true" />
                <div>
                  <h3>라이브 현장 채증 모드</h3>
                  <p>
                    우측 라이브 VM 인스턴스에 직접 접속해 호스트 아티팩트와 휘발성 RAM 덤프를 채증하는 실전
                    모드입니다.
                  </p>
                </div>
              </div>
              <Badge tone="live">Live Acquisition</Badge>
            </div>
            {guide?.working_dir && (
              <div className="live-acq-row">
                <span className="live-acq-label">권장 작업 디렉터리</span>
                <CopyValue label="작업 디렉터리" value={guide.working_dir} />
              </div>
            )}
            {guide?.collection_tools && guide.collection_tools.length > 0 && (
              <div className="live-acq-row">
                <span className="live-acq-label">권장 채증 도구</span>
                <div className="tags">
                  {guide.collection_tools.map((tool) => (
                    <Badge key={tool} tone="tag">
                      {tool}
                    </Badge>
                  ))}
                </div>
              </div>
            )}
            {guide?.recommended_steps && guide.recommended_steps.length > 0 && (
              <div className="live-acq-section">
                <span className="live-acq-label">권장 현장 채증 절차</span>
                <ol className="live-acq-steps">
                  {guide.recommended_steps.map((step, idx) => (
                    <li key={idx}>
                      <TechnicalText text={step} />
                    </li>
                  ))}
                </ol>
              </div>
            )}
            {guide?.splunk_ingest_hint && (
              <div className="live-acq-section">
                <span className="live-acq-label">Splunk 로그 적재 명령 (선택)</span>
                <CopyCodeBlock label="Splunk 적재 명령" code={guide.splunk_ingest_hint} />
              </div>
            )}
          </div>
        )}
        {!manifest.evidence_artifacts.length ? (
          <Empty>
            {manifest.acquisition_mode === "live_acquisition"
              ? "현장 채증 대상 사건입니다. 우측 라이브 VM에서 증거를 직접 수집하세요."
              : "등록된 증거물이 없습니다."}
          </Empty>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>증거물 / 파일명</th>
                  <th>유형 / 크기</th>
                  <th>무결성 해시</th>
                  <th>Warm 경로 / 추천 도구</th>
                </tr>
              </thead>
              <tbody>
                {manifest.evidence_artifacts.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <small>{a.id}</small>
                      <code>{a.filename}</code>
                    </td>
                    <td>
                      {a.type}
                      <small>{bytes(a.size_bytes)}</small>
                    </td>
                    <td>
                      <small>MD5</small>
                      <CopyValue label="MD5" value={a.md5} />
                      <small>SHA-256</small>
                      <CopyValue label="SHA-256" value={a.sha256} />
                    </td>
                    <td>
                      <code className="break-path">{a.storage.warm_path || "—"}</code>
                      <div className="tags">
                        {toolsForArtifact(a, manifest.tools_used).map((tool) => (
                          <Badge key={tool} tone="tag">
                            {tool}
                          </Badge>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="mitre">
          <strong>사건 분석 도구</strong>
          {manifest.tools_used.map((t) => (
            <Badge key={t}>{t}</Badge>
          ))}
        </div>
      </Panel>
    </div>
  )
}
