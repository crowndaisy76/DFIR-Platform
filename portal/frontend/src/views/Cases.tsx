import { useCallback, useState } from "react"
import {
  ArrowLeft,
  ArrowUpRight,
  BookOpen,
  ChevronRight,
  ClipboardList,
  ExternalLink,
  FileBox,
  FolderOpen,
  HardDrive,
  ListFilter,
  Search,
  Server,
  Terminal,
} from "lucide-react"
import Markdown, { RuleType } from "markdown-to-jsx"
import { api } from "../api/client"
import { useResource } from "../api/hooks"
import type { Artifact, CaseDetail, CaseSummary, Modes } from "../types/api"
import {
  Badge,
  bytes,
  cleanTitle,
  CopyValue,
  difficulty,
  Empty,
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

const modeLabels: [keyof Modes, string][] = [
  ["offline_evidence", "Offline"],
  ["live_vm_instance", "Live VM"],
  ["live_splunk", "Splunk"],
]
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
function ProgressCell({ n, total }: { n: number; total: number }) {
  return (
    <span className="progress-cell">
      <code>
        {n} <span className="muted">/ {total}</span>
      </code>
      <Meter current={n} total={total} />
    </span>
  )
}
const status = (c: CaseSummary) => {
  const total = c.checkpoints_total + c.detection_rules_total
  const done = c.checkpoints_solved + c.detection_rules_passed
  return total && total === done ? "완료" : done > 0 ? "진행 중" : "미시작"
}
export function Cases() {
  const cases = useResource(api.cases)
  const [query, setQuery] = useState("")
  const [track, setTrack] = useState("")
  const [modes, setModes] = useState<(keyof Modes)[]>([])
  const [stage, setStage] = useState("전체 사건")
  const [os, setOs] = useState("")
  const all = cases.data ?? []
  const filtered = all.filter(
    (c) =>
      (!track || c.track === track) &&
      (!os || c.target_oses.includes(os)) &&
      (!modes.length || modes.some((k) => c.delivery_modes[k])) &&
      (stage === "전체 사건" || stage === status(c)) &&
      (c.case_id + " " + c.title).toLowerCase().includes(query.trim().toLowerCase()),
  )
  const reset = () => {
    setQuery("")
    setTrack("")
    setModes([])
    setOs("")
    setStage("전체 사건")
  }
  return (
    <>
      <Header section="Cases" title="사건 목록">
        <Reload onClick={cases.reload} busy={cases.loading} />
      </Header>
      <div className="catalog-layout">
        <aside className="panel filters">
          <div className="panel-head">
            <h2>
              <ListFilter size={16} />
              사건 필터
            </h2>
          </div>
          <fieldset>
            <legend>조사 트랙</legend>
            {["", ...new Set(all.map((c) => c.track))].map((t) => (
              <button
                key={t}
                aria-pressed={track === t}
                className={track === t ? "filter active" : "filter"}
                onClick={() => setTrack(t)}
              >
                <span>{t ? trackName(t) : "모든 트랙"}</span>
                <code>{cases.data ? all.filter((c) => !t || c.track === t).length : "—"}</code>
              </button>
            ))}
          </fieldset>
          <fieldset>
            <legend>실행 방식</legend>
            {modeLabels.map(([k, l]) => (
              <label key={k} className="check-row">
                <input
                  type="checkbox"
                  checked={modes.includes(k)}
                  onChange={(e) => setModes(e.target.checked ? [...modes, k] : modes.filter((m) => m !== k))}
                />
                {l}
              </label>
            ))}
          </fieldset>
          <fieldset>
            <legend>대상 OS</legend>
            <select aria-label="대상 OS" value={os} onChange={(e) => setOs(e.target.value)}>
              <option value="">모든 OS</option>
              {[...new Set(all.flatMap((c) => c.target_oses))].map((v) => (
                <option key={v}>{v}</option>
              ))}
            </select>
          </fieldset>
          <button className="link-button" onClick={reset}>
            필터 초기화
          </button>
        </aside>
        <section className="panel case-register">
          <header className="panel-head">
            <h2>
              <FolderOpen size={17} />
              사건 대장 <span className="counter">{cases.data ? all.length : "—"}</span>
            </h2>
            <label className="search-box">
              <Search size={14} />
              <input
                aria-label="사건 검색"
                placeholder="사건 ID 또는 제목 검색"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </label>
          </header>
          <Tabs options={["전체 사건", "미시작", "진행 중", "완료"]} active={stage} select={setStage} />
          <Load resource={cases} />
          <div className="table-scroll">
            <table className="case-table">
              <thead>
                <tr>
                  {["Case ID", "사건명", "트랙 / OS", "난이도", "실행 방식", "체크포인트", "탐지 룰", ""].map(
                    (t) => (
                      <th key={t}>{t}</th>
                    ),
                  )}
                </tr>
              </thead>
              <tbody>
                {filtered.map((c) => (
                  <tr
                    key={c.case_id}
                    onClick={() => {
                      location.hash = "/cases/" + encodeURIComponent(c.case_id)
                    }}
                  >
                    <td>
                      <a className="mono" href={"#/cases/" + encodeURIComponent(c.case_id)}>
                        {c.case_id}
                      </a>
                    </td>
                    <td>
                      {c.is_mockup && <Badge tone="warn">MOCKUP</Badge>}
                      <strong>{cleanTitle(c.title)}</strong>
                    </td>
                    <td>
                      {trackName(c.track)}
                      <small>{c.target_oses.join(", ") || "—"}</small>
                    </td>
                    <td>{difficulty(c.difficulty)}</td>
                    <td>
                      <ModesList modes={c.delivery_modes} />
                    </td>
                    <td>
                      <ProgressCell n={c.checkpoints_solved} total={c.checkpoints_total} />
                    </td>
                    <td>
                      <ProgressCell n={c.detection_rules_passed} total={c.detection_rules_total} />
                    </td>
                    <td>
                      <ChevronRight size={14} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!filtered.length && !cases.loading && (
            <Empty>
              {cases.error
                ? "서버 연결 후 사건 목록을 확인할 수 있습니다."
                : all.length
                  ? "선택한 조건에 맞는 사건이 없습니다."
                  : "등록된 사건이 없습니다."}
            </Empty>
          )}
          <div className="table-foot">
            표시된 사건 <code>{cases.data ? filtered.length : "—"}</code>
          </div>
        </section>
      </div>
    </>
  )
}
const tabs = ["티켓 · 증거물", "체크포인트", "탐지 룰", "IR 보고서", "AI 벤치마크"] as const
export function Workspace({ id }: { id: string }) {
  const detail = useResource(useCallback(() => api.case(id), [id]))
  const [tab, setTab] = useState<(typeof tabs)[number]>(tabs[0])
  const [visited, setVisited] = useState(new Set<(typeof tabs)[number]>([tabs[0]]))
  function selectTab(next: (typeof tabs)[number]) {
    setTab(next)
    setVisited((current) => new Set([...current, next]))
  }
  const c = detail.data
  const index = c?.manifest.live_environment?.splunk?.index
  return (
    <>
      <a href="#/cases" className="back-link">
        <ArrowLeft size={14} />
        사건 목록
      </a>
      <Load resource={detail} />
      {c && (
        <>
          <div className="case-heading">
            <div className="tags">
              <code className="case-id">{id}</code>
              {c.is_mockup && <Badge tone="warn">MOCKUP</Badge>}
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
            <div className="work-main">
              <Tabs options={tabs} active={tab} select={selectTab} />
              {tabs.map(
                (name, i) =>
                  visited.has(name) && (
                    <div key={name} hidden={tab !== name}>
                      {i === 0 ? (
                        <Ticket c={c} />
                      ) : i === 1 ? (
                        <Checkpoints id={id} items={c.checkpoints} refresh={detail.reload} />
                      ) : i === 2 ? (
                        <Detection id={id} items={c.detection_challenges} refresh={detail.reload} />
                      ) : i === 3 ? (
                        <Reports id={id} latest={c.latest_report} sections={c.remediation_rubric_sections} />
                      ) : (
                        <Benchmark caseId={id} />
                      )}
                    </div>
                  ),
              )}
            </div>
            <aside className="rail">
              <Panel title="VM 인스턴스" icon={<Server size={16} />}>
                <CaseVMControl key={id} vms={c.manifest.live_environment?.vm_instances ?? []} />
              </Panel>
              <Panel title="Splunk 바로가기" icon={<Terminal size={16} />}>
                <div className="padded stack">
                  {index ? (
                    <>
                      <code className="code-preview">index={index} | head 50</code>
                      <a className="button primary" href={"#/splunk?index=" + encodeURIComponent(index)}>
                        SPL 검색 열기
                        <ArrowUpRight size={14} />
                      </a>
                    </>
                  ) : (
                    <p className="muted">연결된 인덱스가 없습니다.</p>
                  )}
                  <a href="http://localhost:8000" target="_blank" rel="noreferrer" className="text-link">
                    Splunk Web :8000 <ExternalLink size={13} />
                  </a>
                </div>
              </Panel>
              <Panel title="분석 메모" icon={<ClipboardList size={16} />}>
                <Scratchpad id={id} initial={c.notes} />
              </Panel>
            </aside>
          </div>
        </>
      )}
    </>
  )
}
function toolsForArtifact(a: Artifact, tools: string[]) {
  if (a.recommended_tools?.length) return a.recommended_tools.join(" · ")
  const names: Record<string, RegExp> = {
    splunk_export: /splunk/i,
    disk_image: /ftk|autopsy|hxd/i,
    memory_dump: /volatility/i,
    kape_triage: /kape|pecmd|registryexplorer/i,
    pcap: /wireshark|tshark/i,
    apk_package: /jadx|adb/i,
    android_image: /autopsy|adb/i,
    mobile_backup: /sqlite|autopsy/i,
  }
  const matches = tools.filter((name) => names[a.type]?.test(name))
  return matches.length ? matches.join(" · ") : "개별 도구 미지정"
}
function Ticket({ c }: { c: CaseDetail }) {
  const manifest = c.manifest
  return (
    <div className="stack">
      <Panel
        title="조사 티켓"
        icon={<BookOpen size={16} />}
        action={<code className="muted">ticket.md</code>}
      >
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
        <div className="mitre">
          <strong>MITRE ATT&amp;CK</strong>
          {[...manifest.mitre_attack.tactics, ...manifest.mitre_attack.techniques].map((t) => (
            <Badge key={t}>{t}</Badge>
          ))}
        </div>
      </Panel>
      <Panel
        title="Chain of Custody"
        icon={<FileBox size={16} />}
        action={<span className="counter">{manifest.evidence_artifacts.length}</span>}
      >
        {!manifest.evidence_artifacts.length ? (
          <Empty>등록된 증거물이 없습니다.</Empty>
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
                      <small>{toolsForArtifact(a, manifest.tools_used)}</small>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="mitre">
          <HardDrive size={14} />
          <strong>사건 분석 도구</strong>
          {manifest.tools_used.map((t) => (
            <Badge key={t}>{t}</Badge>
          ))}
        </div>
      </Panel>
    </div>
  )
}
