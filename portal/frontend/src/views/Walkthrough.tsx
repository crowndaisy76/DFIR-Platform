import { useEffect, useRef, useState } from "react"
import {
  ArrowLeft, ArrowRight, ArrowUpRight, BookOpen, Check, Circle, CircleCheck, Clock3,
  Copy, Folder, HardDrive, Lightbulb, List, ScanLine, Terminal,
} from "lucide-react"
import { Empty, Meter } from "../components/UI"
import type { Challenge, Checkpoint, WalkthroughAction, WalkthroughData, WalkthroughStep } from "../types/api"

interface GuideLinks {
  checkpoints: Checkpoint[]
  detections: Challenge[]
  splunkIndex?: string
  onJumpTab: (name: string) => void
}

function CopyButton({ value, label, compact }: { value: string; label: string; compact?: boolean }) {
  const [feedback, setFeedback] = useState("")
  useEffect(() => {
    if (!feedback) return
    const timeout = window.setTimeout(() => setFeedback(""), 2200)
    return () => window.clearTimeout(timeout)
  }, [feedback])
  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      setFeedback("복사됨")
    } catch {
      setFeedback("복사 실패")
    }
  }
  const Icon = feedback === "복사됨" ? Check : Copy
  return (
    <button className="wt-copy" title={label + " 복사"} aria-label={label + " 복사"} onClick={copy}>
      <Icon aria-hidden="true" size={14} />
      <span role="status">{feedback || (compact ? "" : "복사")}</span>
    </button>
  )
}

function Action({ action, number }: { action: WalkthroughAction; number: number }) {
  const heading = action.heading.replace(/^\s*\d+[.)]\s+/, "")
  return (
    <li className="wt-action">
      <span className="wt-action-number" aria-hidden="true">{number}</span>
      <div className="wt-action-content">
        <h5>{heading}</h5>
        <p>{action.body}</p>
        {action.command && (
          <div className="wt-code-box">
            <div className="wt-code-head">
              <span><Terminal size={15} aria-hidden="true" />{action.command_lang || "명령어"}</span>
              <CopyButton value={action.command} label={heading + " 명령어"} />
            </div>
            <pre tabIndex={0} role="group" aria-label={(action.command_lang || "명령어") + " 코드"}>
              <code>{action.command}</code>
            </pre>
          </div>
        )}
        {action.tip && (
          <div className="wt-tip">
            <Lightbulb size={16} aria-hidden="true" />
            <p><strong>팁</strong> {action.tip}</p>
          </div>
        )}
      </div>
    </li>
  )
}

function StatusPill({ id, status }: { id: string; status: string }) {
  const passed = status === "PASS"
  const Icon = passed ? CircleCheck : Circle
  return (
    <span className={"wt-status" + (passed ? " passed" : "")}>
      <Icon size={14} aria-hidden="true" /><code>{id}</code> {status}
    </span>
  )
}

function StepCard({ step, done, onToggle, checkpoints, detections, splunkIndex, onJumpTab }: GuideLinks & {
  step: WalkthroughStep
  done: boolean
  onToggle: () => void
}) {
  const titleId = "wt-title-" + step.id
  const jumpTab = step.jump_tab
  return (
    <article className="wt-step-card" aria-labelledby={titleId} data-step={step.id}>
      <header className="wt-step-head">
        <div>
          <div className="wt-step-meta">
            <span className="wt-step-number">STEP {String(step.step_number).padStart(2, "0")}</span>
            <span>{step.phase_label}</span>
            <span className="wt-duration"><Clock3 size={13} aria-hidden="true" />{step.duration_minutes}분</span>
          </div>
          <h3 id={titleId} tabIndex={-1}>{step.title}</h3>
        </div>
        <button className={"wt-toggle" + (done ? " primary" : "")} aria-pressed={done} onClick={onToggle}>
          {done ? <Check size={15} aria-hidden="true" /> : <Circle size={15} aria-hidden="true" />}
          {done ? "완료됨" : "이 단계 완료"}
        </button>
      </header>
      <div className="wt-step-body">
        <section className="wt-goal">
          <h4>이 단계의 목표</h4>
          <p>{step.goal}</p>
        </section>
        {step.tools.length > 0 && (
          <section>
            <h4>사용 도구 · 경로</h4>
            <ul className="wt-tools">
              {step.tools.map((tool) => (
                <li key={tool.name + tool.path}>
                  <div><strong>{tool.name}</strong><code>{tool.path}</code></div>
                  <CopyButton label={tool.name + " 경로"} value={tool.path} compact />
                </li>
              ))}
            </ul>
          </section>
        )}
        {step.actions.length > 0 && (
          <section>
            <h4>실행 순서</h4>
            <ol className="wt-actions">
              {step.actions.map((action, i) => <Action key={action.heading} action={action} number={i + 1} />)}
            </ol>
          </section>
        )}
        {step.what_to_observe.length > 0 && (
          <section className="wt-observe">
            <h4>확인할 핵심 포인트</h4>
            <ul>{step.what_to_observe.map((point) => (
              <li key={point}><CircleCheck size={16} aria-hidden="true" /><span>{point}</span></li>
            ))}</ul>
          </section>
        )}
      </div>
      <footer className="wt-step-foot">
        {(step.checkpoint_ids.length > 0 || step.detection_ids.length > 0) && (
          <div className="wt-verification" role="group" aria-label="연결된 항목의 채점 상태">
            {step.checkpoint_ids.map((id) => {
              const cp = checkpoints.find((item) => item.id === id)
              const status = !cp ? "상태 미확인" : cp.solved ? "PASS" : cp.last_submission ? "미통과" : "미제출"
              return <StatusPill key={id} id={id} status={status} />
            })}
            {step.detection_ids.map((id) => {
              const rule = detections.find((item) => item.id === id)
              return <StatusPill key={id} id={id} status={!rule ? "상태 미확인" : rule.passed ? "PASS" : "미통과"} />
            })}
          </div>
        )}
        {(jumpTab || step.jump_splunk) && (
          <div className="wt-links">
            {step.jump_splunk && (
              <a className="button outline-brand" href={splunkIndex ? "#/splunk?index=" + encodeURIComponent(splunkIndex) : "#/splunk"}>
                Splunk SIEM 열기 <ArrowUpRight size={15} aria-hidden="true" />
              </a>
            )}
            {jumpTab && (
              <button onClick={() => onJumpTab(jumpTab)}>
                {jumpTab} 탭으로 이동 <ArrowRight size={15} aria-hidden="true" />
              </button>
            )}
          </div>
        )}
        <div className="wt-why">
          <BookOpen size={16} aria-hidden="true" />
          <div><h4>왜 이 단계가 중요한가</h4><p>{step.why_it_matters}</p></div>
        </div>
      </footer>
    </article>
  )
}

function readProgress(key: string): Set<string> {
  const raw: unknown = JSON.parse(localStorage.getItem(key) || "[]")
  return new Set(Array.isArray(raw) ? raw.filter((id) => typeof id === "string") : [])
}

export function Walkthrough({ data, ...links }: GuideLinks & { data: WalkthroughData }) {
  const { steps } = data
  const key = "ssukgat-walkthrough:" + data.case_id
  const [completed, setCompleted] = useState(() => {
    try { return readProgress(key) } catch { return new Set<string>() }
  })
  const [storageMessage, setStorageMessage] = useState("")
  const [selected, setSelected] = useState(steps[0]?.id)
  const [overview, setOverview] = useState(false)
  const nav = useRef<HTMLElement>(null)
  const guide = useRef<HTMLDivElement>(null)
  const currentIndex = Math.max(0, steps.findIndex((step) => step.id === selected))
  const current = steps[currentIndex]
  const count = steps.filter((step) => completed.has(step.id)).length
  const next = steps[currentIndex + 1]
  const firstPending = steps.find((step) => !completed.has(step.id))
  const currentDone = current && completed.has(current.id)
  const destination = next ?? (currentDone ? firstPending : undefined)
  let advanceLabel = "마지막 단계 완료"
  if (next) advanceLabel = currentDone ? "다음 단계" : "완료 표시하고 다음 단계"
  else if (currentDone) advanceLabel = firstPending ? "미완료 단계로 이동" : "모든 단계 완료"

  useEffect(() => {
    function sync(event: StorageEvent) {
      if (event.key !== key && event.key !== null) return
      try { setCompleted(readProgress(key)) } catch { /* Keep this tab's progress. */ }
    }
    window.addEventListener("storage", sync)
    return () => window.removeEventListener("storage", sync)
  }, [key])

  function mark(id: string, done: boolean) {
    let updated: Set<string>
    try { updated = storageMessage ? new Set(completed) : readProgress(key) } catch { updated = new Set(completed) }
    if (done) updated.add(id)
    else updated.delete(id)
    setCompleted(updated)
    try {
      localStorage.setItem(key, JSON.stringify([...updated]))
      setStorageMessage("")
    } catch {
      setStorageMessage("브라우저에 저장할 수 없어 이 화면에서만 완료 표시를 유지합니다.")
    }
  }
  function goTo(step: WalkthroughStep) {
    setSelected(step.id)
    requestAnimationFrame(() => {
      const title = document.getElementById("wt-title-" + step.id)
      if (!nav.current || !title || !guide.current?.contains(title)) return
      const card = title.closest("article")
      if (!card) return
      const navStyle = getComputedStyle(nav.current)
      const offset = navStyle.position === "sticky" ? nav.current.offsetHeight + parseFloat(navStyle.top) : 64
      title.focus({ preventScroll: true })
      window.scrollBy(0, card.getBoundingClientRect().top - offset - 12)
    })
  }
  const paths = [
    { label: "원본 증거", value: data.evidence_vault_path, Icon: HardDrive },
    { label: "작업 폴더", value: data.working_dir_hint, Icon: Folder },
  ]
  return (
    <div className="wt-guide" ref={guide}>
      <section className="wt-hero" aria-label="실습 가이드 요약">
        <div className="wt-hero-head">
          <h2>{data.title}</h2>
          <div className="wt-hero-meta">
            <span className="wt-duration"><Clock3 size={14} aria-hidden="true" />약 {data.estimated_minutes}분</span>
            <span className="wt-count" role="status">{count} / {steps.length} 단계 완료</span>
          </div>
        </div>
        <p>{data.subtitle}</p>
        <Meter current={count} total={steps.length} />
        {storageMessage && <p role="status">{storageMessage}</p>}
        <div className="wt-paths">
          {paths.map(({ label, value, Icon }) => (
            <div className="wt-path" key={label}>
              <div><strong><Icon size={14} aria-hidden="true" />{label}</strong><code>{value}</code></div>
              <CopyButton label={label + " 경로"} value={value} compact />
            </div>
          ))}
        </div>
      </section>
      {current ? (
        <>
          <nav className="wt-stepper" ref={nav} aria-label="실습 단계">
            <div className="wt-nav-head">
              <strong>실습 순서</strong>
              <div className="wt-modes" role="group" aria-label="보기 방식">
                <button aria-pressed={!overview} onClick={() => setOverview(false)}>
                  <ScanLine size={14} aria-hidden="true" />단계별 집중 보기
                </button>
                <button aria-pressed={overview} onClick={() => setOverview(true)}>
                  <List size={14} aria-hidden="true" />전체 {steps.length}단계 한눈에 보기
                </button>
              </div>
            </div>
            <div className="wt-pills">
              {steps.map((step) => (
                <button key={step.id} className={completed.has(step.id) ? "done" : ""}
                  aria-current={current.id === step.id ? "step" : undefined}
                  aria-label={step.short_label + (completed.has(step.id) ? " 완료됨" : "")}
                  onClick={() => goTo(step)}>
                  {completed.has(step.id) && <Check size={13} aria-hidden="true" />}{step.short_label}
                </button>
              ))}
            </div>
          </nav>
          {(overview ? steps : [current]).map((step) => (
            <StepCard key={step.id} step={step} done={completed.has(step.id)}
              onToggle={() => mark(step.id, !completed.has(step.id))} {...links} />
          ))}
          {!overview && (
            <div className="wt-controls">
              <button disabled={!currentIndex} onClick={() => goTo(steps[currentIndex - 1])}>
                <ArrowLeft size={15} aria-hidden="true" />이전 단계
              </button>
              <div>
                {next && !currentDone && (
                  <button onClick={() => goTo(next)}>다음 단계 <ArrowRight size={15} aria-hidden="true" /></button>
                )}
                <button className="primary" disabled={!next && !firstPending}
                  onClick={() => {
                    if (!currentDone) mark(current.id, true)
                    if (destination) goTo(destination)
                  }}>
                  {advanceLabel}
                  {destination ? <ArrowRight size={15} aria-hidden="true" /> : <Check size={15} aria-hidden="true" />}
                </button>
              </div>
            </div>
          )}
        </>
      ) : <Empty>등록된 실습 단계가 없습니다.</Empty>}
    </div>
  )
}
