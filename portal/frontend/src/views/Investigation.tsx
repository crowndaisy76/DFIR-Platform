import { useCallback, useEffect, useId, useRef, useState, type ReactNode } from "react"
import { CheckCircle2, ChevronDown, Circle, Lightbulb, Play, Save } from "lucide-react"
import { api } from "../api/client"
import { useAction, useResource } from "../api/hooks"
import type {
  Challenge,
  Checkpoint,
  Evaluation,
  Report,
  ReportInput,
  ReportSummary,
  Submission,
} from "../types/api"
import { Badge, Diagnostic, Empty, Load, Panel, Rows, TechnicalText, utc } from "../components/UI"
import { RuleForm } from "../components/RuleForm"

const phases: Record<string, string> = {
  integrity: "증거 무결성 확인",
  triage_siem: "초기 조사 · SIEM",
  disk_artifact: "디스크 흔적 분석",
  memory_network: "메모리 · 네트워크 분석",
  scope_remediation: "피해 범위 · 복구",
}
type InvestigationProps<T> = { id: string; items: T[]; refresh: () => void }
function Task({
  label,
  title,
  solved,
  count,
  children,
}: {
  label: string
  title: string
  solved: boolean
  count: string
  children: ReactNode
}) {
  const [expanded, setExpanded] = useState(true)
  const bodyId = useId()
  return (
    <section className={"sf-task" + (solved ? " solved" : "")}>
      <h2>
        <button
          type="button"
          className="sf-task-head"
          aria-expanded={expanded}
          aria-controls={bodyId}
          onClick={() => setExpanded(!expanded)}
        >
          <strong className="task-number">{label}</strong>
          {solved ? <CheckCircle2 size={17} aria-hidden="true" /> : <Circle size={17} aria-hidden="true" />}
          <span className="sr-only">{solved ? "완료" : "미완료"}</span>
          <span className="task-title">{title}</span>
          <span className="task-count">{count}</span>
          <ChevronDown size={16} className="task-chevron" aria-hidden="true" />
        </button>
      </h2>
      <div id={bodyId} hidden={!expanded} className="sf-task-body">
        {children}
      </div>
    </section>
  )
}
export function Checkpoints({ id, items, refresh }: InvestigationProps<Checkpoint>) {
  if (!items.length) return <Empty>등록된 체크포인트가 없습니다.</Empty>
  const orderedPhases = [...new Set([...Object.keys(phases), ...items.map((item) => item.phase)])].filter(
    (phase) => items.some((q) => q.phase === phase),
  )
  return (
    <div className="stack">
      {orderedPhases.map((phase, i) => {
        const group = items.filter((item) => item.phase === phase)
        const solved = group.filter((q) => q.solved).length
        return (
          <Task
            key={phase}
            label={"Task " + (i + 1)}
            title={phases[phase] ?? phase}
            solved={solved === group.length}
            count={solved + "/" + group.length}
          >
            {group.map((q) => (
              <Question key={q.id} id={id} q={q} refresh={refresh} />
            ))}
          </Task>
        )
      })}
    </div>
  )
}
function Question({ id, q, refresh }: { id: string; q: Checkpoint; refresh: () => void }) {
  const [answer, setAnswer] = useState("")
  const [result, setResult] = useState<Submission>()
  const [hints, setHints] = useState(q.revealed_hints)
  const action = useAction()
  const correct = result?.correct ?? q.last_submission?.correct
  return (
    <section className="question stack">
      <div className="between">
        <div className="tags">
          <code className="case-id">{q.id}</code>
          {q.recommended_tools.map((t) => (
            <Badge key={t}>{t}</Badge>
          ))}
        </div>
        {(correct !== undefined || q.solved) && (
          <Badge tone={(correct ?? q.solved) ? "good" : "bad"}>
            {(correct ?? q.solved) ? "PASS" : "FAIL"}
          </Badge>
        )}
      </div>
      <h3>
        <span>
          <TechnicalText text={q.question} />
        </span>
      </h3>
      <form
        className="answer-bar"
        onSubmit={(e) => {
          e.preventDefault()
          void action.run(async () => {
            setResult(await api.submit(id, q.id, answer.trim()))
            refresh()
          })
        }}
      >
        <input
          className="mono"
          required
          aria-label={q.id + " 답안"}
          placeholder="분석 결과 입력"
          value={answer}
          onChange={(e) => setAnswer(e.target.value)}
        />
        <button className="primary" disabled={action.busy || !answer.trim()}>
          제출
        </button>
        <button
          type="button"
          disabled={action.busy || hints.length >= q.hints_total}
          onClick={() =>
            void action.run(async () => {
              setHints((await api.hint(id, q.id)).revealed_hints)
              refresh()
            })
          }
        >
          <Lightbulb size={14} aria-hidden="true" />
          힌트 {hints.length}/{q.hints_total}
        </button>
      </form>
      {result && (
        <p className="answer-feedback" role="status">
          {result.message} <small>제출 {result.attempts}회</small>
        </p>
      )}
      {hints.length > 0 && (
        <ol className="hints">
          {hints.map((hint, i) => (
            <li key={i}>
              <TechnicalText text={hint} />
            </li>
          ))}
        </ol>
      )}
      <Diagnostic message={action.error} />
    </section>
  )
}
export function Detection({ id, items, refresh }: InvestigationProps<Challenge>) {
  if (!items.length) return <Empty>등록된 탐지 과제가 없습니다.</Empty>
  return (
    <div className="stack">
      {items.map((c, index) => (
        <RuleChallenge key={c.id} caseId={id} number={index + 1} c={c} refresh={refresh} />
      ))}
    </div>
  )
}
function RuleChallenge({
  caseId, number, c, refresh,
}: {
  caseId: string
  number: number
  c: Challenge
  refresh: () => void
}) {
  const [spl, setSpl] = useState(c.last_eval?.executed_spl ?? "index=" + c.splunk_index + " ")
  const [result, setResult] = useState(c.last_eval)
  const [graded, setGraded] = useState(c.last_eval?.executed_spl ?? "")
  const [save, setSave] = useState(false)
  const [saved, setSaved] = useState("")
  const action = useAction()
  const evaluate = () => {
    if (spl.trim())
      void action.run(async () => {
        const r = await api.evaluate(caseId, c.id, spl)
        setResult(r)
        setGraded(spl)
        refresh()
      })
  }
  return (
    <Task label={"Task " + number} title={c.title} solved={c.passed} count={c.passed ? "PASS" : "0/1"}>
      <div className="stack">
        <dl className="details-grid">
          <dt>탐지 목표</dt>
          <dd>{c.objective}</dd>
          <dt>기본 룰의 한계</dt>
          <dd>{c.baseline_gap}</dd>
          <dt>채점 기준</dt>
          <dd>
            대상 {c.expected_count}건 · 오탐 {c.max_false_positives}건 이하 · Recall{" "}
            {Math.round(c.min_recall * 100)}% 이상
          </dd>
        </dl>
        <div className="tags">
          <code className="case-id">{c.id}</code>
          <Badge>index={c.splunk_index}</Badge>
          {c.mitre_technique && <Badge>{c.mitre_technique}</Badge>}
        </div>
        {c.starter_hint && (
          <details>
            <summary>시작 힌트 보기</summary>
            <p>{c.starter_hint}</p>
          </details>
        )}
        <label>
          SPL Rule Editor
          <textarea
            className="editor"
            rows={4}
            value={spl}
            onChange={(e) => setSpl(e.target.value)}
            onKeyDown={(e) => {
              if (e.ctrlKey && e.key === "Enter") {
                e.preventDefault()
                evaluate()
              }
            }}
          />
        </label>
        <small>
          채점할 이벤트의 고유 필드 또는 <code>_raw</code>를 결과에 포함하세요.
        </small>
        <div className="actions">
          <button className="primary" disabled={action.busy || !spl.trim()} onClick={evaluate}>
            <Play size={14} aria-hidden="true" />
            {action.busy ? "채점 중…" : "실제 Splunk에서 TP/FP 채점 실행"}
          </button>
          <kbd>Ctrl ↵</kbd>
        </div>
        <Diagnostic message={action.error} />
        {result && (
          <>
            <Grade r={result} />
            {graded && (
              <button className="fit" onClick={() => setSave(true)}>
                <Save size={14} aria-hidden="true" />이 룰을 Splunk dfir_base에 저장
              </button>
            )}
          </>
        )}
        {save && (
          <RuleForm
            name={caseId + "-" + c.id}
            spl={graded}
            description={c.objective}
            saved={setSaved}
            close={() => setSave(false)}
          />
        )}
        {saved && (
          <p role="status">
            저장한 룰 <code>{saved}</code>
          </p>
        )}
      </div>
    </Task>
  )
}
function Grade({ r }: { r: Evaluation }) {
  const metrics = [
    ["TP", r.tp],
    ["FP", r.fp],
    ["FN", r.fn],
    ["Red Herring 오탐", r.red_herring_hits],
    ["Precision", r.precision?.toFixed(3)],
    ["Recall", r.recall?.toFixed(3)],
    ["F1", r.f1?.toFixed(3)],
  ]
  return (
    <section className="grade stack">
      <div className="between">
        <h3>채점 결과</h3>
        <Badge tone={r.passed ? "good" : "bad"}>{r.passed ? "PASS" : "FAIL"}</Badge>
      </div>
      <div className="metrics">
        {metrics.map(([k, v]) => (
          <div key={k}>
            <small>{k}</small>
            <code>{v ?? "—"}</code>
          </div>
        ))}
      </div>
      {r.feedback && <p>{r.feedback}</p>}
      {r.matched_malicious && (
        <details>
          <summary>정탐 매칭 이벤트 ({r.matched_malicious.length})</summary>
          <Rows rows={r.matched_malicious} />
        </details>
      )}
      {r.matched_false_positives && (
        <details>
          <summary>오탐(FP) 이벤트 ({r.matched_false_positives.length})</summary>
          <Rows rows={r.matched_false_positives} />
        </details>
      )}
      <small>
        실행 시간 <code>{r.execution_ms} ms</code>
        {r.total_returned_rows != null && (
          <>
            {" "}
            · 반환 <code>{r.total_returned_rows}</code>행
          </>
        )}
      </small>
      {r.executed_spl && <pre>{r.executed_spl}</pre>}
    </section>
  )
}
const reportFields: [keyof ReportInput, string][] = [
  ["root_cause", "침해 원인 · Root Cause"],
  ["timeline_utc", "사건 시간순 기록 · UTC Timeline"],
  ["iocs", "침해 지표 · IOCs"],
  ["containment", "피해 확산 차단 · Containment"],
  ["eradication", "원인 제거 · Eradication"],
  ["recovery_lessons", "복구 및 교훈 · Recovery & Lessons"],
]
function Feedback({ value }: { value: Report["rubric_feedback"] }) {
  return (
    <div className="stack">
      <h3>
        평가 항목 충족도 <code>{value.score_percent == null ? "—" : value.score_percent + "%"}</code>
      </h3>
      <dl className="feedback">
        {Object.entries(value.sections).map(([key, section]) => (
          <div key={key}>
            <dt>{reportFields.find(([k]) => k === key)?.[1] ?? key}</dt>
            <dd>
              <code>
                {section.covered} / {section.total}
              </code>{" "}
              <Badge tone={section.complete ? "good" : "warn"}>{section.complete ? "충족" : "미충족"}</Badge>
              {section.hint && <small>{section.hint}</small>}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  )
}
function reportInput(report: ReportSummary | null): ReportInput {
  return {
    root_cause: report?.root_cause ?? "",
    timeline_utc: report?.timeline_utc ?? "",
    iocs: report?.iocs ?? "",
    containment: report?.containment ?? "",
    eradication: report?.eradication ?? "",
    recovery_lessons: report?.recovery_lessons ?? "",
  }
}
export function Reports({
  id,
  latest,
  sections,
}: {
  id: string
  latest: ReportSummary | null
  sections: string[]
}) {
  const history = useResource(useCallback(() => api.reports(id), [id]))
  const [form, setForm] = useState<ReportInput>(() => reportInput(latest))
  const touched = useRef(false)
  useEffect(() => {
    const last = history.data?.[0]
    if (last && !touched.current) setForm(reportInput(last))
  }, [history.data])
  const [saved, setSaved] = useState<Report>()
  const action = useAction()
  return (
    <div className="stack">
      <Panel title="침해사고 보고서 · PICERL">
        <form
          className="padded stack"
          onSubmit={(e) => {
            e.preventDefault()
            void action.run(async () => {
              setSaved(await api.report(id, form))
              await history.reload()
            })
          }}
        >
          {reportFields.map(([key, label]) => (
            <label key={key}>
              {label}
              <textarea
                rows={3}
                className={["timeline_utc", "iocs"].includes(key) ? "mono" : ""}
                value={form[key]}
                onChange={(e) => {
                  touched.current = true
                  setForm({ ...form, [key]: e.target.value })
                }}
              />
            </label>
          ))}
          {sections.length > 0 && (
            <small>
              평가 항목 ·{" "}
              {sections
                .map(
                  (s) =>
                    ({
                      containment_must_include: "확산 차단",
                      eradication_must_include: "원인 제거",
                      recovery_and_lessons: "복구 및 교훈",
                    })[s] ?? s,
                )
                .join(" / ")}
            </small>
          )}
          <Diagnostic message={action.error} />
          <button
            className="primary fit"
            disabled={action.busy || !Object.values(form).some((v) => v.trim())}
          >
            <Save size={14} aria-hidden="true" />
            보고서 저장
          </button>
          {saved && (
            <p role="status">
              보고서 #{saved.id} 저장됨 · <code>{utc(saved.created_at)}</code>
            </p>
          )}
        </form>
      </Panel>
      <Panel title="저장한 보고서">
        <Load resource={history} />
        <div className="padded stack">
          {(history.data ?? (latest ? [latest] : [])).map((r) => {
            return (
              <details className="report-history" key={r.id} open={r.id === saved?.id || undefined}>
                <summary>
                  보고서 #{r.id} · <code>{utc(r.created_at)}</code>
                </summary>
                {r.rubric_feedback && (
                  <div className="grade">
                    <Feedback value={r.rubric_feedback} />
                  </div>
                )}
                {reportFields.map(([k, label]) => (
                  <div key={k}>
                    <h4>{label}</h4>
                    <p className={["timeline_utc", "iocs"].includes(k) ? "preserve mono" : "preserve"}>
                      {r[k]}
                    </p>
                  </div>
                ))}
              </details>
            )
          })}
          {history.data?.length === 0 && <Empty>저장한 보고서가 없습니다.</Empty>}
        </div>
      </Panel>
    </div>
  )
}
