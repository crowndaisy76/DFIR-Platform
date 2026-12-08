import { ArrowUpRight, CircleAlert, CircleCheck, CircleHelp, CirclePlay, Clock3, Eye } from "lucide-react"
import { api } from "../api/client"
import { useResource } from "../api/hooks"
import { Badge, Header, Load, Panel, Reload } from "../components/UI"
import type { BenchmarkSlot } from "../types/api"

const lessons: Record<number, string> = {
  1: "AI가 Splunk와 분석 도구에 연결해 로그를 읽고 사건의 흔적을 찾습니다.",
  2: "문서와 침해 경로에서 근거를 찾아 다음 조사 질문을 제안합니다.",
  3: "정상 업무 로그가 섞인 시나리오를 만들고 분석 결과를 평가합니다.",
  4: "조사 기록을 학습 자료로 삼아 작은 모델을 학습하고 사건 분류를 평가합니다.",
}
const names: Record<string, string> = {
  ioc_f1: "IOC F1",
  timeline_accuracy: "Timeline Accuracy",
  elapsed_seconds: "Elapsed Time (s)",
  hallucination_rate: "Hallucination Rate",
}
const meanings: Record<string, string> = {
  ioc_f1: "침해 지표를 얼마나 빠짐없이 정확하게 찾았는지",
  timeline_accuracy: "사건 시각과 순서를 얼마나 정확하게 복원했는지",
  elapsed_seconds: "조사에 걸린 시간",
  hallucination_rate: "근거로 뒷받침할 수 없는 주장의 비율",
}
const levelStatuses = new Map([
  ["planned", { label: "연동 예정", tone: "warn", Icon: Clock3 }],
  ["ready", { label: "준비됨", tone: "good", Icon: CircleCheck }],
  ["running", { label: "실행 중", tone: "good", Icon: CirclePlay }],
])
function LevelStatus({ status }: { status: string }) {
  const { label, tone, Icon } = levelStatuses.get(status) ?? { label: status, tone: "tag", Icon: CircleHelp }
  return (
    <Badge tone={tone}>
      <Icon aria-hidden="true" size={14} />
      {label}
    </Badge>
  )
}
function Comparison({ slot }: { slot: BenchmarkSlot }) {
  return (
    <div className="ai-comparison table-scroll">
      <table>
        <thead>
          <tr>
            <th scope="col">평가 지표</th>
            {slot.participants.map((p) => (
              <th scope="col" key={p}>
                {p === "human" ? "Human" : p === "agent" ? "AI Agent" : p}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {slot.metrics.map((k) => (
            <tr key={k}>
              <th scope="row">
                <strong>{names[k] ?? k}</strong>
                <small>{meanings[k]}</small>
              </th>
              {slot.participants.map((p) => (
                <td className="muted" key={p}>
                  미측정
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
export function Benchmark({ caseId }: { caseId: string }) {
  const resource = useResource(api.ai)
  const slot = resource.data?.benchmark_slot
  return (
    <div className="ai-benchmark stack">
      <Panel
        title="Human vs AI · Level 1"
        action={
          <Badge tone="warn">
            <Eye aria-hidden="true" size={14} />
            미리보기
          </Badge>
        }
      >
        <div className="ai-benchmark-intro padded">
          <strong className="ai-case-id mono">{caseId}</strong>
          <p>
            같은 사건을 조사한 사람과 AI가 어떤 침해 흔적을 찾았는지, 사건 순서와 근거가 맞는지 비교합니다.
          </p>
          <Load resource={resource} />
        </div>
        {slot &&
          (slot.case_id === caseId ? (
            <Comparison slot={slot} />
          ) : (
            <p className="padded muted">
              이 사건의 벤치마크 연결을 기다리고 있습니다. 현재 지정된 사건은 {slot.case_id}입니다.
            </p>
          ))}
      </Panel>
      <Panel title="Socratic Mentor · Level 2" action={<LevelStatus status="planned" />}>
        <div className="padded stack">
          <p>멘토는 분석가가 찾은 증거를 바탕으로 다음에 확인할 질문을 제안합니다.</p>
          <label>
            멘토에게 질문
            <textarea disabled rows={2} placeholder="멘토가 연결되면 질문을 입력할 수 있습니다." />
          </label>
        </div>
      </Panel>
    </div>
  )
}
export function AiLab() {
  const resource = useResource(api.ai)
  const data = resource.data
  return (
    <div className="dh-container ai-page">
      <Header
        section="AI Lab"
        title="AI Lab"
        subtitle="4단계 DFIR AI 엔지니어링 로드맵 · MCP/도구 연동 점검 · Human vs AI 벤치마크"
      >
        <Reload onClick={resource.reload} busy={resource.loading} />
      </Header>
      <Load resource={resource} />
      {data && (
        <div className="stack large">
          <section aria-labelledby="ai-roadmap-title">
            <h2 id="ai-roadmap-title" className="ai-section-title">
              AI 엔지니어링 로드맵
            </h2>
            <div className="ai-roadmap">
              {data.levels.map((l) => (
                <article className="ai-level" key={l.level}>
                  <div className="between">
                    <span className="ai-level-label mono">AI LEVEL {l.level}</span>
                    <LevelStatus status={l.status} />
                  </div>
                  <h3>{l.title}</h3>
                  <p>{lessons[l.level]}</p>
                </article>
              ))}
            </div>
          </section>
          <Panel title="Level 1 연결 점검">
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>인터페이스</th>
                    <th>주소 / 실행 파일</th>
                    <th>연결 상태</th>
                  </tr>
                </thead>
                <tbody>
                  {data.probes.map((p) => (
                    <tr key={p.name}>
                      <td>
                        <strong>{p.name}</strong>
                      </td>
                      <td>
                        <code>{p.path}</code>
                      </td>
                      <td>
                        <Badge tone={p.ready ? "good" : "bad"}>
                          {p.ready ? (
                            <CircleCheck aria-hidden="true" size={14} />
                          ) : (
                            <CircleAlert aria-hidden="true" size={14} />
                          )}
                          {p.ready ? "준비됨" : "확인 필요"}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
          <Panel
            title="Human vs AI 벤치마크"
            action={
              <a
                className="text-link mono"
                href={"#/cases/" + encodeURIComponent(data.benchmark_slot.case_id)}
              >
                {data.benchmark_slot.case_id}
                <ArrowUpRight aria-hidden="true" size={14} />
              </a>
            }
          >
            <Comparison slot={data.benchmark_slot} />
          </Panel>
        </div>
      )}
    </div>
  )
}
