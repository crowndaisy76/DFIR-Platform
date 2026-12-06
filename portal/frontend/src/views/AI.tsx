import {
  ArrowUpRight,
  Boxes,
  BrainCircuit,
  Cable,
  ChartNoAxesCombined,
  GitBranch,
  MessagesSquare,
  Network,
} from "lucide-react"
import { api } from "../api/client"
import { useResource } from "../api/hooks"
import { Badge, Header, Load, Panel, Reload } from "../components/UI"
import type { BenchmarkSlot } from "../types/api"

const lessons: Record<number, string> = {
  1: "에이전트가 MCP로 Splunk와 분석 도구를 호출해 증거를 확인합니다.",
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
const status = (s: string) => ({ planned: "연동 예정", ready: "준비됨", running: "실행 중" })[s] ?? s
function Comparison({ slot }: { slot: BenchmarkSlot }) {
  return (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th>평가 지표</th>
            {slot.participants.map((p) => (
              <th key={p}>{p === "human" ? "Human" : p === "agent" ? "AI Agent" : p}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {slot.metrics.map((k) => (
            <tr key={k}>
              <td>
                <strong className="mono">{names[k] ?? k}</strong>
                <small>{meanings[k]}</small>
              </td>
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
    <div className="stack">
      <Panel
        title="Human vs AI · Level 1"
        icon={<ChartNoAxesCombined size={16} />}
        action={<Badge tone="warn">미리보기</Badge>}
      >
        <div className="padded stack">
          <strong className="mono">{caseId}</strong>
          <p>
            같은 사건 티켓에서 출발해 분석가와 LangGraph Agent가 찾은 IOC, 사건 시각, 조사 근거를 비교합니다.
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
      <Panel
        title="Socratic Mentor · Level 2"
        icon={<MessagesSquare size={16} />}
        action={<Badge tone="warn">연동 예정</Badge>}
      >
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
  const icons = [GitBranch, Network, Boxes, BrainCircuit]
  return (
    <>
      <Header section="AI Lab" title="AI 연동 현황">
        <Reload onClick={resource.reload} busy={resource.loading} />
      </Header>
      <Load resource={resource} />
      {data && (
        <div className="stack large">
          <Panel title="AI 엔지니어링 로드맵" icon={<GitBranch size={16} />}>
            <div className="roadmap">
              {data.levels.map((l) => {
                const Icon = icons[l.level - 1] ?? Boxes
                return (
                  <article key={l.level}>
                    <div className="between">
                      <code className="case-id">AI LEVEL {l.level}</code>
                      <Icon size={19} />
                    </div>
                    <h3>{l.title}</h3>
                    <p>{lessons[l.level]}</p>
                    <Badge tone={l.status === "planned" ? "warn" : "good"}>{status(l.status)}</Badge>
                  </article>
                )
              })}
            </div>
          </Panel>
          <Panel title="Level 1 연결 점검" icon={<Cable size={16} />}>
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
                      <td>{p.name}</td>
                      <td>
                        <code>{p.path}</code>
                      </td>
                      <td>
                        <Badge tone={p.ready ? "good" : "bad"}>{p.ready ? "준비됨" : "확인 필요"}</Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
          <Panel
            title="사건 벤치마크"
            icon={<ChartNoAxesCombined size={16} />}
            action={
              <a
                className="text-link mono"
                href={"#/cases/" + encodeURIComponent(data.benchmark_slot.case_id)}
              >
                {data.benchmark_slot.case_id}
                <ArrowUpRight size={14} />
              </a>
            }
          >
            <Comparison slot={data.benchmark_slot} />
          </Panel>
        </div>
      )}
    </>
  )
}
