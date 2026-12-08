import { createRoot } from "react-dom/client"
import { useEffect, useState } from "react"
import { ArrowUpRight } from "lucide-react"
import { api } from "./api/client"
import { useResource } from "./api/hooks"
import { Diagnostic, ErrorBoundary } from "./components/UI"
import { Cases, Workspace } from "./views/Cases"
import { Splunk } from "./views/Splunk"
import { Lab } from "./views/Lab"
import { AiLab } from "./views/AI"
import "./styles.css"

const pages = [
  { id: "cases", label: "사건 목록" },
  { id: "splunk", label: "Splunk SIEM" },
  { id: "lab", label: "랩 인프라" },
  { id: "ai", label: "AI Lab" },
]
function CaseRoute({ id }: { id: string }) {
  let key: string
  try {
    key = decodeURIComponent(id)
  } catch {
    return <Diagnostic message="사건 ID 형식을 읽을 수 없습니다. 사건 목록에서 다시 선택하세요." />
  }
  return <Workspace key={key} id={key} />
}
function App() {
  const [hash, setHash] = useState(location.hash)
  useEffect(() => {
    const change = () => {
      setHash(location.hash)
      window.scrollTo(0, 0)
    }
    window.addEventListener("hashchange", change)
    return () => window.removeEventListener("hashchange", change)
  }, [])
  const [path, query] = hash.replace(/^#\/?/, "").split("?")
  const [route, id] = path.split("/")
  const page = pages.find((p) => p.id === route) ?? pages[0]
  const health = useResource(api.health, 25000)
  const info = health.error ? undefined : health.data
  const splunk = useResource(api.splunkHealth, 60000)
  const reachable = info && info.splunk_reachable && (splunk.data?.reachable ?? true)
  const systemStatus = (
    <>
      <span className="shell-status">
        <i aria-hidden="true" className={"dot " + (info ? (reachable ? "good" : "bad") : "")} />
        Splunk{" "}
        <code>
          {info
            ? reachable
              ? ["연결됨", splunk.data?.version].filter(Boolean).join(" · ")
              : "offline"
            : health.error
              ? "미확인"
              : "확인 중"}
        </code>
      </span>
      <span className="shell-storage">
        Hot{" "}
        <code>
          {info
            ? (info.hot_used_bytes / 2 ** 30).toFixed(1) +
              " / " +
              (info.hot_quota_bytes / 2 ** 30).toFixed(0) +
              " GiB"
            : "—"}
        </code>
      </span>
    </>
  )
  return (
    <>
      <header className="utility">
        <div className="utility-inner">
          <a className="brand" href="#/cases" aria-label="쑥갓 농장 · 사건 목록">
            <img
              src="/brand/ssukgat-emblem.webp"
              alt=""
              aria-hidden="true"
              className="sf-brand-mark"
              width="34"
              height="34"
            />
            <span className="sf-wordmark">
              쑥갓 농장
              <small>Ssukgat Farm</small>
            </span>
          </a>
          <nav aria-label="주 메뉴">
            {pages.map(({ id, label }) => (
              <a key={id} href={"#/" + id} aria-current={page.id === id ? "page" : undefined}>
                {label}
              </a>
            ))}
          </nav>
          <div className="shell-tools">
            {systemStatus}
            <a className="primary button" href="http://localhost:8000" target="_blank" rel="noreferrer">
              Splunk Web <ArrowUpRight size={14} aria-hidden="true" />
            </a>
          </div>
        </div>
      </header>
      <main>
        <Diagnostic
          message={
            health.error
              ? "플랫폼 연결 상태를 확인할 수 없습니다. " + health.error
              : reachable === false
                ? "Splunk 연결이 끊겼습니다. 검색과 룰 채점에는 로컬 Splunk가 필요합니다."
                : ""
          }
          retry={() => {
            void health.reload()
            void splunk.reload()
          }}
        />
        <ErrorBoundary key={hash}>
          {page.id === "cases" ? (
            id ? (
              <CaseRoute id={id} />
            ) : (
              <Cases />
            )
          ) : page.id === "splunk" ? (
            <Splunk key={hash} initialIndex={new URLSearchParams(query).get("index")} />
          ) : page.id === "lab" ? (
            <Lab />
          ) : (
            <AiLab />
          )}
        </ErrorBoundary>
      </main>
      <footer className="shell-footer">
        <div className="footer-inner">
          <strong>쑥갓 농장 · Ssukgat Farm</strong>
          <div className="footer-status">{systemStatus}</div>
          <span>
            <i aria-hidden="true" className={"dot " + (info ? "good" : health.error ? "bad" : "")} />
            {info ? "로컬 API 연결됨" : health.error ? "로컬 API 상태 미확인" : "로컬 API 확인 중"}
          </span>
        </div>
      </footer>
    </>
  )
}

createRoot(document.getElementById("root")!).render(<App />)
