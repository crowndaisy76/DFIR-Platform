import { createRoot } from "react-dom/client"
import { useEffect, useState } from "react"
import {
  Boxes,
  BrainCircuit,
  ChevronRight,
  Database,
  ExternalLink,
  FolderOpen,
  HardDrive,
  Terminal,
} from "lucide-react"
import { api } from "./api/client"
import { useResource } from "./api/hooks"
import { Diagnostic, ErrorBoundary } from "./components/UI"
import { Cases, Workspace } from "./views/Cases"
import { Splunk } from "./views/Splunk"
import { Lab } from "./views/Lab"
import { AiLab } from "./views/AI"
import "./styles.css"

const pages = [
  { id: "cases", label: "Cases", Icon: FolderOpen },
  { id: "splunk", label: "Splunk SIEM", Icon: Terminal },
  { id: "lab", label: "Lab & VMs", Icon: Boxes },
  { id: "ai", label: "AI Lab", Icon: BrainCircuit },
]
function CaseRoute({ id }: { id: string }) {
  let key: string
  try {
    key = decodeURIComponent(id)
  } catch {
    return <Diagnostic message="사건 ID 형식을 읽을 수 없습니다. Cases 메뉴에서 사건을 다시 선택하세요." />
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
  const splunkLink = "http://localhost:8000"
  return (
    <>
      <header className="utility">
        <a className="brand" href="#/cases">
          <span className="brand-mark">
            <Terminal size={20} strokeWidth={2.3} />
          </span>
          DFIR Workbench <small>v0.1</small>
        </a>
        <nav aria-label="주 메뉴">
          {pages.map(({ id, label, Icon }) => (
            <a key={id} href={"#/" + id} aria-current={page.id === id ? "page" : undefined}>
              <Icon size={15} />
              {label}
            </a>
          ))}
        </nav>
        <div className="health-pills">
          <span className="status-pill">
            <i className={"dot " + (info ? (info.splunk_reachable ? "good" : "bad") : "")} />
            Splunk{" "}
            <code>
              {info
                ? info.splunk_reachable
                  ? (splunk.data?.version ?? "연결됨")
                  : "offline"
                : health.error
                  ? "미확인"
                  : "확인 중"}
            </code>
          </span>
          <a
            className="native-link"
            href={splunkLink}
            target="_blank"
            rel="noreferrer"
            title="Splunk Web :8000"
            aria-label="Splunk Web :8000"
          >
            <ExternalLink size={14} />
          </a>
          <span className="status-pill hot">
            <HardDrive size={13} />
            <code>
              Hot{" "}
              {info
                ? (info.hot_used_bytes / 2 ** 30).toFixed(1) +
                  " / " +
                  (info.hot_quota_bytes / 2 ** 30).toFixed(0) +
                  " GiB"
                : "—"}
            </code>
          </span>
        </div>
      </header>
      <main>
        <Diagnostic
          message={
            health.error
              ? "플랫폼 연결 상태를 확인할 수 없습니다. " + health.error
              : info?.splunk_reachable === false
                ? "Splunk 연결이 끊겼습니다. 검색과 룰 채점에는 로컬 Splunk가 필요합니다."
                : ""
          }
          retry={health.reload}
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
        <span>
          <i className={"dot " + (info ? "good" : "")} />
          {info ? "로컬 API 연결됨" : "로컬 API 상태 미확인"}
        </span>
        <span>
          <Database size={12} />
          DFIR Workbench
          <ChevronRight size={11} />
          <code>v0.1</code>
        </span>
      </footer>
    </>
  )
}

createRoot(document.getElementById("root")!).render(<App />)
