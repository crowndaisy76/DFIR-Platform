import { useState } from "react"
import { Boxes, Cloud, CopyPlus, Database, HardDrive, Monitor, Server, Wrench } from "lucide-react"
import { api } from "../api/client"
import { useResource } from "../api/hooks"
import type { Template } from "../types/api"
import { Badge, bytes, Empty, Header, Load, Meter, Panel, Reload, Tabs } from "../components/UI"
import { CloneDialog, CommandLog, VMButtons } from "../components/VMControl"

const filters = ["All", "Windows", "Linux", "Mobile", "Linked Clone Ready Only"] as const
const toolNames: Record<string, string> = {
  ida_pro_exe: "IDA Pro",
  ida_installed_exe: "IDA Pro",
  kape_exe: "KAPE",
  volatility3_exe: "Volatility 3",
  wireshark_exe: "Wireshark",
  tshark_exe: "TShark",
  ftk_imager: "FTK Imager",
  autopsy_exe: "Autopsy",
  ghidra_dir: "Ghidra",
  ghidra_headless: "Ghidra Headless",
  vmrun_exe: "vmrun",
}
function FolderList({ folders }: { folders: Record<string, number | string> }) {
  return (
    <dl className="folders">
      {Object.entries(folders).map(([k, v]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd>{typeof v === "number" ? bytes(v) : v}</dd>
        </div>
      ))}
    </dl>
  )
}
export function Lab() {
  const storage = useResource(api.storage)
  const templates = useResource(api.templates)
  const vms = useResource(api.vms, 20000)
  const tools = useResource(api.tools)
  const [tab, setTab] = useState<(typeof filters)[number]>("All")
  const [clone, setClone] = useState<Template>()
  const s = storage.data
  const list = (templates.data?.templates ?? []).filter(
    (t) =>
      tab === "All" ||
      (tab === filters[4]
        ? t.linked_clone_ready
        : tab === "Mobile"
          ? ["mobile", "android", "ios"].includes(t.os_family.toLowerCase())
          : t.os_family.toLowerCase() === tab.toLowerCase()),
  )
  const other =
    vms.data?.running_vmx.filter(
      (path) => !vms.data?.active_instances.some((i) => i.vmx_path.toLowerCase() === path.toLowerCase()),
    ) ?? []
  return (
    <>
      <Header section="Lab & VMs" title="랩 인프라">
        <Reload
          busy={[storage, templates, vms, tools].some((r) => r.loading)}
          onClick={() => {
            void storage.reload()
            void templates.reload()
            void vms.reload()
            void tools.reload()
          }}
        />
      </Header>
      <div className="stack large">
        <Panel title="스토리지" icon={<Database size={16} />}>
          <Load resource={storage} />
          {s && (
            <div className="storage-grid">
              <article>
                <h3>
                  <HardDrive size={15} />
                  Hot <small>활성 분석</small>
                </h3>
                <code>{s.hot.root}</code>
                <div className="storage-meter">
                  <strong>{bytes(s.hot.used_bytes)}</strong>
                  <small> / {bytes(s.hot.quota_bytes)}</small>
                  <Meter current={s.hot.used_bytes} total={s.hot.quota_bytes} />
                </div>
                <small>
                  디스크 여유 <code>{bytes(s.hot.free_bytes)}</code>
                </small>
                <FolderList folders={s.hot.folders} />
              </article>
              <article>
                <h3>
                  <Server size={15} />
                  Warm <small>로컬 보관</small>
                </h3>
                <code>{s.warm.root}</code>
                <p>
                  디스크 여유 <code>{bytes(s.warm.free_bytes)}</code>
                </p>
                <FolderList folders={s.warm.folders} />
              </article>
              <article>
                <h3>
                  <Cloud size={15} />
                  Cold <small>Google Drive</small>
                </h3>
                <code>{s.gdrive.account}</code>
                <p>
                  루트 ID <code>{s.gdrive.root_folder_id}</code>
                </p>
                <FolderList folders={s.gdrive.folders} />
              </article>
            </div>
          )}
        </Panel>
        <Panel
          title="활성 Linked Clone"
          icon={<Monitor size={16} />}
          action={<span className="counter">{vms.data?.active_instances.length ?? "—"}</span>}
        >
          <Load resource={vms} />
          {vms.data?.active_instances.length ? (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>인스턴스 / VMX</th>
                    <th>상태</th>
                    <th>크기</th>
                    <th>스냅샷</th>
                    <th>작업</th>
                  </tr>
                </thead>
                <tbody>
                  {vms.data.active_instances.map((vm) => (
                    <tr key={vm.name}>
                      <td>
                        <strong className="mono">{vm.name}</strong>
                        <small>{vm.vmx_path}</small>
                      </td>
                      <td>
                        <Badge tone={vm.running ? "good" : ""}>{vm.running ? "Running" : "정지됨"}</Badge>
                      </td>
                      <td>
                        <code>{bytes(vm.size_bytes)}</code>
                      </td>
                      <td>
                        <code>{vm.snapshots.join(", ") || "—"}</code>
                      </td>
                      <td>
                        <VMButtons vm={vm} refresh={vms.reload} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            vms.data && (
              <Empty>활성 Linked Clone이 없습니다. 아래 카탈로그에서 원본 이미지를 선택하세요.</Empty>
            )
          )}
          <div className="padded stack">
            {other.length > 0 && (
              <details>
                <summary>그 밖의 실행 중인 VM ({other.length})</summary>
                <pre>{other.join("\n")}</pre>
              </details>
            )}
            <CommandLog />
          </div>
        </Panel>
        <Panel
          title="OS 이미지 카탈로그"
          icon={<Boxes size={16} />}
          action={<span className="counter">{templates.data?.templates.length ?? "—"}</span>}
        >
          <Tabs options={filters} active={tab} select={setTab} />
          <Load resource={templates} />
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  {["이미지 ID", "대상 OS", "종류", "크기", "기본 스냅샷", "Linked Clone"].map((k) => (
                    <th key={k}>{k}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {list.map((t) => (
                  <tr key={t.id}>
                    <td>
                      <code>{t.id}</code>
                    </td>
                    <td>{t.os_version || t.os_family}</td>
                    <td>
                      <Badge>{t.kind}</Badge>
                    </td>
                    <td>
                      <code>{bytes(t.size_bytes)}</code>
                    </td>
                    <td>
                      <code>{t.base_snapshot || "—"}</code>
                    </td>
                    <td>
                      {t.linked_clone_ready ? (
                        <button onClick={() => setClone(t)}>
                          <CopyPlus size={13} />
                          Linked Clone 생성
                        </button>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!list.length && templates.data && <Empty>조건에 맞는 이미지가 없습니다.</Empty>}
          {clone && <CloneDialog template={clone} close={() => setClone(undefined)} refresh={vms.reload} />}
        </Panel>
        <Panel
          title="로컬 분석 도구"
          icon={<Wrench size={16} />}
          action={<code className="muted">config/storage.yaml</code>}
        >
          <Load resource={tools} />
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>분류</th>
                  <th>도구</th>
                  <th>설치 경로</th>
                  <th>파일 확인</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(tools.data?.categories ?? {}).flatMap(([category, items]) =>
                  items.map((t) => (
                    <tr key={category + t.key}>
                      <td>{category}</td>
                      <td>
                        {toolNames[t.key] ?? t.key}
                        {toolNames[t.key] && <small className="mono">{t.key}</small>}
                      </td>
                      <td>
                        <code>{t.path}</code>
                      </td>
                      <td>
                        <Badge tone={t.exists ? "good" : "warn"}>
                          {t.exists ? "확인됨" : "찾을 수 없음"}
                        </Badge>
                      </td>
                    </tr>
                  )),
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>
    </>
  )
}
