import { useState } from "react"
import { CircleAlert, CircleCheck, CirclePlay, CircleStop } from "lucide-react"
import { api } from "../api/client"
import { useResource } from "../api/hooks"
import type { Template } from "../types/api"
import { Badge, bytes, Empty, Header, Load, Meter, Panel, Reload, Tabs } from "../components/UI"
import { CloneDialog, CommandLog, VMButtons } from "../components/VMControl"

const filters = ["All", "Windows", "Linux", "Mobile", "Linked Clone Ready Only"] as const
const toolNames: Record<string, string> = {
  vmware_exe: "VMware Workstation",
  vmss2core_exe: "vmss2core",
  vmrest_exe: "VMware REST API",
  ida_pro_exe: "IDA Pro",
  ida_installed_exe: "IDA Pro",
  idat_exe: "IDA Text Interface",
  kape_exe: "KAPE",
  volatility3_dir: "Volatility 3",
  volatility3_exe: "Volatility 3",
  wireshark_exe: "Wireshark",
  tshark_exe: "TShark",
  ftk_imager: "FTK Imager",
  autopsy_exe: "Autopsy",
  autopsy_dir: "Autopsy",
  ghidra_dir: "Ghidra",
  ghidra_headless: "Ghidra Headless",
  vmrun_exe: "vmrun",
  pecmd_dir: "PECmd",
  pecmd_exe: "PECmd",
  analyze_mft_dir: "analyzeMFT",
  analyze_mft_exe: "analyzeMFT",
  ntfs_log_tracker_dir: "NTFS Log Tracker",
  ntfs_log_tracker_exe: "NTFS Log Tracker",
  registry_explorer_exe: "Registry Explorer",
  rega_exe: "REGA",
  link_parser_exe: "Link Parser",
  rawcopy_exe: "RawCopy",
  dcode_exe: "DCode",
  arsenal_image_mounter_exe: "Arsenal Image Mounter",
  sysinternals_dir: "Sysinternals Suite",
  sysmon64_exe: "Sysmon",
  procexp64_exe: "Process Explorer",
  autoruns64_exe: "Autoruns",
  sdelete_exe: "SDelete",
  cyberchef_html: "CyberChef",
  bluebell_decoder_exe: "BlueBell Decoder",
  nirsoft_dir: "NirSoft",
  browsinghistoryview_exe: "BrowsingHistoryView",
  chromehistoryview_exe: "ChromeHistoryView",
  chromecacheview_exe: "ChromeCacheView",
  esedatabaseview_exe: "ESEDatabaseView",
  usbdeview_exe: "USBDeview",
  winprefetchview_exe: "WinPrefetchView",
  hxd_exe: "HxD",
  sqlite_browser: "DB Browser for SQLite",
  die_exe: "Detect It Easy",
  die_cli_exe: "Detect It Easy CLI",
  jadx_gui_exe: "JADX",
  jadx_cli_exe: "JADX CLI",
  sdk_root: "Android SDK",
  adb_exe: "Android Debug Bridge",
  emulator_exe: "Android Emulator",
  sdkmanager_bat: "Android SDK Manager",
}
function FolderList({ tier, folders }: { tier: string; folders: Record<string, number | string> }) {
  return (
    <table className="lab-folders" aria-label={tier + " 폴더"}>
      <tbody>
        {Object.entries(folders).map(([name, value]) => (
          <tr key={name}>
            <th scope="row">{name}</th>
            <td>{typeof value === "number" ? bytes(value) : value}</td>
          </tr>
        ))}
      </tbody>
    </table>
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
    <div className="dh-container-wide lab-page">
      <Header
        title="랩 인프라"
        subtitle={`3-Tier 스토리지 · VMware Linked Clone 제어 · ${templates.data ? templates.data.templates.length + "종 " : ""}멀티 OS 이미지 카탈로그 · 로컬 분석 도구 검증`}
      >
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
        <section aria-labelledby="lab-storage-title">
          <h2 id="lab-storage-title" className="lab-section-title">
            3-Tier 스토리지
          </h2>
          <Load resource={storage} />
          {s && (
            <div className="lab-storage-grid">
              <article className="lab-storage-card">
                <div className="between">
                  <h3>Hot</h3>
                  <Badge tone="tag">활성 분석</Badge>
                </div>
                <code className="lab-storage-path">{s.hot.root}</code>
                <div className="lab-capacity">
                  <span>사용량 / 한도</span>
                  <strong>
                    {(s.hot.used_bytes / 2 ** 30).toFixed(1)} GiB{" "}
                    <small>/ {(s.hot.quota_bytes / 2 ** 30).toLocaleString()} GiB</small>
                  </strong>
                </div>
                <Meter current={s.hot.used_bytes} total={s.hot.quota_bytes} />
                <small className="lab-free-space">
                  디스크 여유 <code>{bytes(s.hot.free_bytes)}</code>
                </small>
                <FolderList tier="Hot" folders={s.hot.folders} />
              </article>
              <article className="lab-storage-card">
                <div className="between">
                  <h3>Warm</h3>
                  <Badge tone="tag">로컬 보관</Badge>
                </div>
                <code className="lab-storage-path">{s.warm.root}</code>
                <div className="lab-capacity">
                  <span>디스크 여유</span>
                  <strong>{bytes(s.warm.free_bytes)}</strong>
                </div>
                <FolderList tier="Warm" folders={s.warm.folders} />
              </article>
              <article className="lab-storage-card">
                <div className="between">
                  <h3>Cold</h3>
                  <Badge tone="tag">Google Drive</Badge>
                </div>
                <code className="lab-storage-path">{s.gdrive.account}</code>
                <div className="lab-capacity">
                  <span>루트 ID</span>
                  <code>{s.gdrive.root_folder_id}</code>
                </div>
                <FolderList tier="Cold" folders={s.gdrive.folders} />
              </article>
            </div>
          )}
        </section>
        <Panel
          title="활성 Linked Clone"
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
                        <small className="lab-cell-note mono">{vm.vmx_path}</small>
                      </td>
                      <td>
                        <Badge tone={vm.running ? "good" : "tag"}>
                          {vm.running ? (
                            <CirclePlay aria-hidden="true" size={14} />
                          ) : (
                            <CircleStop aria-hidden="true" size={14} />
                          )}
                          {vm.running ? "Running" : "정지됨"}
                        </Badge>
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
          <div className="lab-command-log padded stack">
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
          action={<span className="counter">{templates.data?.templates.length ?? "—"}</span>}
        >
          <div className="lab-catalog-filters">
            <Tabs variant="pills" options={filters} active={tab} select={setTab} />
          </div>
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
                      <Badge tone="tag">{t.kind}</Badge>
                    </td>
                    <td>
                      <code>{bytes(t.size_bytes)}</code>
                    </td>
                    <td>
                      <code>{t.base_snapshot || "—"}</code>
                    </td>
                    <td>
                      {t.linked_clone_ready ? (
                        <button className="lab-clone" onClick={() => setClone(t)}>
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
        <Panel title="로컬 분석 도구" action={<code className="muted">config/storage.yaml</code>}>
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
                      <td>
                        <Badge tone="tag">{category}</Badge>
                      </td>
                      <td>
                        <strong>{toolNames[t.key] ?? t.key}</strong>
                        {toolNames[t.key] && <small className="lab-cell-note mono">{t.key}</small>}
                      </td>
                      <td>
                        <code>{t.path}</code>
                      </td>
                      <td>
                        <Badge tone={t.exists ? "good" : "warn"}>
                          {t.exists ? (
                            <CircleCheck aria-hidden="true" size={14} />
                          ) : (
                            <CircleAlert aria-hidden="true" size={14} />
                          )}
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
    </div>
  )
}
