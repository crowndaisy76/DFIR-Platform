import { useState, useSyncExternalStore } from "react"
import { Camera, CopyPlus, Pause, Play, Square, Trash2 } from "lucide-react"
import { api } from "../api/client"
import { useAction, useResource } from "../api/hooks"
import type { CaseVM, Instance, Template, VMOperation } from "../types/api"
import { Badge, Diagnostic, Empty, Load, Modal, utc } from "./UI"

interface Audit {
  name: string
  at: string
  lines: string[]
}
let audit: Audit[] = []
const listeners = new Set<() => void>()
const subscribe = (cb: () => void) => {
  listeners.add(cb)
  return () => {
    listeners.delete(cb)
  }
}
function record(name: string, result: VMOperation) {
  audit = [{ name, at: new Date().toISOString(), lines: result?.command_log ?? [] }, ...audit].slice(0, 100)
  listeners.forEach((cb) => cb())
}
export function CommandLog({ name }: { name?: string }) {
  const all = useSyncExternalStore(subscribe, () => audit)
  const entries = all.filter((item) => !name || name === item.name)
  return (
    <details className="audit-log">
      <summary>실행된 VM 명령 로그 ({entries.length})</summary>
      {entries.length ? (
        entries.map((item, i) => (
          <div key={i}>
            <small>
              <code>
                {utc(item.at)} · {item.name}
              </code>
            </small>
            <pre>{item.lines.join("\n") || "서버가 명령 로그를 제공하지 않았습니다."}</pre>
          </div>
        ))
      ) : (
        <p className="muted">이번 접속에서 실행한 VM 명령이 없습니다.</p>
      )}
    </details>
  )
}
export function CloneDialog({
  template,
  name = "",
  snapshot,
  close,
  refresh,
}: {
  template: Template
  name?: string
  snapshot?: string
  close: () => void
  refresh: () => void
}) {
  const [instance, setInstance] = useState(name)
  const [snap, setSnap] = useState(snapshot ?? template.base_snapshot ?? "")
  const [auto, setAuto] = useState(false)
  const [gui, setGui] = useState(true)
  const action = useAction()
  return (
    <Modal
      title="Linked Clone 생성"
      close={() => {
        if (!action.busy) close()
      }}
    >
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault()
          void action.run(async () => {
            const r = await api.clone({
              template_id: template.id,
              instance_name: instance.trim(),
              snapshot: snap.trim() || null,
              auto_start: auto,
              gui: auto && gui,
            })
            record(r.instance_name, r)
            refresh()
            close()
          })
        }}
      >
        <dl className="details-grid">
          <dt>원본 이미지</dt>
          <dd>
            <code>{template.id}</code>
          </dd>
          <dt>VMX</dt>
          <dd>
            <code>{template.path}</code>
          </dd>
        </dl>
        <label>
          인스턴스 이름
          <input
            required
            className="mono"
            readOnly={!!name}
            value={instance}
            onChange={(e) => setInstance(e.target.value)}
            placeholder="analysis-01"
          />
        </label>
        <label>
          원본 스냅샷
          <input className="mono" value={snap} onChange={(e) => setSnap(e.target.value)} list="snapshots" />
        </label>
        <datalist id="snapshots">
          {template.snapshot_names?.map((s) => (
            <option key={s}>{s}</option>
          ))}
        </datalist>
        <label className="check-row">
          <input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} />
          생성 후 시작
        </label>
        {auto && (
          <label className="check-row">
            <input type="checkbox" checked={gui} onChange={(e) => setGui(e.target.checked)} />
            VMware 화면으로 열기 (GUI)
          </label>
        )}
        <Diagnostic message={action.error} />
        <button className="primary" disabled={action.busy || !instance.trim()}>
          <CopyPlus size={14} aria-hidden="true" />
          {action.busy ? "생성 중…" : "Linked Clone 생성"}
        </button>
      </form>
    </Modal>
  )
}
export function VMButtons({ vm, refresh }: { vm: Instance; refresh: () => void }) {
  const [modal, setModal] = useState<"snapshot" | "destroy" | null>(null)
  const [name, setName] = useState("")
  const action = useAction()
  const execute = (op: () => Promise<VMOperation>) =>
    void action.run(async () => {
      record(vm.name, await op())
      setModal(null)
      refresh()
    })
  return (
    <>
      <div className="actions vm-buttons">
        <button disabled={action.busy || vm.running} onClick={() => execute(() => api.start(vm.name, true))}>
          <Play aria-hidden="true" />
          시작 (GUI)
        </button>
        <button disabled={action.busy || !vm.running} onClick={() => execute(() => api.suspend(vm.name))}>
          <Pause aria-hidden="true" />
          일시중지
        </button>
        <button disabled={action.busy || !vm.running} onClick={() => execute(() => api.stop(vm.name))}>
          <Square aria-hidden="true" />
          종료
        </button>
        <button
          disabled={action.busy}
          onClick={() => {
            setName("")
            setModal("snapshot")
          }}
        >
          <Camera aria-hidden="true" />
          스냅샷
        </button>
        <button className="danger-text" disabled={action.busy} onClick={() => setModal("destroy")}>
          <Trash2 aria-hidden="true" />
          삭제
        </button>
      </div>
      {action.busy && <small role="status">VM 작업을 실행하고 있습니다…</small>}
      {!modal && <Diagnostic message={action.error} />}
      {modal && (
        <Modal
          title={modal === "destroy" ? "인스턴스를 삭제할까요?" : "스냅샷 저장"}
          close={() => {
            if (!action.busy) setModal(null)
          }}
        >
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault()
              if (modal === "destroy") execute(() => api.destroy(vm.name))
              else if (name.trim()) execute(() => api.snapshot(vm.name, name.trim()))
            }}
          >
            <p>
              <strong>{vm.name}</strong>
            </p>
            <code className="code-preview">{vm.vmx_path}</code>
            {modal === "destroy" ? (
              <p>이 Linked Clone과 그 안에 저장한 조사 자료를 삭제합니다. 삭제 후에는 되돌릴 수 없습니다.</p>
            ) : (
              <label>
                스냅샷 이름
                <input required autoFocus value={name} onChange={(e) => setName(e.target.value)} />
              </label>
            )}
            <Diagnostic message={action.error} />
            <div className="actions">
              <button type="button" disabled={action.busy} onClick={() => setModal(null)}>
                취소
              </button>
              <button disabled={action.busy} className={modal === "destroy" ? "danger" : "primary"}>
                {modal === "destroy" ? "인스턴스 삭제" : "스냅샷 저장"}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </>
  )
}
const normalPath = (s: string) => s.replaceAll("/", "\\").toLowerCase()
export function CaseVMControl({ vms }: { vms: CaseVM[] }) {
  const live = useResource(api.vms, 20000)
  const images = useResource(api.templates)
  const [clone, setClone] = useState<CaseVM>()
  return (
    <div className="padded stack">
      <Load resource={live} />
      <Load resource={images} />
      {!vms.length && <Empty>이 사건에 지정한 VM이 없습니다.</Empty>}
      {vms.map((spec) => {
        const template = images.data?.templates.find(
          (t) =>
            t.linked_clone_ready &&
            (t.id === spec.template_id ||
              (!!spec.golden_image?.vmware_vmx &&
                normalPath(t.path) === normalPath(spec.golden_image.vmware_vmx))),
        )
        const vm = live.data?.active_instances.find((v) => v.name.toLowerCase() === spec.name.toLowerCase())
        return (
          <div className="vm-spec stack" key={spec.name}>
            <div className="between">
              <strong className="mono">{spec.name}</strong>
              <Badge tone={vm?.running ? "good" : ""}>
                {live.error || !live.data
                  ? "상태 미확인"
                  : vm?.running
                    ? "Running"
                    : vm
                      ? "정지됨"
                      : "생성 전"}
              </Badge>
            </div>
            <dl className="details-grid compact">
              <dt>OS</dt>
              <dd>{spec.os}</dd>
              <dt>할당 자원</dt>
              <dd>
                <code>
                  {spec.resources.vcpu} vCPU · {spec.resources.ram_mb} MB
                </code>
              </dd>
              <dt>스냅샷</dt>
              <dd>
                <code>{spec.golden_image?.snapshot_name || "—"}</code>
              </dd>
            </dl>
            {vm ? (
              <VMButtons vm={vm} refresh={live.reload} />
            ) : (
              <>
                <button
                  className="primary clone-button"
                  disabled={!template || !live.data || !!live.error}
                  onClick={() => setClone(spec)}
                >
                  <CopyPlus size={14} aria-hidden="true" />
                  인스턴스 생성하기 (Linked Clone)
                </button>
                {images.data && !template && (
                  <small>지정한 원본 VM에 연결되는 복제 가능 템플릿이 없습니다.</small>
                )}
              </>
            )}
            {clone?.name === spec.name && template && (
              <CloneDialog
                template={template}
                name={spec.name}
                snapshot={spec.golden_image?.snapshot_name}
                close={() => setClone(undefined)}
                refresh={live.reload}
              />
            )}
            <CommandLog name={spec.name} />
          </div>
        )
      })}
    </div>
  )
}
