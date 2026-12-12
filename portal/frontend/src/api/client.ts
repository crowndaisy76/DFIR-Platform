import type * as T from "../types/api"

const encode = encodeURIComponent
const casePath = (id: string) => "/cases/" + encode(id)
const vmPath = (name: string) => "/lab/vms/" + encode(name)

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly route: string,
    message: string,
  ) {
    super(message)
  }
}
async function request<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const route = "/api" + path
  let response: Response
  try {
    response = await fetch(route, {
      method,
      headers:
        body === undefined
          ? { Accept: "application/json" }
          : { Accept: "application/json", "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(path.startsWith("/lab/vms/") && method !== "GET" ? 900_000 : 180_000),
      cache: "no-store",
    })
  } catch (error) {
    const timeout = error instanceof Error && error.name === "TimeoutError"
    throw new ApiError(
      0,
      route,
      timeout
        ? "응답 시간이 초과됐습니다. 다시 실행하기 전에 현재 상태를 확인하세요."
        : "API 서버에 연결할 수 없습니다. 로컬 서버(127.0.0.1:8001)를 확인하세요.",
    )
  }
  const raw = await response.text()
  let data
  try {
    data = raw ? JSON.parse(raw) : null
  } catch {
    data = null
  }
  if (!response.ok) {
    const detail = data?.detail ?? data?.error ?? data?.message
    const message =
      typeof detail === "string"
        ? detail
        : detail
          ? JSON.stringify(detail)
          : "API 서버(127.0.0.1:8001)의 응답을 확인하세요."
    throw new ApiError(response.status, route, message)
  }
  if (data === null && response.status !== 204)
    throw new ApiError(response.status, route, "서버에서 JSON 응답을 받지 못했습니다.")
  return data as T
}
function collection<T>(value: T[] | Record<string, T[]>, key: string): T[] {
  const items = Array.isArray(value) ? value : value[key]
  if (!Array.isArray(items)) throw new Error(key + " 목록의 응답 형식을 확인하세요.")
  return items
}
export const api = {
  health: () => request<T.Health>("/health"),
  cases: async () => (await request<{ cases: T.CaseSummary[] }>("/cases")).cases,
  case: (id: string, previewProvenance = false) =>
    request<T.CaseDetail>(casePath(id) + (previewProvenance ? "?preview_provenance=true" : "")),
  hint: (id: string, cp: string) =>
    request<T.Hint>(casePath(id) + "/checkpoints/" + encode(cp) + "/hint", "POST"),
  submit: (id: string, cp: string, answer: string) =>
    request<T.Submission>(casePath(id) + "/checkpoints/" + encode(cp) + "/submit", "POST", { answer }),
  evaluate: (id: string, rule_id: string, spl: string) =>
    request<T.Evaluation>(casePath(id) + "/detection-eval", "POST", {
      rule_id,
      spl,
      earliest: "0",
      latest: "now",
    }),
  notes: (id: string) => request<T.Notes>(casePath(id) + "/notes"),
  saveNotes: (id: string, content: string) => request<T.Notes>(casePath(id) + "/notes", "PUT", { content }),
  reports: async (id: string) =>
    collection(await request<T.Report[] | { reports: T.Report[] }>(casePath(id) + "/reports"), "reports"),
  report: (id: string, body: T.ReportInput) => request<T.Report>(casePath(id) + "/reports", "POST", body),
  splunkHealth: () => request<T.SplunkHealth>("/splunk/health"),
  indexes: async () => (await request<{ indexes: T.SplunkIndex[] }>("/splunk/indexes")).indexes,
  createIndex: (name: string, max_size_mb: number) =>
    request<T.CreatedIndex>("/splunk/indexes", "POST", { name, max_size_mb }),
  search: (body: T.SearchInput) => request<T.SearchResult>("/splunk/search", "POST", body),
  rules: async () => collection(await request<T.Rule[] | { rules: T.Rule[] }>("/splunk/rules"), "rules"),
  runRule: (name: string, earliest = "0", latest = "now", index_override: string | null = null) =>
    request<T.RuleResult>("/splunk/rules/" + encode(name) + "/run", "POST", {
      earliest,
      latest,
      index_override,
    }),
  saveRule: (body: T.RuleInput) => request<T.SavedRule>("/splunk/rules", "POST", body),
  templates: () => request<T.Templates>("/lab/templates"),
  vms: () => request<T.VMs>("/lab/vms"),
  clone: (body: T.CloneInput) => request<T.VMOperation>("/lab/vms/clone", "POST", body),
  start: (name: string, gui = true) => request<T.VMOperation>(vmPath(name) + "/start", "POST", { gui }),
  stop: (name: string) => request<T.VMOperation>(vmPath(name) + "/stop", "POST", { hard: false }),
  suspend: (name: string) => request<T.VMOperation>(vmPath(name) + "/suspend", "POST"),
  snapshot: (instance: string, name: string) =>
    request<T.VMOperation>(vmPath(instance) + "/snapshot", "POST", { name }),
  acquireMemory: (name: string, body: T.MemoryAcquisitionInput) =>
    request<T.MemoryAcquisitionResult>(vmPath(name) + "/acquire-memory", "POST", body),
  destroy: (name: string) => request<T.VMOperation>(vmPath(name), "DELETE"),
  storage: () => request<T.Storage>("/lab/storage"),
  tools: () => request<T.Tools>("/lab/tools"),
  ai: () => request<T.AIStatus>("/ai/status"),
}
