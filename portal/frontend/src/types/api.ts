export type Json = string | number | boolean | null | Json[] | { [key: string]: Json }
export type Row = Record<string, Json>
export interface Health {
  status: string
  splunk_reachable: boolean
  cases_count: number
  hot_used_bytes: number
  hot_quota_bytes: number
}
export interface Modes {
  offline_evidence: boolean
  live_vm_instance: boolean
  live_splunk: boolean
}
export type AcquisitionMode = "pre_acquired" | "live_acquisition" | "hybrid"
export interface LiveAcquisitionGuide {
  working_dir?: string
  collection_tools?: string[]
  recommended_steps?: string[]
  splunk_ingest_hint?: string
}
export interface CaseMetadata {
  case_id: string
  title: string
  track: string
  difficulty: string
  status: string
  created_at: string
  based_on_real_world?: boolean
  public_cves?: string[]
  delivery_modes: Modes
  acquisition_mode?: AcquisitionMode
  tools_used: string[]
  mitre_attack: { tactics: string[]; techniques: string[] }
}
export interface CaseSummary extends CaseMetadata {
  is_mockup: boolean
  based_on_real_world?: boolean
  public_cves?: string[]
  target_oses: string[]
  checkpoints_total: number
  checkpoints_solved: number
  detection_rules_total: number
  detection_rules_passed: number
  splunk_index: string | null
}
export interface Artifact {
  id: string
  filename: string
  type: string
  size_bytes: number
  md5: string
  sha256: string
  storage: { warm_path: string; gdrive_file_id: string }
  recommended_tools?: string[]
}
export interface CaseVM {
  name: string
  os: string
  role: string
  template_id?: string
  golden_image?: { vmware_vmx?: string; snapshot_name?: string; qcow2_path?: string; gdrive_file_id?: string }
  emulator_avd?: string
  resources: { vcpu: number; ram_mb: number }
  access: { protocol: string; credentials_hint?: string }
  active_persistence?: boolean
}
export interface Manifest extends CaseMetadata {
  live_acquisition_guide?: LiveAcquisitionGuide
  evidence_artifacts: Artifact[]
  live_environment?: {
    splunk?: { index: string; time_range_utc: { earliest: string; latest: string }; export_archive?: string }
    vm_instances?: CaseVM[]
  }
}
export interface Hint {
  cp_id: string
  revealed_hints: string[]
  hints_total: number
}
export interface Submission {
  cp_id: string
  correct: boolean
  message: string
  solved: boolean
  attempts: number
}
export interface Checkpoint {
  id: string
  phase: string
  question: string
  recommended_tools: string[]
  hints_total: number
  revealed_hints: string[]
  solved: boolean
  last_submission: { correct?: boolean; answer?: string; message?: string } | null
}
export interface Evaluation {
  rule_id: string
  passed: boolean
  tp: number
  fp: number
  fn: number
  red_herring_hits: number
  precision: number
  recall: number
  f1: number
  total_returned_rows: number
  matched_malicious: Row[]
  matched_false_positives: Row[]
  missed_malicious_count: number
  executed_spl: string
  execution_ms: number
  feedback: string
}
export interface Challenge {
  id: string
  title: string
  splunk_index: string
  mitre_technique: string | null
  objective: string
  baseline_gap: string
  expected_count: number
  max_false_positives: number
  min_recall: number
  starter_hint: string | null
  passed: boolean
  last_eval: Evaluation | null
}
export interface ReportInput {
  root_cause: string
  timeline_utc: string
  iocs: string
  containment: string
  eradication: string
  recovery_lessons: string
}
export interface Report extends ReportInput {
  id: number
  created_at: string
  case_id: string
  rubric_feedback: {
    score_percent: number | null
    sections: Record<string, { covered: number; total: number; complete: boolean; hint: string }>
  }
}
export type ReportSummary = Omit<Report, "iocs"> & { iocs?: string }
export interface WalkthroughTool {
  name: string
  path: string
}
export interface WalkthroughAction {
  heading: string
  body: string
  command?: string
  command_lang?: string
  tip?: string
}
export interface WalkthroughStep {
  step_number: number
  id: string
  short_label: string
  phase_label: string
  title: string
  duration_minutes: number
  goal: string
  tools: WalkthroughTool[]
  actions: WalkthroughAction[]
  what_to_observe: string[]
  checkpoint_ids: string[]
  detection_ids: string[]
  jump_tab?: string
  jump_splunk?: boolean
  why_it_matters: string
}
export interface WalkthroughData {
  case_id: string
  title: string
  subtitle: string
  estimated_minutes: number
  working_dir_hint: string
  evidence_vault_path: string
  steps: WalkthroughStep[]
}
export interface ConceptPoint {
  label: string
  detail: string
}
export interface ConceptTable {
  headers: string[]
  rows: string[][]
}
export interface ConceptBreakdown {
  token: string
  meaning: string
}
export interface ConceptItem {
  id: string
  step_ref?: string
  category: string
  title: string
  summary: string
  why_in_this_case: string
  key_points: ConceptPoint[]
  comparison_table?: ConceptTable
  command_breakdown?: ConceptBreakdown[]
  common_pitfall?: string
  exam_or_field_tip?: string
}
export interface AttackMechanismStep {
  stage: string
  detail: string
}
export interface AttackArtifactMapping {
  layer: string
  location: string
  what_to_look_for: string
}
export interface AttackInterviewQA {
  question: string
  answer: string
}
export interface AttackDefenseNote {
  id: string
  attack_name: string
  cve?: string
  mitre_tactic: string
  mitre_technique: string
  severity?: "Critical" | "High" | "Medium" | "Low" | string
  defender_summary: string
  mechanism_steps: AttackMechanismStep[]
  forensic_artifacts: AttackArtifactMapping[]
  detection_strategy: string[]
  mitigation_actions: string[]
  interview_qa?: AttackInterviewQA[]
}
export interface ConceptsData {
  case_id: string
  title: string
  subtitle: string
  attack_notes?: AttackDefenseNote[]
  concepts: ConceptItem[]
}
export interface ProvenanceCve {
  id: string
  cvss?: string
  affected_software: string
  fixed_version?: string
  cisa_kev?: boolean
  nvd_url?: string
  vendor_advisory_url?: string
  summary: string
}
export interface ProvenanceOfficialTool {
  framework: string
  module_path: string
  title: string
  url: string
  docs_url?: string
  key_options?: string[]
  role_in_case: string
}
export interface ProvenancePrimaryReport {
  publisher: string
  advisory_id: string
  title: string
  published_date: string
  url: string
  table_or_section_ref?: string
  summary: string
  selection_rationale: string
  mitre_techniques_from_report?: string[]
}
export interface ProvenancePoc {
  source: string
  ref_id: string
  title: string
  url: string
  how_used_in_case: string
}
export interface ProvenanceReport {
  publisher: string
  title: string
  url: string
  published_date?: string
  relevant_ttps: string
}
export interface ProvenanceData {
  case_id: string
  locked: boolean
  preview?: boolean
  public_cves: string[]
  counts: { cves: number; pocs: number; reports: number }
  has_primary_report?: boolean
  official_tools_count?: number
  chain_steps_count?: number
  summary?: string
  cves?: ProvenanceCve[]
  official_tool_references?: ProvenanceOfficialTool[]
  primary_incident_report?: ProvenancePrimaryReport
  chain_traceability_table?: ConceptTable
  poc_sources?: ProvenancePoc[]
  threat_reports?: ProvenanceReport[]
  lab_adaptation?: ConceptTable
}
export interface CaseDetail {
  manifest: Manifest
  is_mockup: boolean
  ticket_markdown: string
  walkthrough?: WalkthroughData | null
  concepts?: ConceptsData | null
  provenance?: ProvenanceData | null
  checkpoints: Checkpoint[]
  detection_challenges: Challenge[]
  remediation_rubric_sections: string[]
  notes: string
  latest_report: ReportSummary | null
}
export interface SplunkHealth {
  reachable: boolean
  version: string | null
  server_name: string | null
  splunkd_health: string | null
  kvstore: string | null
  web_url: string
  rest_url: string
  error: string | null
}
export interface SplunkIndex {
  name: string
  total_event_count: number
  current_db_size_mb: number
  max_total_data_size_mb: number
  min_time: string | null
  max_time: string | null
  is_case_index: boolean
}
export interface SearchInput {
  spl: string
  earliest: string
  latest: string
  max_rows: number
}
export interface SearchResult {
  executed_spl: string
  rest_endpoint: string
  execution_ms: number
  total_rows: number
  truncated: boolean
  fields: string[]
  field_summary: Record<string, { value: string; count: number }[]>
  histogram: { bucket: string; count: number }[]
  rows: Row[]
}
export interface RuleInput {
  name: string
  search: string
  description: string
}
export interface Rule extends RuleInput {
  disabled: boolean
  is_scheduled: boolean
  app: string
}
export interface RuleResult {
  rule_name: string
  executed_spl: string
  hit_count: number
  rows: Row[]
  execution_ms: number
  truncated: boolean
}
export interface Template {
  id: string
  os_family: string
  os_version: string
  kind: string
  size_bytes: number
  base_snapshot: string | null
  linked_clone_ready: boolean
  path: string
  snapshot_names?: string[]
}
export interface Templates {
  templates: Template[]
  counts: { windows: number; linux: number; mobile: number; linked_clone_ready: number }
}
export interface Instance {
  name: string
  vmx_path: string
  running: boolean
  size_bytes: number
  snapshots: string[]
}
export interface VMs {
  running_vmx: string[]
  active_instances: Instance[]
}
export interface CloneInput {
  template_id: string
  instance_name: string
  snapshot: string | null
  auto_start: boolean
  gui?: boolean
}
export interface VMOperation {
  instance_name: string
  vmx_path: string
  running: boolean
  command_log: string[]
}
export interface MemoryAcquisitionInput {
  case_id: string
  os_family?: "windows" | "linux"
  verify_vol3?: boolean
}
export interface MemoryAcquisitionResult {
  instance_name: string
  case_id: string
  filename: string
  size_bytes: number
  md5: string
  sha256: string
  flags: string[]
  volatility_verified: boolean
  command_log: string[]
}
export interface Storage {
  hot: {
    root: string
    free_bytes: number
    used_bytes: number
    quota_bytes: number
    folders: Record<string, number>
  }
  warm: { root: string; free_bytes: number; folders: Record<string, number> }
  gdrive: { account: string; root_folder_id: string; folders: Record<string, string> }
}
export interface Tool {
  key: string
  path: string
  exists: boolean
}
export type Tools = { categories: Record<string, Tool[]> }
export interface BenchmarkSlot {
  case_id: string
  status: string
  participants: string[]
  metrics: string[]
}
export interface AIStatus {
  levels: { level: number; title: string; status: string }[]
  probes: { name: string; path: string; ready: boolean }[]
  benchmark_slot: BenchmarkSlot
}
export interface Notes {
  case_id: string
  content: string
  updated_at: string | null
}
export interface CreatedIndex {
  name: string
  created: boolean
  hec_allowed: boolean
  warning?: string
}
export interface SavedRule extends RuleInput {
  app: string
  created: boolean
}
