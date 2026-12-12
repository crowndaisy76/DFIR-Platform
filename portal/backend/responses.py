"""Public response shapes used by FastAPI for validation and OpenAPI."""
from typing import Any, NotRequired, TypedDict

Row = dict[str, Any]


class Health(TypedDict):
    status: str
    splunk_reachable: bool
    cases_count: int
    hot_used_bytes: int
    hot_quota_bytes: int


class SplunkHealth(TypedDict):
    reachable: bool
    version: str | None
    server_name: str | None
    splunkd_health: str | None
    kvstore: str | None
    web_url: str
    rest_url: str
    error: str | None


class ValueCount(TypedDict):
    value: str
    count: int


class Bucket(TypedDict):
    bucket: str
    count: int


class SearchResult(TypedDict):
    executed_spl: str
    rest_endpoint: str
    execution_ms: int
    total_rows: int
    truncated: bool
    fields: list[str]
    field_summary: dict[str, list[ValueCount]]
    histogram: list[Bucket]
    rows: list[Row]


class IndexEntry(TypedDict):
    name: str
    total_event_count: int
    current_db_size_mb: float
    max_total_data_size_mb: int
    min_time: str | None
    max_time: str | None
    is_case_index: bool


class CreatedIndex(TypedDict):
    name: str
    created: bool
    hec_allowed: bool
    warning: NotRequired[str]


class Indexes(TypedDict):
    indexes: list[IndexEntry]


class SavedRule(TypedDict):
    name: str
    search: str
    description: str
    app: str


class RuleEntry(SavedRule):
    disabled: bool
    is_scheduled: bool


class RuleUpdate(SavedRule):
    created: bool


class Rules(TypedDict):
    rules: list[RuleEntry]


class RuleRun(TypedDict):
    rule_name: str
    executed_spl: str
    hit_count: int
    rows: list[Row]
    execution_ms: int
    truncated: bool


class CaseSummary(TypedDict):
    case_id: str
    title: str
    is_mockup: bool
    based_on_real_world: bool
    public_cves: list[str]
    track: str
    difficulty: str
    status: str
    created_at: str
    delivery_modes: dict[str, bool]
    acquisition_mode: str
    tools_used: list[str]
    mitre_attack: dict[str, list[str]]
    target_oses: list[str]
    checkpoints_total: int
    checkpoints_solved: int
    detection_rules_total: int
    detection_rules_passed: int
    splunk_index: str | None


class Hints(TypedDict):
    cp_id: str
    revealed_hints: list[str]
    hints_total: int


class Cases(TypedDict):
    cases: list[CaseSummary]


class Submission(TypedDict):
    cp_id: str
    correct: bool
    message: str
    solved: bool
    attempts: int


class Checkpoint(TypedDict):
    id: str
    phase: str
    question: str
    recommended_tools: list[str]
    hints_total: int
    revealed_hints: list[str]
    solved: bool
    last_submission: Row | None


class Evaluation(TypedDict):
    rule_id: str
    passed: bool
    tp: int
    fp: int
    fn: int
    red_herring_hits: int
    precision: float
    recall: float
    f1: float
    total_returned_rows: int
    matched_malicious: list[Row]
    matched_false_positives: list[Row]
    missed_malicious_count: int
    executed_spl: str
    execution_ms: int
    feedback: str


class Challenge(TypedDict):
    id: str
    title: str
    splunk_index: str
    mitre_technique: str | None
    objective: str
    baseline_gap: str
    expected_count: int
    max_false_positives: int
    min_recall: float
    starter_hint: str | None
    passed: bool
    last_eval: Evaluation | None


class Note(TypedDict):
    case_id: str
    content: str
    updated_at: str | None


class ReportSummary(TypedDict):
    id: int
    case_id: str
    root_cause: str
    timeline_utc: str
    containment: str
    eradication: str
    recovery_lessons: str
    rubric_feedback: Row
    created_at: str


class Report(ReportSummary):
    iocs: str


class Reports(TypedDict):
    reports: list[Report]


class CaseDetail(TypedDict):
    manifest: Row
    is_mockup: bool
    ticket_markdown: str
    walkthrough: Row | None
    concepts: Row | None
    provenance: Row | None
    checkpoints: list[Checkpoint]
    detection_challenges: list[Challenge]
    remediation_rubric_sections: list[str]
    notes: str
    latest_report: ReportSummary | None


class Templates(TypedDict):
    templates: list[Row]
    counts: dict[str, int]


class Instance(TypedDict):
    name: str
    vmx_path: str
    running: bool
    size_bytes: int
    snapshots: list[str]


class VmList(TypedDict):
    running_vmx: list[str]
    active_instances: list[Instance]


class VmAction(TypedDict):
    instance_name: str
    vmx_path: str
    running: bool
    command_log: list[str]


class MemoryAcquisition(TypedDict):
    instance_name: str
    case_id: str
    filename: str
    size_bytes: int
    md5: str
    sha256: str
    flags: list[str]
    volatility_verified: bool
    command_log: list[str]


class LocalStorage(TypedDict):
    root: str
    free_bytes: int
    folders: dict[str, int]


class HotStorage(LocalStorage):
    used_bytes: int
    quota_bytes: int


class DriveStorage(TypedDict):
    account: str
    root_folder_id: str
    folders: dict[str, str]


class Storage(TypedDict):
    hot: HotStorage
    warm: LocalStorage
    gdrive: DriveStorage


class Tool(TypedDict):
    key: str
    path: str
    exists: bool


class Tools(TypedDict):
    categories: dict[str, list[Tool]]


class AiStatus(TypedDict):
    levels: list[Row]
    probes: list[Row]
    benchmark_slot: Row
