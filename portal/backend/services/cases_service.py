import json
import stat
from time import perf_counter

from fastapi import HTTPException

from lab.orchestrator.config_loader import ROOT, checked_path, child, read_yaml
from .. import db
from . import grading, splunk_service as splunk
from .spl_guard import scope_search

CASES_DIR = ROOT / "cases"
PRIVATE_KEYS = {"accepted_answers", "reference_spl", "incident_summary", "timeline", "iocs", "red_herrings",
                "expected_malicious_values", "benign_red_herring_values", "remediation_rubric", "socratic_hints"}
METADATA = ("case_id", "title", "track", "difficulty", "status", "created_at", "delivery_modes",
            "tools_used", "mitre_attack")


def public(value):
    if isinstance(value, dict):
        return {k: public(v) for k, v in value.items() if k not in PRIVATE_KEYS}
    if isinstance(value, list):
        return [public(v) for v in value]
    return value


def available(path):
    return (not path.name.startswith(".") and path.name != "_template" and path.is_dir()
            and not path.is_symlink() and not path.is_junction()
            and not getattr(path.stat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_HIDDEN
            and all((path / f).is_file() for f in ("case_manifest.yaml", "ground_truth.json", "ticket.md")))


def case_ids():
    return sorted(p.name for p in CASES_DIR.iterdir() if available(p))


def folder(case_id):
    path = child(CASES_DIR, case_id)
    if not available(path):
        raise HTTPException(404, "사건을 찾을 수 없습니다.")
    return path


def load(case_id):
    path = folder(case_id)
    try:
        manifest = read_yaml(checked_path(path / "case_manifest.yaml"))
        truth = json.loads(checked_path(path / "ground_truth.json").read_text(encoding="utf-8-sig"))
        if manifest["case_id"] != case_id or truth["case_id"] != case_id:
            raise ValueError
    except (KeyError, ValueError, OSError, RuntimeError) as exc:
        # YAML/JSON errors can include source lines from the private document.
        raise HTTPException(500, "사건 자료의 형식과 사건 번호를 확인하세요.") from exc
    return manifest, truth


def item(items, item_id):
    for value in items:
        if value["id"] == item_id:
            return value
    raise HTTPException(404, "사건에서 요청한 항목을 찾을 수 없습니다.")


def _acquisition_mode(manifest: dict) -> str:
    explicit = manifest.get("acquisition_mode")
    if explicit:
        return explicit
    modes = manifest.get("delivery_modes") or {}
    offline = bool(modes.get("offline_evidence"))
    live_vm = bool(modes.get("live_vm_instance"))
    if offline and live_vm:
        return "hybrid"
    if live_vm and not offline:
        return "live_acquisition"
    return "pre_acquired"


def list_cases():
    cases = []
    with db.connection() as conn:
        for case_id in case_ids():
            manifest, truth = load(case_id)
            environment = manifest.get("live_environment", {})
            solved = {r[0] for r in conn.execute("SELECT cp_id FROM checkpoint_progress WHERE case_id=? AND solved",
                                                  (case_id,))}
            passed = {r[0] for r in conn.execute("SELECT DISTINCT rule_id FROM detection_evals WHERE case_id=? AND passed",
                                                  (case_id,))}
            checkpoints, rules = truth["checkpoints"], truth.get("detection_rules", [])
            cases.append(dict(**{k: manifest[k] for k in METADATA},
                              acquisition_mode=_acquisition_mode(manifest),
                              is_mockup=manifest["title"].startswith("[MOCKUP]"),
                              based_on_real_world=bool(manifest.get("based_on_real_world", False)),
                              public_cves=list(manifest.get("public_cves", [])),
                              target_oses=sorted({vm["os"] for vm in environment.get("vm_instances", [])}),
                              checkpoints_total=len(checkpoints), checkpoints_solved=sum(c["id"] in solved for c in checkpoints),
                              detection_rules_total=len(rules), detection_rules_passed=sum(r["id"] in passed for r in rules),
                              splunk_index=environment.get("splunk", {}).get("index")))
    return {"cases": public(cases)}


def report_view(row):
    value = dict(row)
    value["rubric_feedback"] = json.loads(value.pop("rubric_score_json"))
    return value


def _build_provenance(case_id: str, manifest: dict, case_dir, *, unlocked: bool, preview: bool):
    prov_path = case_dir / "provenance.json"
    if not prov_path.is_file():
        return None
    raw = json.loads(checked_path(prov_path).read_text(encoding="utf-8-sig"))
    primary_report = raw.get("primary_incident_report")
    official_tools = raw.get("official_tool_references") or []
    chain_rows = (raw.get("chain_traceability_table") or {}).get("rows") or []
    counts = dict(
        cves=len(raw.get("cves", [])),
        pocs=len(raw.get("poc_sources", [])) + len(official_tools),
        reports=len(raw.get("threat_reports", [])) + (1 if primary_report else 0),
    )
    public_cves = list(raw.get("public_cves") or manifest.get("public_cves") or [])
    meta_summary = dict(
        has_primary_report=bool(primary_report),
        official_tools_count=len(official_tools),
        chain_steps_count=len(chain_rows),
    )
    if not unlocked:
        return dict(
            case_id=case_id,
            locked=True,
            preview=False,
            public_cves=public_cves,
            counts=counts,
            **meta_summary,
        )
    return {
        **raw,
        "case_id": case_id,
        "locked": False,
        "preview": preview,
        "public_cves": public_cves,
        "counts": counts,
        **meta_summary,
    }


def get_case_detail(case_id: str, preview_provenance: bool = False):
    manifest, truth = load(case_id)
    with db.connection() as conn:
        progress = {row["cp_id"]: row for row in conn.execute("SELECT * FROM checkpoint_progress WHERE case_id=?",
                                                               (case_id,))}
        checkpoints = []
        for cp in truth["checkpoints"]:
            p = progress.get(cp["id"])
            hints = cp.get("socratic_hints", [])
            checkpoints.append(dict(**{k: cp[k] for k in ("id", "phase", "question", "recommended_tools")},
                                    hints_total=len(hints), revealed_hints=hints[:p["revealed_hints_count"] if p else 0],
                                    solved=bool(p and p["solved"]), last_submission=json.loads(p["last_submission"])
                                    if p and p["last_submission"] else None))
        challenges = []
        for rule in truth.get("detection_rules", []):
            params = (case_id, rule["id"])
            last = conn.execute("SELECT result_json FROM detection_evals WHERE case_id=? AND rule_id=? ORDER BY id DESC LIMIT 1",
                                params).fetchone()
            passed = conn.execute("SELECT 1 FROM detection_evals WHERE case_id=? AND rule_id=? AND passed LIMIT 1",
                                  params).fetchone()
            keys = ("id", "title", "splunk_index", "objective", "baseline_gap", "mitre_technique",
                    "max_false_positives", "starter_hint")
            challenges.append(dict(**{k: rule.get(k) for k in keys}, expected_count=len(set(rule["expected_malicious_values"])),
                                   min_recall=rule.get("min_recall", 1.0), passed=bool(passed),
                                   last_eval=json.loads(last[0]) if last else None))
        note = conn.execute("SELECT content FROM case_notes WHERE case_id=?", (case_id,)).fetchone()
        last = conn.execute("SELECT * FROM ir_reports WHERE case_id=? ORDER BY id DESC LIMIT 1", (case_id,)).fetchone()
    case_dir = folder(case_id)
    ticket = checked_path(case_dir / "ticket.md").read_text(encoding="utf-8-sig")
    walkthrough = None
    wt_path = case_dir / "walkthrough.json"
    if wt_path.is_file():
        walkthrough = json.loads(checked_path(wt_path).read_text(encoding="utf-8-sig"))
    concepts = None
    concepts_path = case_dir / "concepts.json"
    if concepts_path.is_file():
        concepts = json.loads(checked_path(concepts_path).read_text(encoding="utf-8-sig"))
    case_solved = (
        (len(checkpoints) + len(challenges) > 0)
        and all(cp["solved"] for cp in checkpoints)
        and all(ch["passed"] for ch in challenges)
    )
    provenance = _build_provenance(
        case_id,
        manifest,
        case_dir,
        unlocked=case_solved or preview_provenance,
        preview=(not case_solved and preview_provenance),
    )
    resolved_manifest = {**manifest, "acquisition_mode": _acquisition_mode(manifest)}
    return public(dict(manifest=resolved_manifest, is_mockup=manifest["title"].startswith("[MOCKUP]"), ticket_markdown=ticket,
                       walkthrough=walkthrough, concepts=concepts, provenance=provenance, checkpoints=checkpoints,
                       detection_challenges=challenges,
                       notes=note[0] if note else "",
                       remediation_rubric_sections=[k for k in grading.REPORT_SECTIONS if k in truth["remediation_rubric"]],
                       latest_report=report_view(last) if last else None))


def reveal_hint(case_id: str, cp_id: str):
    cp = item(load(case_id)[1]["checkpoints"], cp_id)
    hints = cp.get("socratic_hints", [])
    with db.connection(write=True) as conn:
        count = conn.execute("""
            INSERT INTO checkpoint_progress(case_id,cp_id,revealed_hints_count,updated_at) VALUES (?,?,?,?)
            ON CONFLICT(case_id,cp_id) DO UPDATE SET revealed_hints_count=min(revealed_hints_count+1,?),
                updated_at=excluded.updated_at RETURNING revealed_hints_count
        """, (case_id, cp_id, min(1, len(hints)), db.now(), len(hints))).fetchone()[0]
    return dict(cp_id=cp_id, revealed_hints=hints[:count], hints_total=len(hints))


def submit(case_id, cp_id, answer):
    cp = item(load(case_id)[1]["checkpoints"], cp_id)
    correct = grading.matches(cp, answer)
    message = "근거와 일치합니다." if correct else "증거의 값과 입력 형식을 다시 확인해 보세요."
    last = json.dumps(dict(answer=answer, correct=correct, message=message), ensure_ascii=False)
    with db.connection(write=True) as conn:
        row = conn.execute("""
            INSERT INTO checkpoint_progress(case_id,cp_id,solved,attempts,last_submission,updated_at)
            VALUES (?,?,?,1,?,?) ON CONFLICT(case_id,cp_id) DO UPDATE SET solved=max(solved,excluded.solved),
                attempts=attempts+1,last_submission=excluded.last_submission,updated_at=excluded.updated_at
            RETURNING solved,attempts
        """, (case_id, cp_id, correct, last, db.now())).fetchone()
    return dict(cp_id=cp_id, correct=correct, message=message, solved=bool(row["solved"]), attempts=row["attempts"])


def evaluate_detection_rule(case_id, rule_id, spl, earliest="0", latest="now"):
    rule = item(load(case_id)[1].get("detection_rules", []), rule_id)
    index = rule["splunk_index"]
    splunk.check_index(index)
    executed = scope_search(spl, index)
    start = perf_counter()
    with splunk.search_rows(executed, earliest, latest) as rows:
        result = grading.grade_rows(rule, rows)
    result.update(executed_spl=executed, execution_ms=splunk.elapsed(start))
    with db.connection(write=True) as conn:
        conn.execute("""
            INSERT INTO detection_evals(case_id,rule_id,spl,passed,tp,fp,fn,precision,recall,f1,
                red_herring_hits,execution_ms,created_at,result_json)
            VALUES (:case_id,:rule_id,:spl,:passed,:tp,:fp,:fn,:precision,:recall,:f1,
                :red_herring_hits,:execution_ms,:created_at,:result_json)
        """, dict(**result, case_id=case_id, spl=spl, created_at=db.now(), result_json=json.dumps(result, ensure_ascii=False)))
    return result


def notes(case_id, content=None):
    folder(case_id)
    with db.connection(write=content is not None) as conn:
        if content is not None:
            conn.execute("""INSERT INTO case_notes VALUES (?,?,?) ON CONFLICT(case_id) DO UPDATE SET
                            content=excluded.content,updated_at=excluded.updated_at""", (case_id, content, db.now()))
        row = conn.execute("SELECT * FROM case_notes WHERE case_id=?", (case_id,)).fetchone()
    return dict(row) if row else dict(case_id=case_id, content="", updated_at=None)


def reports(case_id: str):
    folder(case_id)
    with db.connection() as conn:
        rows = conn.execute("SELECT * FROM ir_reports WHERE case_id=? ORDER BY id DESC", (case_id,))
        return {"reports": [report_view(row) for row in rows]}


def save_report(case_id, report):
    rubric = load(case_id)[1]["remediation_rubric"]
    feedback = grading.rubric_feedback(rubric, report)
    with db.connection(write=True) as conn:
        row = conn.execute("""
            INSERT INTO ir_reports(case_id,root_cause,timeline_utc,iocs,containment,eradication,recovery_lessons,
                rubric_score_json,created_at)
            VALUES (:case_id,:root_cause,:timeline_utc,:iocs,:containment,:eradication,:recovery_lessons,
                :score,:created_at) RETURNING *
        """, dict(**report, case_id=case_id, score=json.dumps(feedback, ensure_ascii=False), created_at=db.now())).fetchone()
    return report_view(row)
