"""Portal contract, grading, storage isolation, and live read-only Splunk tests."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import httpx
import pytest
import requests
import yaml
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lab.orchestrator.config_loader import Config, PlatformError
from portal.backend import db, main
from portal.backend.services import cases_service as cases, lab_service as lab, splunk_service as splunk
from portal.backend.services.spl_guard import scope_search, validate_readonly_spl

CASE = "/api/cases/TEST-01"
DETECT = CASE + "/detection-eval"


@pytest.fixture
def client(tmp_path, monkeypatch):
    root = tmp_path / "cases"
    path = root / "TEST-01"
    path.mkdir(parents=True)
    for ignored in ("_template", ".hidden"):
        directory = root / ignored
        directory.mkdir()
        for name in ("ticket.md", "case_manifest.yaml", "ground_truth.json"):
            (directory / name).touch()
    manifest = dict(case_id="TEST-01", title="[MOCKUP] 연습", track="enterprise-ir", difficulty="beginner",
                    status="ready", created_at="2026-12-06", tools_used=["Splunk"],
                    delivery_modes=dict(live_splunk=True, live_vm_instance=False, offline_evidence=True),
                    mitre_attack=dict(tactics=[], techniques=[]), live_environment=dict(splunk=dict(index="case_test")),
                    evidence_artifacts=[])
    (path / "case_manifest.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    truth = dict(case_id="TEST-01", incident_summary={"root_cause": "SECRET-CAUSE"}, timeline=["SECRET-TIME"],
                 iocs=["SECRET-IOC"], red_herrings=["SECRET-DECOY"], checkpoints=[],
                 remediation_rubric=dict(containment_must_include=["isolate workstation"],
                                         eradication_must_include=["remove task"], recovery_and_lessons=["restore backup"]),
                 detection_rules=[dict(id="D", title="탐지", objective="기록 찾기", baseline_gap="기존 조건 점검",
                     splunk_index="case_test", match_field="event_uid", expected_malicious_values=["M-1", "M-2"],
                     benign_red_herring_values=["B-1"], max_false_positives=0, reference_spl="SECRET-SPL")])
    for cp, kind, expected in [("A", "exact", "Exact"), ("B", "case_insensitive", "CASE"),
                               ("C", "regex", r"UID-\d{2}"), ("N", "numeric_tolerance", "42")]:
        truth["checkpoints"].append(dict(id=cp, phase="triage_siem", question=cp, recommended_tools=["Splunk"],
                                         match_type=kind, accepted_answers=[expected], numeric_tolerance=0.25,
                                         socratic_hints=["first hint", "second hint"], reference_spl="SECRET-SPL"))
    (path / "ground_truth.json").write_text(json.dumps(truth), encoding="utf-8")
    (path / "ticket.md").write_text("# 사건 접수", encoding="utf-8")
    monkeypatch.setattr(cases, "CASES_DIR", root)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "isolated.db")
    with TestClient(main.app, base_url="http://127.0.0.1:8001") as test_client:
        yield test_client


def ok(response):
    assert response.status_code == 200, response.text
    return response.json()


def fake_rows(monkeypatch, rows):
    @contextmanager
    def stream(executed_spl, earliest, latest):
        yield iter(rows)
    monkeypatch.setattr(splunk, "search_rows", stream)


def test_discovery_health_privacy(client, monkeypatch):
    monkeypatch.setattr(splunk, "get_health", lambda: {"reachable": False})
    health = ok(client.get("/api/health"))
    assert health["status"] == "ok" and not health["splunk_reachable"] and health["cases_count"] == 1
    case, = ok(client.get("/api/cases"))["cases"]
    assert (case["case_id"], case["checkpoints_total"], case["detection_rules_total"]) == ("TEST-01", 4, 1)
    detail = ok(client.get(CASE))
    assert detail["is_mockup"] and detail["ticket_markdown"] == "# 사건 접수"
    assert detail["walkthrough"] is None
    assert detail["concepts"] is None
    assert detail["detection_challenges"][0]["expected_count"] == 2
    raw = json.dumps(detail)
    for key in cases.PRIVATE_KEYS:
        assert json.dumps(key) + ":" not in raw
    for secret in ("M-1", "B-1", "SECRET-", "second hint", "isolate workstation"):
        assert secret not in raw
    assert client.get("/api/cases/_template").status_code == 404
    assert client.get(CASE + "/ground_truth.json").status_code == 404
    with db.connection() as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


@pytest.mark.parametrize(("cp", "bad", "good"), [
    ("A", "exact", "Exact"), ("B", "other", "case"), ("C", "UID-001", "UID-01"),
    ("N", "nan", "42.25"), ("N", "42.251", "41.75")])
def test_checkpoint_modes_persist(client, cp, bad, good):
    path = f"{CASE}/checkpoints/{cp}/submit"
    assert ok(client.post(path, json=dict(answer=bad)))["correct"] is False
    assert ok(client.post(path, json=dict(answer=good)))["correct"] is True
    last = ok(client.post(path, json=dict(answer=bad)))
    assert last["solved"] and not last["correct"] and last["attempts"] == 3
    assert ok(client.get("/api/cases"))["cases"][0]["checkpoints_solved"] == 1
    record = next(c for c in ok(client.get(CASE))["checkpoints"] if c["id"] == cp)
    assert record["last_submission"]["answer"] == bad


def test_progressive_hints_concurrent_attempts(client):
    base = CASE + "/checkpoints/A"
    assert ok(client.post(base + "/hint"))["revealed_hints"] == ["first hint"]
    assert ok(client.get(CASE))["checkpoints"][0]["revealed_hints"] == ["first hint"]
    for _ in range(2):
        assert ok(client.post(base + "/hint"))["revealed_hints"] == ["first hint", "second hint"]
    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(lambda i: ok(client.post(base + "/submit", json=dict(answer=str(i)))), range(10)))
    assert sorted(r["attempts"] for r in results) == list(range(1, 11))


@pytest.mark.parametrize("spl", [
    "", "search", "delete", "index=x | DeLeTe", "| outputlookup a", "| outputcsv a", "| collect index=x", "| sendemail x",
    "| script x", "| run x", "| tscollect", "| mcollect", "| sendalert a", "| rest /services/server/info method=POST",
    "| rest /services/authentication/users", "| map search=x", "index=x [search index=y]", "index=x | custom_script",
    "index=x |", 'index=x "unfinished', "index=x " + chr(96) + "macro" + chr(96)])
def test_readonly_guard_denies(spl):
    with pytest.raises(PlatformError):
        validate_readonly_spl(spl)


@pytest.mark.parametrize("spl", ["index=x | stats count by host", 'index=x | regex _raw="(a|b)[0-9]+"',
                                 '| makeresults | eval msg="| delete"', "| rest /services/server/info method=GET"])
def test_readonly_guard_allows(spl):
    assert validate_readonly_spl(spl) == (spl if spl.startswith("|") else "search " + spl)


@pytest.mark.parametrize("spl", ["host=work", "index=case_test OR index=other", "index=*",
                                 'host="index=case_test"', "index=case_test ) OR (host=x",
                                 "| tstats count WHERE index=case_test", "index=case_test | append [search index=a]"])
def test_scope_rejected_before_search(client, spl, monkeypatch):
    monkeypatch.setattr(splunk, "client", lambda: pytest.fail("Unexpected Splunk access"))
    assert client.post(DETECT, json=dict(rule_id="D", spl=spl)).status_code == 400


def test_scope_contains_entire_or_and_preserves_literals():
    scoped = scope_search('index=case_test OR host=x | table host', "case_test")
    assert scoped == 'search index="case_test" (index=case_test OR host=x) | table host'
    override = scope_search('(index=windows OR index=linux) term="index=windows"', "case_test", override=True)
    assert 'term="index=windows"' in override and "index=linux" not in override


@pytest.mark.parametrize(("rows", "counts", "passed"), [
    ([{"event_uid": "M-1"}, {"_raw": '{"event_uid":"M-2"}'}, {"events": ["M-1", "M-2"]}], (2, 0, 0, 0), True),
    ([{"event_uid": "M-1"}, {"cmd": "flag_M-2_active"}, {"_raw": "B-1"}] + [{"host": "normal"}] * 4,
     (2, 5, 0, 1), False),
    ([{"event_uid": "M-1"}], (1, 0, 1, 0), False),
    ([{"count": "8"}], (0, 1, 2, 0), False),
    ([], (0, 0, 2, 0), False),
    ([{"event_uid": "M-10"}, {"event_uid": "M-2"}], (1, 1, 1, 0), False),
    ([{"event_uid": "M-1"}, {"event_uid": "M-2"}] + [{"host": "normal"}] * 205, (2, 205, 0, 0), False)])
def test_detection_grading(client, monkeypatch, rows, counts, passed):
    fake_rows(monkeypatch, rows)
    result = ok(client.post(DETECT, json=dict(rule_id="D", spl="index=case_test")))
    assert tuple(result[k] for k in ("tp", "fp", "fn", "red_herring_hits")) == counts
    assert result["passed"] == passed and result["total_returned_rows"] == len(rows)
    tp, fp, fn, _ = counts
    assert result["precision"] == pytest.approx(tp / (tp + fp) if tp + fp else 0)
    assert result["recall"] == pytest.approx(tp / 2)
    assert result["f1"] == pytest.approx(2 * tp / (2 * tp + fp + fn))
    assert result["missed_malicious_count"] == fn
    if rows == [{"event_uid": "M-1"}]:
        assert "M-2" not in json.dumps(result)
    if rows == [{"count": "8"}]:
        assert "event_uid" in result["feedback"]
    assert ok(client.get(CASE))["detection_challenges"][0]["last_eval"] == result
    assert ok(client.get("/api/cases"))["cases"][0]["detection_rules_passed"] == int(passed)


def test_notes_reports_roundtrip_and_case_isolation(client):
    assert ok(client.get(CASE + "/notes"))["content"] == ""
    for note in ["첫 메모", "다음 메모", ""]:
        ok(client.put(CASE + "/notes", json=dict(content=note)))
        assert ok(client.get(CASE + "/notes"))["content"] == note
    report = dict(root_cause="reviewed", timeline_utc="now", iocs="analyst note", containment="isolate workstation",
                  eradication="pending", recovery_lessons="restore backup")
    first = ok(client.post(CASE + "/reports", json=report))
    assert first["rubric_feedback"]["score_percent"] == 67 and first["created_at"].endswith("Z")
    assert "remove task" not in json.dumps(first)
    second = ok(client.post(CASE + "/reports", json={**report, "eradication": "remove task"}))
    assert second["rubric_feedback"]["score_percent"] == 100
    assert ok(client.get(CASE + "/reports"))["reports"] == [second, first]
    detail = ok(client.get(CASE))
    assert detail["latest_report"]["id"] == second["id"] and "iocs" not in detail["latest_report"]
    assert client.get("/api/cases/unknown/notes").status_code == 404


def test_provenance_lock_preview_and_unlock(client, monkeypatch):
    case_dir = cases.CASES_DIR / "TEST-01"
    manifest_path = case_dir / "case_manifest.yaml"
    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    manifest["based_on_real_world"] = True
    manifest["public_cves"] = ["CVE-2021-42013"]
    manifest_path.write_text(yaml.safe_dump(manifest, allow_unicode=True), encoding="utf-8")
    (case_dir / "provenance.json").write_text(json.dumps({
        "case_id": "TEST-01",
        "public_cves": ["CVE-2021-42013"],
        "summary": "Real-world provenance summary",
        "cves": [{"id": "CVE-2021-42013", "affected_software": "Apache 2.4.50", "summary": "Path flaw"}],
        "poc_sources": [{"source": "Exploit-DB", "ref_id": "EDB-50406", "title": "Apache PoC",
                         "url": "https://www.exploit-db.com/exploits/50406", "how_used_in_case": "Initial Access"}],
        "threat_reports": [{"publisher": "CISA", "title": "KEV", "url": "https://www.cisa.gov/",
                            "relevant_ttps": "Active exploitation"}],
    }), encoding="utf-8")

    # Summary exposes based_on_real_world and public_cves without leaking PoC details.
    summary = ok(client.get("/api/cases"))["cases"][0]
    assert summary["based_on_real_world"] is True
    assert summary["public_cves"] == ["CVE-2021-42013"]

    # Before solving, provenance is locked on the server and omits PoC / report details.
    locked = ok(client.get(CASE))["provenance"]
    assert locked["locked"] is True and locked["public_cves"] == ["CVE-2021-42013"]
    assert locked["counts"] == {"cves": 1, "pocs": 1, "reports": 1}
    assert "poc_sources" not in locked and "threat_reports" not in locked

    # Explicit preview flag unlocks with preview=True.
    preview = ok(client.get(CASE + "?preview_provenance=true"))["provenance"]
    assert preview["locked"] is False and preview["preview"] is True
    assert preview["poc_sources"][0]["ref_id"] == "EDB-50406"

    # Solving all checkpoints and detection rules automatically unlocks provenance.
    ok(client.post(CASE + "/checkpoints/A/submit", json=dict(answer="Exact")))
    ok(client.post(CASE + "/checkpoints/B/submit", json=dict(answer="case")))
    ok(client.post(CASE + "/checkpoints/C/submit", json=dict(answer="UID-01")))
    ok(client.post(CASE + "/checkpoints/N/submit", json=dict(answer="42")))
    fake_rows(monkeypatch, [{"event_uid": "M-1"}, {"event_uid": "M-2"}])
    ok(client.post(DETECT, json=dict(rule_id="D", spl="index=case_test")))
    unlocked = ok(client.get(CASE))["provenance"]
    assert unlocked["locked"] is False and unlocked["preview"] is False
    assert unlocked["poc_sources"][0]["ref_id"] == "EDB-50406"
    assert unlocked["threat_reports"][0]["publisher"] == "CISA"


def test_provenance_single_primary_report_locking(client):
    case_dir = cases.CASES_DIR / "TEST-01"
    (case_dir / "provenance.json").write_text(json.dumps({
        "schema_version": 1,
        "case_id": "TEST-01",
        "public_cves": ["CVE-2021-44228"],
        "summary": "Single authoritative report provenance test summary.",
        "cves": [{"id": "CVE-2021-44228", "affected_software": "Apache Log4j 2.14.1", "summary": "JNDI lookup flaw"}],
        "official_tool_references": [{
            "framework": "Metasploit Framework",
            "module_path": "modules/exploits/multi/http/log4shell_header_injection.rb",
            "title": "Log4Shell HTTP Header Injection",
            "url": "https://github.com/rapid7/metasploit-framework",
            "role_in_case": "Initial access reference",
        }],
        "primary_incident_report": {
            "publisher": "CISA & FBI",
            "advisory_id": "AA22-320A",
            "title": "Joint Cybersecurity Advisory AA22-320A",
            "published_date": "2022-11-16",
            "url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-320a",
            "summary": "Single report anchoring post-exploitation.",
            "selection_rationale": "Matches Windows target and CVE-2021-44228.",
        },
        "chain_traceability_table": {
            "headers": ["Act", "Report Ref", "Artifact"],
            "rows": [["Act 1", "T1190", "PCAP"]],
        },
    }), encoding="utf-8")
    locked = ok(client.get(CASE))["provenance"]
    assert locked["locked"] is True
    assert locked["has_primary_report"] is True
    assert locked["official_tools_count"] == 1
    assert locked["chain_steps_count"] == 1
    assert "primary_incident_report" not in locked
    assert "official_tool_references" not in locked
    assert "chain_traceability_table" not in locked

    preview = ok(client.get(CASE + "?preview_provenance=true"))["provenance"]
    assert preview["locked"] is False and preview["preview"] is True
    assert preview["primary_incident_report"]["advisory_id"] == "AA22-320A"
    assert preview["official_tool_references"][0]["framework"] == "Metasploit Framework"
    assert len(preview["chain_traceability_table"]["rows"]) == 1


@pytest.mark.parametrize(("span", "bucket"), [(65, "00:01"), (3910, "01:05"), (90200, "01:00")])
def test_search_histogram_summary_truncation(client, monkeypatch, span, bucket):
    fake_rows(monkeypatch, [{"_raw": "evt", "_time": span, "host": "A", "User": ["abc", "def"]},
                            {"_time": "1970-01-01T01:00:00+01:00", "host": "A"}, {"host": "extra"}])
    result = ok(client.post("/api/splunk/search", json=dict(spl="index=a", max_rows=2)))
    assert result["truncated"] and result["total_rows"] == 2
    assert result["fields"] == ["_time", "host", "User", "_raw"]
    assert result["field_summary"]["host"] == [dict(value="A", count=2)]
    assert set(result["field_summary"]) == {"host", "User"}
    assert result["histogram"][0] == dict(bucket="1970-01-01T00:00:00Z", count=1)
    assert result["histogram"][1]["bucket"][11:16] == bucket


def test_offline_splunk_error_contract(client, monkeypatch):
    def refused(*args, **kwargs):
        raise httpx.ConnectError("offline")
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", refused)
    status = ok(client.get("/api/splunk/health"))
    assert not status["reachable"] and status["error"]
    monkeypatch.setattr(splunk.Splunk, "management", Mock(side_effect=requests.ConnectionError("offline")))
    response = client.get("/api/splunk/indexes")
    assert response.status_code == 502 and set(response.json()) == {"detail"}


def test_index_create_and_hec_permissions(client, monkeypatch):
    request = Mock(side_effect=[{}, {"entry": [{"content": {"indexes": ["windows", "linux"]}}]}, {}])
    monkeypatch.setattr(splunk, "management", request)
    assert client.post("/api/splunk/indexes", json=dict(name="a/b")).status_code == 400
    assert ok(client.post("/api/splunk/indexes", json=dict(name="new_index")))["hec_allowed"]
    create, read, write = request.call_args_list
    assert create.args[1:] == ("POST", splunk.INDEXES)
    assert create.kwargs["data"] == {"name": "new_index", "maxTotalDataSizeMB": 2048}
    assert read.args[1:] == ("GET", splunk.HEC_INPUT)
    assert write.kwargs["data"]["indexes"] == "windows,linux,new_index"
    request.side_effect = [{}, splunk.SplunkUnavailable("offline")]
    partial = ok(client.post("/api/splunk/indexes", json=dict(name="new_index")))
    assert partial["created"] and not partial["hec_allowed"] and partial["warning"]


def test_rule_create_update_and_run(client, monkeypatch):
    entry = dict(name="my rule", acl={"app": "dfir_base"}, content=dict(search="index=windows"))
    rest = Mock(side_effect=[{"entry": []}, {}, {"entry": [entry]}, {}, {"entry": [entry]}])
    monkeypatch.setattr(splunk, "management", rest)
    path = "/api/splunk/rules"
    body = dict(name="my rule", search="search index=windows")
    assert client.post(path, json={**body, "search": "index=x | collect"}).status_code == 400
    assert ok(client.post(path, json=body))["created"]
    assert not ok(client.post(path, json=body))["created"]
    assert rest.call_args_list[1].kwargs["data"]["search"] == "index=windows"
    assert rest.call_args_list[3].args[2] == splunk.RULES + "/my%20rule"
    fake_rows(monkeypatch, [{"host": "A"}] * 210)
    result = ok(client.post(path + "/my%20rule/run", json={"index_override": "case_test"}))
    assert result["hit_count"] == 210 and len(result["rows"]) == 200
    assert "index=windows" not in result["executed_spl"]


def test_catalog_storage_tools_ai(client, monkeypatch):
    monkeypatch.setattr(splunk, "get_health", lambda: dict(reachable=False, rest_url="https://localhost:8089"))
    catalog = ok(client.get("/api/lab/templates"))
    assert catalog["templates"] and catalog["counts"]["linked_clone_ready"] == sum(
        e["linked_clone_ready"] for e in catalog["templates"])
    storage = ok(client.get("/api/lab/storage"))
    assert storage["hot"]["used_bytes"] == sum(storage["hot"]["folders"].values())
    assert storage["hot"]["quota_bytes"] == Config().quota_bytes and storage["warm"]["free_bytes"] > 0
    assert storage["gdrive"]["folders"]
    tools = ok(client.get("/api/lab/tools"))["categories"]
    assert {"vmware", "mobile", "forensics", "wsl", "reversing"} <= tools.keys()
    assert all(isinstance(row["exists"], bool) for tools_in_group in tools.values() for row in tools_in_group)
    ai = ok(client.get("/api/ai/status"))
    assert len(ai["levels"]) == 4 and ai["benchmark_slot"]["case_id"] == "TEST-01"
    assert {p["name"] for p in ai["probes"]} == {"KAPE", "Volatility 3", "tshark", "vmrun", "Splunk REST"}


def test_vm_lifecycle_guard_and_logs(client, tmp_path, monkeypatch):
    cfg = Config()
    hot = tmp_path / "hot"
    for key in ("root", "active_vms"):
        folder = hot if key == "root" else hot / key
        folder.mkdir()
        cfg.storage["hot"][key] = str(folder)
    source = tmp_path / "base.vmx"
    source.touch()
    monkeypatch.setattr(cfg, "catalog", lambda: {"base": dict(kind="vmware_vm", path=str(source),
                          linked_clone_ready=True, base_snapshot="clean")})
    monkeypatch.setattr(lab, "Config", lambda: cfg)
    running = set()
    snaps = ["clean"]

    def simulate(argv, **kwargs):
        args = list(map(str, argv))
        sys.audit("subprocess.Popen", None, subprocess.list2cmdline(args), None, None)
        verb = args[3]
        if verb == "list":
            return "\n".join([f"Total running VMs: {len(running)}", *running])
        if verb == "listSnapshots":
            return "\n".join([f"Total snapshots: {len(snaps)}", *snaps])
        if verb == "clone":
            Path(args[5]).touch()
        elif verb == "start":
            running.add(args[4])
        elif verb == "snapshot":
            snaps.append(args[5])
        elif verb in ("stop", "suspend"):
            running.discard(args[4])
        return ""

    monkeypatch.setattr(lab.vm, "run", simulate)
    path = "/api/lab/vms"
    assert client.post(path + "/clone", json={"template_id": str(source), "instance_name": "test"}).status_code == 400
    clone = ok(client.post(path + "/clone", json=dict(template_id="base", instance_name="test", auto_start=True)))
    assert clone["running"] and any(' -T ws clone ' in line for line in clone["command_log"])
    assert ok(client.get(path))["active_instances"][0]["running"]
    for action, body in [("snapshot", {"name": "frozen"}), ("stop", {}), ("start", {}), ("suspend", None)]:
        result = ok(client.post(path + "/test/" + action, json=body))
        assert any(f" -T ws {action} " in line for line in result["command_log"])
    # GUI launch must be blocked when running on a non-interactive/hidden desktop,
    # and allowed when running on an interactive desktop.
    monkeypatch.setattr(lab, "is_interactive_desktop", lambda: False)
    blocked = client.post(path + "/test/start", json={"gui": True})
    assert blocked.status_code == 400 and "비표시 데스크톱" in blocked.json()["detail"]
    monkeypatch.setattr(lab, "is_interactive_desktop", lambda: True)
    gui_started = ok(client.post(path + "/test/start", json={"gui": True}))
    assert any(" -T ws start " in line and line.endswith(" gui") for line in gui_started["command_log"])
    assert "frozen" in ok(client.get(path))["active_instances"][0]["snapshots"]
    assert "destroy" in ok(client.delete(path + "/test"))["command_log"][-1]
    assert not Path(clone["vmx_path"]).parent.exists() and source.is_file()
    assert client.delete(path + "/..%5Cbase").status_code == 400


def test_acquisition_mode_inference_and_live_guide(client):
    def add_case(cid, delivery_modes, extra=None):
        cdir = cases.CASES_DIR / cid
        cdir.mkdir()
        manifest = dict(
            case_id=cid,
            title=f"Case {cid}",
            track="enterprise-ir",
            difficulty="intermediate",
            status="ready",
            created_at="2026-12-12",
            tools_used=["KAPE", "Volatility 3"],
            delivery_modes=delivery_modes,
            mitre_attack=dict(tactics=[], techniques=[]),
            evidence_artifacts=[],
            **(extra or {}),
        )
        (cdir / "case_manifest.yaml").write_text(yaml.safe_dump(manifest, allow_unicode=True), encoding="utf-8")
        truth = dict(case_id=cid, checkpoints=[], detection_rules=[], remediation_rubric={})
        (cdir / "ground_truth.json").write_text(json.dumps(truth), encoding="utf-8")
        (cdir / "ticket.md").write_text("# Ticket", encoding="utf-8")

    guide = dict(
        working_dir=r"C:\dfir-hot\active-analysis\TEST-LIVE-EXP",
        collection_tools=["KAPE", "vmss2core", "Volatility 3"],
        recommended_steps=["라이브 VM 접속", "KAPE 수집 및 RAM 채증"],
        splunk_ingest_hint=r"python lab/orchestrator/ingest_logs.py --index case_live",
    )
    add_case("TEST-HYB", dict(offline_evidence=True, live_vm_instance=True, live_splunk=False))
    add_case("TEST-LIVE-INF", dict(offline_evidence=False, live_vm_instance=True, live_splunk=False))
    add_case(
        "TEST-LIVE-EXP",
        dict(offline_evidence=True, live_vm_instance=True, live_splunk=True),
        extra=dict(acquisition_mode="live_acquisition", live_acquisition_guide=guide),
    )

    by_id = {c["case_id"]: c for c in ok(client.get("/api/cases"))["cases"]}
    assert by_id["TEST-01"]["acquisition_mode"] == "pre_acquired"
    assert by_id["TEST-HYB"]["acquisition_mode"] == "hybrid"
    assert by_id["TEST-LIVE-INF"]["acquisition_mode"] == "live_acquisition"
    assert by_id["TEST-LIVE-EXP"]["acquisition_mode"] == "live_acquisition"

    assert ok(client.get("/api/cases/TEST-01"))["manifest"]["acquisition_mode"] == "pre_acquired"
    assert ok(client.get("/api/cases/TEST-HYB"))["manifest"]["acquisition_mode"] == "hybrid"
    assert ok(client.get("/api/cases/TEST-LIVE-INF"))["manifest"]["acquisition_mode"] == "live_acquisition"
    detail = ok(client.get("/api/cases/TEST-LIVE-EXP"))
    assert detail["manifest"]["acquisition_mode"] == "live_acquisition"
    assert detail["manifest"]["live_acquisition_guide"] == guide


def test_acquire_memory_endpoint_validation_and_contract(client, tmp_path, monkeypatch):
    cfg = Config()
    hot = tmp_path / "hot"
    active = hot / "active_vms"
    vm_dir = active / "test"
    vm_dir.mkdir(parents=True)
    vmx = vm_dir / "test.vmx"
    vmx.write_text('memsize = "2048"\nguestos = "windows11-64"\n', encoding="utf-8")
    cfg.storage["hot"]["root"] = str(hot)
    cfg.storage["hot"]["active_vms"] = str(active)
    monkeypatch.setattr(lab, "Config", lambda: cfg)

    calls = []
    vmrun_exe = cfg.tool("vmrun_exe", "vmrun", names=("vmrun.exe", "vmrun"))
    conv_exe = cfg.tool("vmss2core_exe", "vmss2core", names=("vmss2core.exe", "vmss2core"))

    def fake_memory(c, vmx_arg, case_id, *, os_family="windows", verify_vol3=False):
        calls.append((vmx_arg, case_id, os_family, verify_vol3))
        sys.audit(
            "subprocess.Popen",
            None,
            subprocess.list2cmdline([str(vmrun_exe), "-T", "ws", "suspend", vmx_arg]),
            None,
            None,
        )
        flag = "-M" if os_family == "linux" else "-W8"
        sys.audit(
            "subprocess.Popen",
            None,
            subprocess.list2cmdline([str(conv_exe), flag, str(vm_dir / "test.vmss")]),
            None,
            None,
        )
        ext = ".core" if os_family == "linux" else ".dmp"
        result = dict(
            filename=str(hot / "staging" / case_id / ("test" + ext)),
            vmss=str(vm_dir / "test.vmss"),
            flags=[flag],
            size_bytes=4096,
            md5="0" * 32,
            sha256="a" * 64,
        )
        if verify_vol3:
            result["volatility_verified"] = True
        return result

    monkeypatch.setattr(lab.acquire, "memory", fake_memory)
    endpoint = "/api/lab/vms/test/acquire-memory"

    # Reject path traversal and malformed case_id via Pydantic validation (422).
    assert client.post(endpoint, json={"case_id": "../bad"}).status_code == 422
    assert client.post(endpoint, json={"case_id": "bad/case"}).status_code == 422
    assert client.post(endpoint, json={"case_id": ""}).status_code == 422
    assert not calls

    # Reject path traversal on instance_name (400).
    assert client.post("/api/lab/vms/..%5Cbad/acquire-memory", json={"case_id": "IR-01"}).status_code == 400
    assert client.post("/api/lab/vms/missing/acquire-memory", json={"case_id": "IR-01"}).status_code == 400

    # Default Windows acquisition without Volatility 3 verification.
    win = ok(client.post(endpoint, json={"case_id": "IR-01"}))
    assert calls[-1] == (str(vmx.resolve()), "IR-01", "windows", False)
    assert win["instance_name"] == "test" and win["case_id"] == "IR-01"
    assert win["filename"].endswith("test.dmp") and win["size_bytes"] == 4096
    assert win["md5"] == "0" * 32 and win["sha256"] == "a" * 64
    assert win["flags"] == ["-W8"] and win["volatility_verified"] is False
    assert any(" -T ws suspend " in line for line in win["command_log"])
    assert any("vmss2core" in line.lower() and " -W8 " in line for line in win["command_log"])

    # Linux acquisition with Volatility 3 verification enabled.
    lin = ok(client.post(endpoint, json={"case_id": "IR-02", "os_family": "linux", "verify_vol3": True}))
    assert calls[-1] == (str(vmx.resolve()), "IR-02", "linux", True)
    assert lin["filename"].endswith("test.core")
    assert lin["flags"] == ["-M"] and lin["volatility_verified"] is True


def test_static_fallback_cors_and_local_mutations(client, tmp_path, monkeypatch):
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.html").write_text("SPA", encoding="utf-8")
    (dist / "assets.js").write_text("asset", encoding="utf-8")
    monkeypatch.setattr(main, "DIST", dist)
    assert client.get("/cases/TEST-01").text == "SPA"
    assert client.get("/assets.js").text == "asset"
    assert client.get("/api/missing").status_code == 404
    assert client.get("/cases/incident.v1").text == "SPA"
    for origin in main.ORIGINS:
        preflight = client.options(DETECT, headers={"Origin": origin, "Access-Control-Request-Method": "POST"})
        assert preflight.headers["access-control-allow-origin"] == origin
    assert client.post(CASE + "/checkpoints/A/hint", headers={"Origin": "https://elsewhere.invalid"}).status_code == 403


def test_live_splunk_readonly(client):
    status = ok(client.get("/api/splunk/health"))
    assert status["reachable"] and status["version"], status
    indexes = ok(client.get("/api/splunk/indexes"))["indexes"]
    assert indexes and all(not index["name"].startswith("_") for index in indexes)
    rules = ok(client.get("/api/splunk/rules"))["rules"]
    assert rules and all(rule["app"] == "dfir_base" for rule in rules)
    result = ok(client.post("/api/splunk/search", json=dict(spl="index=dfir_smoke | stats count")))
    assert result["rest_endpoint"] == splunk.EXPORT and int(result["rows"][0]["count"]) >= 0
    rule = rules[0]["name"]
    from urllib.parse import quote
    outcome = ok(client.post("/api/splunk/rules/" + quote(rule, safe="") + "/run",
                             json=dict(index_override="dfir_smoke", earliest="-5m")))
    assert outcome["rule_name"] == rule and outcome["hit_count"] >= 0
