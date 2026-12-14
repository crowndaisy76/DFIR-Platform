"""Isolated unit tests for lab/orchestrator/noise_generator.py and lab/orchestrator/ingest_logs.py."""
from __future__ import annotations

from contextlib import nullcontext
import gzip
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
from types import SimpleNamespace
import zipfile

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from lab.orchestrator import ingest_logs, noise_generator as ng
from lab.orchestrator.config_loader import Config, PlatformError
from lab.orchestrator.splunk_client import Splunk


def run_cli(script: str, *args: str, env_extra: dict | None = None):
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", **(env_extra or {})}
    return subprocess.run(
        [sys.executable, str(ROOT / script), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )


@pytest.fixture
def cfg(tmp_path):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    hot = {"root": str(tmp_path / "hot"), "soft_quota_gb": 1}
    warm = {"root": str(tmp_path / "warm")}
    for tier, keys in [
        (hot, ["active_vms", "active_analysis", "staging", "splunk_data"]),
        (warm, ["evidence_vault"]),
    ]:
        for key in keys:
            folder = Path(tier["root"]) / key
            folder.mkdir(parents=True)
            tier[key] = str(folder)
    storage_file = config_dir / "storage.yaml"
    storage_file.write_text(
        yaml.safe_dump({"storage": {"hot": hot, "warm": warm}, "tooling": {}}),
        encoding="utf-8",
    )
    return Config(storage_file)


def _sample_windows_spec() -> dict:
    return {
        "scenario_id": "IR-02-finance-baseline",
        "os_family": "windows",
        "persona": {
            "name": "Hana Choi",
            "department": "Corporate Finance",
            "role": "AP Specialist",
            "username": "hchoi",
            "hostname": "WKSTN-AP02",
            "work_hours_utc": "00:00-09:00",
        },
        "approved_change_tickets": [
            {
                "ticket_id": "CHG-2026-4410",
                "summary": "Monthly AP invoice batch export and backup verification",
                "schedule_utc": "Daily 03:00 UTC",
                "actor": "hchoi",
            }
        ],
        "documents": [
            {
                "dir": r"C:\Users\hchoi\Documents\Invoices",
                "filename": "april_ap_batch.csv",
                "content_lines": [
                    "invoice_id,vendor,amount_usd,status",
                    "AP-1001,Acme Logistics,4250.00,Approved",
                ],
            }
        ],
        "shortcuts": [
            {
                "name": "AP_Batch_Shortcut",
                "target": r"C:\Users\hchoi\Documents\Invoices\april_ap_batch.csv",
                "arguments": "",
            }
        ],
        "archive_jobs": [
            {
                "source_dir": r"C:\Users\hchoi\Documents\Invoices",
                "dest_zip": r"C:\Backups\daily\ap_invoices.zip",
            }
        ],
        "web_requests": [
            {
                "url": "https://intranet.corp.local/healthz",
                "user_agent": "CorpFinanceClient/2.1",
                "repeat": 2,
            }
        ],
        "syslog_messages": [],
        "diagnostics": ["whoami", "certutil_hash"],
    }


def _sample_linux_spec() -> dict:
    return {
        "scenario_id": "IR-03-web-baseline",
        "os_family": "linux",
        "persona": {
            "name": "Doyun Kang",
            "department": "Platform SRE",
            "role": "Web Ops Engineer",
            "username": "dkang",
            "hostname": "WEB-PROD02",
            "work_hours_utc": "00:00-23:59",
        },
        "approved_change_tickets": [
            {
                "ticket_id": "CHG-2026-8821",
                "summary": "Automated web tier health polling and daily config snapshot",
                "schedule_utc": "Every 30m UTC",
                "actor": "dkang",
            }
        ],
        "documents": [
            {
                "dir": "/var/tmp/corp-ops/deploy",
                "filename": "release_notes.md",
                "content_lines": ["# Release 2.4.1", "- Routine TLS renewal check passed."],
            }
        ],
        "shortcuts": [],
        "archive_jobs": [
            {
                "source_dir": "/var/tmp/corp-ops/deploy",
                "dest_zip": "/tmp/corp-ops/deploy_snapshot.tar.gz",
            }
        ],
        "web_requests": [
            {
                "url": "http://127.0.0.1:8080/healthz",
                "user_agent": "SREProbe/1.0",
                "repeat": 1,
            }
        ],
        "syslog_messages": [
            {"tag": "corp-sre", "message": "release healthcheck completed normally"}
        ],
        "diagnostics": ["uname", "df", "ps_summary"],
    }


# ---------------------------------------------------------------------------
# Noise Generator Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("profile", ng.BUILTIN_PROFILES)
def test_builtin_profiles_deterministic_dry_run(cfg, tmp_path, profile, monkeypatch):
    def fail_vmrun(*args, **kwargs):
        pytest.fail("vmrun must not be called in dry-run mode")

    monkeypatch.setattr(ng, "vmrun", fail_vmrun)

    web_url = "http://127.0.0.1:8080/healthz" if profile == "linux-web-ops" else None
    plan_a = ng.build_noise_plan(profile, seed=1337, rounds=2, user="analyst1", web_url=web_url)
    plan_b = ng.build_noise_plan(profile, seed=1337, rounds=2, user="analyst1", web_url=web_url)
    plan_c = ng.build_noise_plan(profile, seed=9999, rounds=2, user="analyst1", web_url=web_url)

    assert plan_a == plan_b
    assert plan_a != plan_c

    script_a = ng.render_guest_script(plan_a)
    script_b = ng.render_guest_script(plan_b)
    assert script_a == script_b

    manifest_file = tmp_path / f"{profile}_baseline.json"
    secret = "SuperSecretPass!2026"
    result = ng.run_noise(
        cfg,
        plan_a,
        user="analyst1",
        password=secret,
        dry_run=True,
        output_manifest=manifest_file,
    )

    assert result["manifest"]["dry_run"] is True
    assert result["manifest"]["executed"] is False
    assert result["manifest"]["profile"] == profile
    assert result["manifest"]["seed"] == 1337
    assert result["manifest"]["rounds"] == 2
    assert result["manifest"]["approved_change_tickets"]
    assert manifest_file.is_file()

    manifest_text = manifest_file.read_text(encoding="utf-8")
    assert secret not in manifest_text
    assert secret not in result["script"]
    assert secret not in json.dumps(result)

    if profile == "office-worker":
        assert r"C:\Users\analyst1\Documents\CorpWork" in script_a
        assert "WScript.Shell" in script_a
        assert "ipconfig.exe /all" in script_a
        assert "whoami.exe" in script_a
        assert "certutil.exe -hashfile" in script_a
        assert "Get-Service" in script_a
    elif profile == "file-server-ops":
        assert r"C:\CorpShares\Operations" in script_a
        assert r"C:\CorpShares\Finance" in script_a
        assert "Compress-Archive" in script_a
        assert r"C:\Backups\daily" in script_a
        assert "Get-PSDrive" in script_a
        assert "Get-Service" in script_a
    else:
        assert "logger -t corp-ops" in script_a
        assert "/var/tmp/corp-ops" in script_a
        assert "/tmp/corp-ops" in script_a
        assert "uname -a" in script_a
        assert "df -h" in script_a
        assert "ps -ef" in script_a
        assert "curl -fsS" in script_a
        assert "http://127.0.0.1:8080/healthz" in script_a


@pytest.mark.parametrize("profile", ng.BUILTIN_PROFILES)
def test_builtin_profiles_mocked_vmrun_execution(cfg, tmp_path, profile, monkeypatch):
    vmx = tmp_path / f"{profile}.vmx"
    vmx.write_text('displayName = "lab"\n', encoding="utf-8")
    secret = "GuestOnlyPass#987"
    monkeypatch.setenv("DFIR_GUEST_PASSWORD", secret)

    calls = []
    copied_scripts = []

    def fake_vmrun(c, *args, **kwargs):
        assert kwargs.get("sensitive") is True
        calls.append((args, kwargs))
        if "CopyFileFromHostToGuest" in args:
            src_idx = args.index("CopyFileFromHostToGuest") + 2
            copied_scripts.append(Path(args[src_idx]).read_text(encoding="utf-8"))
        return ""

    monkeypatch.setattr(ng, "vmrun", fake_vmrun)

    plan = ng.build_noise_plan(profile, seed=42, rounds=2, user="dfiradmin")
    manifest_file = tmp_path / "approved_baseline.json"
    result = ng.run_noise(cfg, plan, vmx=vmx, user="dfiradmin", output_manifest=manifest_file)

    if plan["os_family"] == "windows":
        assert len(calls) == 4
        assert calls[0][0][:5] == ("-gu", "dfiradmin", "-gp", secret, "createDirectoryInGuest")
        assert calls[1][0][:5] == ("-gu", "dfiradmin", "-gp", secret, "createDirectoryInGuest")
        copy_args = calls[2][0]
        exec_args = calls[3][0]
        assert copy_args[7] == r"C:\CorpOps\Scripts\DailyOpsMaintenance.ps1"
    else:
        assert len(calls) == 2
        copy_args = calls[0][0]
        exec_args = calls[1][0]
    assert copy_args[:5] == ("-gu", "dfiradmin", "-gp", secret, "CopyFileFromHostToGuest")
    assert exec_args[:5] == ("-gu", "dfiradmin", "-gp", secret, "runProgramInGuest")
    assert exec_args[5] == vmx.resolve()

    if plan["os_family"] == "windows":
        assert exec_args[6].lower().endswith("powershell.exe")
        joined_cmd = " ".join(str(x) for x in exec_args[6:])
        assert "-EncodedCommand" not in joined_cmd
        assert "-ExecutionPolicy Bypass" not in joined_cmd
        assert "-ExecutionPolicy RemoteSigned" in joined_cmd
        assert "Benign baseline noise plan" not in result["script"]
    else:
        assert exec_args[6] == "/bin/bash"

    assert len(copied_scripts) == 1
    assert copied_scripts[0] == result["script"]
    assert result["manifest"]["executed"] is True
    assert result["manifest"]["started_at_utc"] is not None
    assert result["manifest"]["completed_at_utc"] is not None

    serialized = manifest_file.read_text(encoding="utf-8")
    assert secret not in serialized
    assert secret not in json.dumps(result)


def test_custom_yaml_and_json_specs_and_ticket_propagation(cfg, tmp_path):
    win_spec = _sample_windows_spec()
    lin_spec = _sample_linux_spec()

    yaml_path = tmp_path / "finance_persona.yaml"
    yaml_path.write_text(yaml.safe_dump(win_spec, sort_keys=False), encoding="utf-8")
    json_path = tmp_path / "sre_persona.json"
    json_path.write_text(json.dumps(lin_spec, indent=2), encoding="utf-8")

    loaded_win = ng.load_noise_spec(yaml_path)
    loaded_lin = ng.load_noise_spec(json_path)

    assert loaded_win["scenario_id"] == "IR-02-finance-baseline"
    assert loaded_win["shortcuts"][0]["name"] == "AP_Batch_Shortcut.lnk"
    assert loaded_lin["scenario_id"] == "IR-03-web-baseline"

    win_manifest_file = tmp_path / "approved_baseline.json"
    win_plan = ng.build_noise_plan(loaded_win, seed=7, rounds=2)
    win_res = ng.run_noise(cfg, win_plan, dry_run=True, output_manifest=win_manifest_file)
    saved = json.loads(win_manifest_file.read_text(encoding="utf-8"))
    assert saved["approved_change_tickets"] == win_spec["approved_change_tickets"]
    assert saved["persona"]["department"] == "Corporate Finance"
    assert "Invoke-WebRequest" in win_res["script"]
    assert "Compress-Archive" in win_res["script"]

    lin_plan = ng.build_noise_plan(loaded_lin, seed=7, rounds=1)
    lin_script = ng.render_guest_script(lin_plan)
    assert "tar -czf" in lin_script
    assert "logger -t corp-sre" in lin_script
    assert "curl -fsS" in lin_script


@pytest.mark.parametrize(
    "mutator,expected_msg",
    [
        (lambda s: s.update({"shell_commands": ["whoami"]}), "unsupported field"),
        (lambda s: s["documents"][0].update({"dir": r"C:\Windows\System32"}), "allowed user/corp/backup/temp"),
        (lambda s: s["documents"][0].update({"dir": r"C:\Users\hchoi\..\..\Windows"}), "path traversal"),
        (lambda s: s["documents"][0].update({"filename": "payload.ps1"}), "disallowed file extension"),
        (lambda s: s["documents"][0].update({"filename": "evil;whoami.txt"}), "unsafe filename"),
        (lambda s: s["shortcuts"][0].update({"target": r"C:\Windows\System32\cmd.exe"}), "allowed user/corp/backup/temp"),
        (lambda s: s["shortcuts"][0].update({"arguments": "-enc AAAA"}), "unsafe characters or switch"),
        (lambda s: s["shortcuts"][0].update({"arguments": "foo; calc.exe"}), "unsafe characters or switch"),
        (lambda s: s["web_requests"][0].update({"url": "file:///etc/passwd"}), "http/https"),
        (lambda s: s["web_requests"][0].update({"url": "http://corp.local/a;id"}), "forbidden characters"),
        (lambda s: s["diagnostics"].append("powershell_eval"), "allowlisted windows diagnostics"),
        (lambda s: s.update({"syslog_messages": [{"tag": "ops", "message": "hi"}]}), "only supported for os_family='linux'"),
    ],
)
def test_validate_noise_spec_rejects_unsafe_windows_inputs(mutator, expected_msg):
    spec = _sample_windows_spec()
    mutator(spec)
    with pytest.raises(PlatformError, match=expected_msg):
        ng.validate_noise_spec(spec)


@pytest.mark.parametrize(
    "mutator,expected_msg",
    [
        (lambda s: s["documents"][0].update({"dir": "/etc/cron.d"}), "must stay inside"),
        (lambda s: s["documents"][0].update({"dir": "/tmp/corp-ops/../../etc"}), "path traversal"),
        (lambda s: s["documents"][0].update({"filename": "run.sh"}), "disallowed file extension"),
        (lambda s: s["syslog_messages"][0].update({"tag": "ops;id"}), "unsafe syslog tag"),
        (lambda s: s["syslog_messages"][0].update({"message": "ok $(whoami)"}), "shell metacharacters"),
        (lambda s: s["archive_jobs"][0].update({"source_dir": "/var/www/html"}), "must stay inside"),
        (lambda s: s.update({"shortcuts": [{"name": "x", "target": "/tmp/a.txt"}]}), "only supported for os_family='windows'"),
        (lambda s: s["diagnostics"].append("bash_shell"), "allowlisted linux diagnostics"),
    ],
)
def test_validate_noise_spec_rejects_unsafe_linux_inputs(mutator, expected_msg):
    spec = _sample_linux_spec()
    mutator(spec)
    with pytest.raises(PlatformError, match=expected_msg):
        ng.validate_noise_spec(spec)


@pytest.mark.parametrize("os_family", ["windows", "linux"])
def test_build_persona_prompt_embeds_valid_schema_template(os_family):
    prompt = ng.build_persona_prompt(
        "Web application compromise during quarterly close",
        os_family=os_family,
        department="Finance IT",
    )
    assert "validate_noise_spec" in prompt
    assert "Finance IT" in prompt
    marker = "Exact JSON Schema Template:\n"
    assert marker in prompt
    template_json = prompt.split(marker, 1)[1].strip()
    parsed = json.loads(template_json)
    validated = ng.validate_noise_spec(parsed)
    assert validated["os_family"] == os_family
    assert validated["persona"]["department"] == "Finance IT"


def test_noise_generator_cli_subcommands(tmp_path):
    spec_file = tmp_path / "custom.yaml"
    spec_file.write_text(yaml.safe_dump(_sample_linux_spec()), encoding="utf-8")
    manifest_out = tmp_path / "cli_baseline.json"

    val = run_cli("lab/orchestrator/noise_generator.py", "validate-spec", "--spec", str(spec_file))
    assert val.returncode == 0, val.stderr
    assert json.loads(val.stdout)["valid"] is True

    prompt = run_cli(
        "lab/orchestrator/noise_generator.py",
        "persona-prompt",
        "--brief",
        "Ransomware staging on file server",
        "--os",
        "windows",
        "--department",
        "IT Infrastructure",
    )
    assert prompt.returncode == 0, prompt.stderr
    assert "Exact JSON Schema Template:" in prompt.stdout

    dry = run_cli(
        "lab/orchestrator/noise_generator.py",
        "run",
        "--spec",
        str(spec_file),
        "--seed",
        "101",
        "--rounds",
        "2",
        "--password",
        "NeverLeakMe!",
        "--output-manifest",
        str(manifest_out),
        "--dry-run",
    )
    assert dry.returncode == 0, dry.stderr
    assert "NeverLeakMe!" not in dry.stdout
    assert "NeverLeakMe!" not in manifest_out.read_text(encoding="utf-8")
    payload = json.loads(dry.stdout)
    assert payload["manifest"]["approved_change_tickets"][0]["ticket_id"] == "CHG-2026-8821"


# ---------------------------------------------------------------------------
# Log Ingestion Tests
# ---------------------------------------------------------------------------


SAMPLE_APACHE_ACCESS = (
    '10.10.10.55 - analyst [10/Apr/2026:14:22:05 +0000] '
    '"GET /api/v1/healthz HTTP/1.1" 200 512 "https://portal.corp.local/" "CorpHealthCheck/1.0"\n'
    '192.168.56.20 - - [10/Apr/2026:14:23:10 +0900] '
    '"POST /uploads/report.php HTTP/1.1" 404 - "-" "curl/8.5.0"\n'
)

SAMPLE_APACHE_ERROR = (
    "[Fri Apr 10 14:22:06.123456 2026] [php:error] [pid 2145:tid 14001] "
    "[client 192.168.56.20:51244] script '/var/www/html/report.php' not found\n"
    "2026/04/10 14:22:09 [warn] 981#0: *42 upstream timed out while reading response header\n"
)

SAMPLE_SYSLOG = (
    "Apr 10 14:22:05 web-app01 sshd[1234]: Failed password for invalid user admin from 10.10.10.99 port 51234 ssh2\n"
    "2026-04-10T14:22:08.500000+00:00 web-app01 corp-ops[2200]: routine healthcheck cycle started\n"
)

SAMPLE_AUDIT = (
    'type=EXECVE msg=audit(1775830925.432:108): argc=2 a0="/usr/bin/curl" a1="http://127.0.0.1/healthz"\n'
    'type=SYSCALL msg=audit(1775830926.010:109): arch=c000003e syscall=59 success=yes exe="/usr/bin/uname" uid=0\n'
)


def _assert_linux_parsed_events(events: list[dict]):
    by_st = {}
    for ev in events:
        by_st.setdefault(ev["sourcetype"], []).append(ev)

    assert set(by_st.keys()) == {
        "dfir:apache_access",
        "dfir:apache_error",
        "dfir:linux_syslog",
        "dfir:linux_audit",
    }

    access_0 = by_st["dfir:apache_access"][0]["event"]
    assert access_0["src_ip"] == "10.10.10.55"
    assert access_0["method"] == "GET"
    assert access_0["uri"] == "/api/v1/healthz"
    assert access_0["status"] == 200
    assert access_0["bytes_out"] == 512
    assert access_0["referer"] == "https://portal.corp.local/"
    assert access_0["user_agent"] == "CorpHealthCheck/1.0"
    assert access_0["timestamp_utc"] == "2026-04-10T14:22:05Z"

    access_1 = by_st["dfir:apache_access"][1]["event"]
    assert access_1["bytes_out"] == 0
    assert access_1["timestamp_utc"] == "2026-04-10T05:23:10Z"

    err_0 = by_st["dfir:apache_error"][0]["event"]
    assert err_0["level"] == "error"
    assert "report.php" in err_0["message"]
    assert err_0["timestamp_utc"].startswith("2026-04-10T14:22:06")
    err_1 = by_st["dfir:apache_error"][1]["event"]
    assert err_1["level"] == "warn"
    assert "upstream timed out" in err_1["message"]

    sys_0 = by_st["dfir:linux_syslog"][0]
    assert sys_0["host"] == "web-app01"
    assert sys_0["event"]["process"] == "sshd"
    assert sys_0["event"]["pid"] == 1234
    assert "Failed password" in sys_0["event"]["message"]
    sys_1 = by_st["dfir:linux_syslog"][1]
    assert sys_1["event"]["process"] == "corp-ops"
    assert sys_1["event"]["timestamp_utc"] == "2026-04-10T14:22:08.500000Z"

    aud_0 = by_st["dfir:linux_audit"][0]["event"]
    assert aud_0["audit_type"] == "EXECVE"
    assert aud_0["epoch"] == pytest.approx(1775830925.432)
    assert "msg=audit(1775830925.432:108)" in aud_0["raw"]


def test_parse_linux_logs_from_directory_and_tar_gz(tmp_path):
    log_dir = tmp_path / "var_log"
    (log_dir / "apache2").mkdir(parents=True)
    (log_dir / "audit").mkdir(parents=True)
    (log_dir / "apache2" / "access.log").write_text(SAMPLE_APACHE_ACCESS, encoding="utf-8")
    (log_dir / "apache2" / "error.log").write_text(SAMPLE_APACHE_ERROR, encoding="utf-8")
    (log_dir / "auth.log").write_text(SAMPLE_SYSLOG, encoding="utf-8")
    (log_dir / "audit" / "audit.log").write_text(SAMPLE_AUDIT, encoding="utf-8")

    dir_events = ingest_logs.parse_source(log_dir, source_type="auto", host="web-app01", default_year=2026)
    _assert_linux_parsed_events(dir_events)

    tar_path = tmp_path / "var_log.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        for rel, content in [
            ("var/log/apache2/access.log.1.gz", gzip.compress(SAMPLE_APACHE_ACCESS.encode("utf-8"))),
            ("var/log/apache2/error.log", SAMPLE_APACHE_ERROR.encode("utf-8")),
            ("var/log/auth.log", SAMPLE_SYSLOG.encode("utf-8")),
            ("var/log/audit/audit.log", SAMPLE_AUDIT.encode("utf-8")),
        ]:
            info = tarfile.TarInfo(name=rel)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))

    tar_events = ingest_logs.parse_source(tar_path, source_type="auto", host="web-app01", default_year=2026)
    _assert_linux_parsed_events(tar_events)


def test_archive_traversal_symlink_and_size_rejection(cfg, tmp_path, monkeypatch):
    # Zip Slip traversal
    bad_zip = tmp_path / "zipslip.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../../outside.evtx", b"fake")
    with pytest.raises(PlatformError, match="Unsafe archive member path"):
        ingest_logs.parse_source(bad_zip, cfg=cfg, source_type="kape_zip")

    # Zip symlink
    sym_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        info = zipfile.ZipInfo("C/Logs/link.evtx")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"/etc/passwd")
    with pytest.raises(PlatformError, match="symlink"):
        ingest_logs.parse_source(sym_zip, cfg=cfg, source_type="kape_zip")

    # Tar path traversal
    bad_tar = tmp_path / "traversal.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tf:
        data = b"Apr 10 14:22:05 h sshd[1]: hi\n"
        info = tarfile.TarInfo(name="../escape/auth.log")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(PlatformError, match="Unsafe archive member path"):
        ingest_logs.parse_source(bad_tar, source_type="linux_tar")

    # Tar symlink
    sym_tar = tmp_path / "symlink.tar.gz"
    with tarfile.open(sym_tar, "w:gz") as tf:
        info = tarfile.TarInfo(name="var/log/auth.log")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/shadow"
        tf.addfile(info)
    with pytest.raises(PlatformError, match="disallowed link"):
        ingest_logs.parse_source(sym_tar, source_type="linux_tar")

    # Oversized tar entry
    big_tar = tmp_path / "oversized.tar.gz"
    with tarfile.open(big_tar, "w:gz") as tf:
        data = b"A" * 2048
        info = tarfile.TarInfo(name="var/log/syslog")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    monkeypatch.setattr(ingest_logs, "MAX_ARCHIVE_MEMBER_BYTES", 512)
    with pytest.raises(PlatformError, match="size limit"):
        ingest_logs.parse_source(big_tar, source_type="linux_tar")


def _sample_evtx_jsonl() -> str:
    sysmon_payload = json.dumps({
        "EventData": {
            "Data": [
                {"@Name": "Image", "#text": r"C:\Windows\System32\whoami.exe"},
                {"@Name": "CommandLine", "#text": "whoami.exe"},
                {"@Name": "User", "#text": r"CORP\dfiradmin"},
            ]
        }
    })
    records = [
        {
            "TimeCreated": "2026-04-10T14:25:01.1234567Z",
            "Computer": "WKSTN-FIN01.corp.local",
            "EventId": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Provider": "Microsoft-Windows-Sysmon",
            "Payload": sysmon_payload,
        },
        {
            "TimeCreated": "2026-04-10 14:25:05.5000000",
            "Computer": "WKSTN-FIN01.corp.local",
            "EventId": 4624,
            "Channel": "Security",
            "Provider": "Microsoft-Windows-Security-Auditing",
            "UserName": "dfiradmin",
        },
    ]
    return "\n".join(json.dumps(r) for r in records) + "\n"


def test_evtx_directory_single_file_and_kape_zip(cfg, tmp_path, monkeypatch):
    fake_evtxecmd = tmp_path / "EvtxECmd.exe"
    fake_evtxecmd.write_bytes(b"")
    cfg.tooling = {"forensics": {"evtxecmd_exe": str(fake_evtxecmd)}}

    invocations = []

    def fake_run(argv, **kwargs):
        invocations.append(list(argv))
        out_dir = Path(argv[argv.index("--json") + 1])
        out_name = argv[argv.index("--jsonf") + 1]
        (out_dir / out_name).write_text(_sample_evtx_jsonl(), encoding="utf-8")
        return ""

    monkeypatch.setattr(ingest_logs, "run", fake_run)

    # 1. Directory containing .evtx
    evtx_dir = tmp_path / "evtx_logs"
    evtx_dir.mkdir()
    single_evtx = evtx_dir / "Sysmon.evtx"
    single_evtx.write_bytes(b"ElfFile\x00")
    (evtx_dir / "Security.evtx").write_bytes(b"ElfFile\x00")

    dir_events = ingest_logs.parse_source(evtx_dir, cfg=cfg, source_type="auto", sourcetype_prefix="case")
    assert invocations[-1][1] == "-d"
    assert len(dir_events) == 2
    assert dir_events[0]["sourcetype"] == "case:sysmon"
    assert dir_events[0]["host"] == "WKSTN-FIN01.corp.local"
    assert dir_events[0]["event"]["EventCode"] == 1
    assert dir_events[0]["event"]["Image"] == r"C:\Windows\System32\whoami.exe"
    assert dir_events[0]["event"]["Provider"] == "Microsoft-Windows-Sysmon"
    assert dir_events[0]["time"] == pytest.approx(1775831101.123456)

    assert dir_events[1]["sourcetype"] == "case:evtx"
    assert dir_events[1]["event"]["EventCode"] == 4624
    assert dir_events[1]["event"]["Channel"] == "Security"

    # 2. Single .evtx file uses -f
    file_events = ingest_logs.parse_source(single_evtx, cfg=cfg, source_type="auto")
    assert invocations[-1][1] == "-f"
    assert len(file_events) == 2

    # 3. KAPE .zip archive extracts only .evtx files and parses via -d
    kape_zip = tmp_path / "kape_triage.zip"
    with zipfile.ZipFile(kape_zip, "w") as zf:
        zf.writestr("C/Windows/System32/winevt/Logs/Security.evtx", b"ElfFile\x00")
        zf.writestr("C/Windows/System32/winevt/Logs/Sysmon.evtx", b"ElfFile\x00")
        zf.writestr("C/$MFT", b"ignored-non-evtx")

    zip_events = ingest_logs.parse_source(kape_zip, cfg=cfg, source_type="auto", sourcetype_prefix="win")
    assert invocations[-1][1] == "-d"
    assert [e["sourcetype"] for e in zip_events] == ["win:sysmon", "win:evtx"]


def test_parse_jsonl_and_jsonl_gz(tmp_path):
    records = [
        {"_time": "2026-04-10T10:00:00Z", "host": "h1", "sourcetype": "custom:ev", "msg": "one"},
        {"time": 1775815205.0, "host": "h2", "sourcetype": "custom:ev", "event": {"msg": "two"}},
    ]
    raw_lines = "\n".join(json.dumps(r) for r in records) + "\n"

    plain = tmp_path / "events.jsonl"
    plain.write_text(raw_lines, encoding="utf-8")
    gz = tmp_path / "events.jsonl.gz"
    with gzip.open(gz, "wt", encoding="utf-8") as stream:
        stream.write(raw_lines)

    for src in (plain, gz):
        parsed = ingest_logs.parse_source(src, source_type="auto")
        assert len(parsed) == 2
        assert parsed[0]["host"] == "h1"
        assert parsed[0]["sourcetype"] == "custom:ev"
        assert parsed[0]["event"]["msg"] == "one"
        assert parsed[1]["host"] == "h2"
        assert parsed[1]["event"] == {"msg": "two"}


def test_hec_batching_splits_5_events_into_3_posts(cfg, monkeypatch):
    splunk = Splunk(cfg)
    splunk.env.update(SPLUNK_HEC_TOKEN="hec-secret-token", SPLUNK_HEC_URL="https://localhost:8088")

    posts = []

    def fake_request(method, url, *, headers, data):
        assert method == "POST"
        assert url == "https://localhost:8088/services/collector/event"
        assert headers["Authorization"] == "Splunk hec-secret-token"
        lines = [json.loads(line) for line in data.decode("utf-8").splitlines()]
        posts.append(lines)
        return nullcontext(SimpleNamespace(content=b'{"text":"Success","code":0}', json=lambda: {"code": 0}))

    monkeypatch.setattr(splunk, "request", fake_request)

    events = [
        {"time": 1775815200.0 + i, "host": "web01", "source": "s", "sourcetype": "dfir:jsonl", "event": {"seq": i}}
        for i in range(5)
    ]
    res = ingest_logs.send_hec_batches(splunk, events, index="case_ir01", batch_size=2)

    assert res == {"index": "case_ir01", "batches_sent": 3, "events_sent": 5}
    assert [len(batch) for batch in posts] == [2, 2, 1]
    assert all(item["index"] == "case_ir01" for batch in posts for item in batch)
    assert [item["event"]["seq"] for batch in posts for item in batch] == [0, 1, 2, 3, 4]


@pytest.mark.parametrize("index_exists", [False, True])
def test_ensure_hec_index_sends_both_index_and_indexes(cfg, monkeypatch, index_exists):
    splunk = Splunk(cfg)
    splunk.env.update(SPLUNK_PASSWORD="test-password")

    calls = []

    def fake_mgmt(method, path, *, params=None, data=None):
        calls.append((method, path, data))
        if method == "POST" and path == ingest_logs.INDEXES_ENDPOINT:
            if index_exists:
                raise PlatformError(f"{path}: HTTP 409")
            return nullcontext(SimpleNamespace(json=lambda: {}))
        if method == "GET" and path == ingest_logs.HEC_INPUT_ENDPOINT:
            return nullcontext(
                SimpleNamespace(
                    json=lambda: {
                        "entry": [
                            {
                                "content": {
                                    "index": "dfir_smoke",
                                    "indexes": "dfir_smoke,windows,linux",
                                }
                            }
                        ]
                    }
                )
            )
        if method == "POST" and path == ingest_logs.HEC_INPUT_ENDPOINT:
            assert data == {
                "index": "dfir_smoke",
                "indexes": "dfir_smoke,windows,linux,case_ir01",
            }
            return nullcontext(SimpleNamespace(json=lambda: {}))
        pytest.fail(f"Unexpected Splunk management call: {method} {path}")

    monkeypatch.setattr(splunk, "management", fake_mgmt)

    result = ingest_logs.ensure_hec_index(splunk, "case_ir01")
    assert result["index"] == "case_ir01"
    assert result["created"] is (not index_exists)
    assert result["already_exists"] is index_exists
    assert result["hec_updated"] is True
    assert "case_ir01" in result["hec_allowed_indexes"]
    assert len(calls) == 3


def test_ingest_to_splunk_dry_run_and_cli(cfg, tmp_path, monkeypatch):
    def fail_splunk(*args, **kwargs):
        pytest.fail("Splunk client must not be constructed in dry-run mode")

    monkeypatch.setattr(ingest_logs, "Splunk", fail_splunk)

    access_log = tmp_path / "access.log"
    access_log.write_text(SAMPLE_APACHE_ACCESS, encoding="utf-8")

    summary = ingest_logs.ingest_to_splunk(
        cfg,
        access_log,
        index="case_ir01",
        source_type="auto",
        host="web01",
        dry_run=True,
    )
    assert summary["dry_run"] is True
    assert summary["total_events"] == 2
    assert summary["by_sourcetype"] == {"dfir:apache_access": 2}
    assert len(summary["sample_events"]) == 2

    cli_res = run_cli(
        "lab/orchestrator/ingest_logs.py",
        str(access_log),
        "--index",
        "case_ir01",
        "--dry-run",
    )
    assert cli_res.returncode == 0, cli_res.stderr
    cli_json = json.loads(cli_res.stdout)
    assert cli_json["total_events"] == 2
    assert cli_json["by_sourcetype"] == {"dfir:apache_access": 2}


def test_relative_paths_and_non_dry_run_guardrails(cfg):
    win_spec = _sample_windows_spec()
    win_spec["documents"][0]["dir"] = r"Documents\Quarterly Reports"
    validated_win = ng.validate_noise_spec(win_spec)
    assert validated_win["documents"][0]["dir"] == r"C:\Users\hchoi\Documents\Quarterly Reports"

    lin_spec = _sample_linux_spec()
    lin_spec["documents"][0]["dir"] = "sre/notes"
    validated_lin = ng.validate_noise_spec(lin_spec)
    assert validated_lin["documents"][0]["dir"] == "/tmp/corp-ops/sre/notes"

    plan = ng.build_noise_plan("linux-web-ops", seed=1, rounds=1)
    with pytest.raises(PlatformError, match="--vmx"):
        ng.run_noise(cfg, plan, dry_run=False)


def test_ingest_to_splunk_end_to_end_with_create_index(cfg, tmp_path, monkeypatch):
    jsonl = tmp_path / "events.jsonl"
    jsonl.write_text(
        "\n".join(json.dumps({"_time": 1775815200 + i, "host": "srv01", "msg": f"e{i}"}) for i in range(5)) + "\n",
        encoding="utf-8",
    )

    hec_batches = []
    mgmt_calls = []

    class FakeSplunk:
        def __init__(self, c):
            self.env = {"SPLUNK_HEC_TOKEN": "tok", "SPLUNK_PASSWORD": "pw"}
            self.hec = "https://localhost:8088"

        def management(self, method, path, *, params=None, data=None):
            mgmt_calls.append((method, path, data))
            if method == "GET" and path == ingest_logs.HEC_INPUT_ENDPOINT:
                return nullcontext(
                    SimpleNamespace(
                        json=lambda: {
                            "entry": [{"content": {"index": "dfir_smoke", "indexes": "dfir_smoke,windows"}}]
                        }
                    )
                )
            return nullcontext(SimpleNamespace(json=lambda: {}))

        def request(self, method, url, *, headers, data):
            hec_batches.append([json.loads(line) for line in data.decode("utf-8").splitlines()])
            return nullcontext(SimpleNamespace(content=b'{"code":0}', json=lambda: {"code": 0}))

    monkeypatch.setattr(ingest_logs, "Splunk", FakeSplunk)

    res = ingest_logs.ingest_to_splunk(
        cfg,
        jsonl,
        index="case_ir01",
        batch_size=2,
        create_index=True,
        dry_run=False,
    )
    assert res["dry_run"] is False
    assert res["total_events"] == 5
    assert res["events_sent"] == 5
    assert res["batches_sent"] == 3
    assert [len(b) for b in hec_batches] == [2, 2, 1]
    assert res["index_status"]["hec_updated"] is True
    assert mgmt_calls[-1][2] == {"index": "dfir_smoke", "indexes": "dfir_smoke,windows,case_ir01"}


@pytest.mark.parametrize("script", ["lab/orchestrator/noise_generator.py", "lab/orchestrator/ingest_logs.py"])
def test_new_cli_help(script):
    res = run_cli(script, "--help")
    assert res.returncode == 0 and "usage:" in res.stdout


def test_mixed_workspace_directory_ingestion_with_archives_and_benign_systemd_symlink(cfg, tmp_path, monkeypatch):
    """A workspace directory containing KAPE .zip, Linux .tar.gz (with OS systemd symlink), .jsonl, and a non-EVTX .zip ingests cleanly."""
    fake_evtxecmd = tmp_path / "EvtxECmd.exe"
    fake_evtxecmd.write_bytes(b"")
    cfg.tooling = {"forensics": {"evtxecmd_exe": str(fake_evtxecmd)}}

    def fake_run(argv, **kwargs):
        out_dir = Path(argv[argv.index("--json") + 1])
        out_name = argv[argv.index("--jsonf") + 1]
        (out_dir / out_name).write_text(_sample_evtx_jsonl(), encoding="utf-8")
        return ""

    monkeypatch.setattr(ingest_logs, "run", fake_run)

    ws = tmp_path / "active-analysis-IR01"
    ws.mkdir()

    # 1. KAPE zip with EVTX
    with zipfile.ZipFile(ws / "IR01_srv01_kape.zip", "w") as zf:
        zf.writestr("C/Windows/System32/winevt/Logs/Security.evtx", b"ElfFile\x00")

    # 2. Unrelated zip without EVTX (must be ignored safely)
    with zipfile.ZipFile(ws / "notes_backup.zip", "w") as zf:
        zf.writestr("readme.txt", b"analyst notes")

    # 3. Linux triage tar.gz with normal systemd symlink + real apache access.log
    with tarfile.open(ws / "IR01_web01_triage.tar.gz", "w:gz") as tf:
        sym = tarfile.TarInfo("fs/etc/systemd/system/default.target")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/lib/systemd/system/multi-user.target"
        tf.addfile(sym)
        raw = SAMPLE_APACHE_ACCESS.encode("utf-8")
        info = tarfile.TarInfo("fs/var/log/apache2/access.log")
        info.size = len(raw)
        tf.addfile(info, io.BytesIO(raw))

    # 4. Extra JSONL file
    (ws / "custom.jsonl").write_text(
        json.dumps({"_time": "2026-04-10T14:25:00Z", "host": "gw01", "msg": "ok"}) + "\n",
        encoding="utf-8",
    )

    assert ingest_logs.detect_source_type(ws) == "mixed_dir"
    summary = ingest_logs.ingest_to_splunk(
        cfg,
        ws,
        index="case_ir_01",
        source_type="auto",
        sourcetype_prefix="ir01",
        dry_run=True,
    )
    assert summary["source_type"] == "mixed_dir"
    assert summary["total_events"] == 5
    assert summary["by_sourcetype"] == {
        "ir01:sysmon": 1,
        "ir01:evtx": 1,
        "ir01:apache_access": 2,
        "ir01:jsonl": 1,
    }


def test_kape_zip_deflate64_falls_back_to_7za(cfg, tmp_path, monkeypatch):
    """When Python zipfile raises NotImplementedError (e.g. KAPE Deflate64 method 9), safely fall back to 7za.exe."""
    fake_7za = tmp_path / "7za.exe"
    fake_7za.write_bytes(b"")
    fake_evtxecmd = tmp_path / "EvtxECmd.exe"
    fake_evtxecmd.write_bytes(b"")
    cfg.tooling = {"forensics": {"sevenzip_exe": str(fake_7za), "evtxecmd_exe": str(fake_evtxecmd)}}

    kape_zip = tmp_path / "kape_deflate64.zip"
    with zipfile.ZipFile(kape_zip, "w") as zf:
        zf.writestr("C/Windows/System32/winevt/Logs/Sysmon.evtx", b"ElfFile\x00")

    def fake_zip_open(self, name, mode="r", pwd=None, *, force_zip64=False):
        raise NotImplementedError("That compression method is not supported")

    invocations = []

    def fake_run(argv, **kwargs):
        invocations.append([str(a) for a in argv])
        exe_name = Path(argv[0]).name.lower()
        if exe_name == "7za.exe":
            out_arg = next(str(a) for a in argv if str(a).startswith("-o"))
            out_dir = Path(out_arg[2:])
            target = out_dir / "C" / "Windows" / "System32" / "winevt" / "Logs" / "Sysmon.evtx"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"ElfFile\x00")
            return ""
        out_dir = Path(argv[argv.index("--json") + 1])
        out_name = argv[argv.index("--jsonf") + 1]
        (out_dir / out_name).write_text(_sample_evtx_jsonl(), encoding="utf-8")
        return ""

    monkeypatch.setattr(zipfile.ZipFile, "open", fake_zip_open)
    monkeypatch.setattr(ingest_logs, "run", fake_run)

    events = ingest_logs.parse_source(kape_zip, cfg=cfg, source_type="kape_zip", sourcetype_prefix="kape")
    assert len(events) == 2
    assert [e["sourcetype"] for e in events] == ["kape:sysmon", "kape:evtx"]
    assert Path(invocations[0][0]).name.lower() == "7za.exe"
    assert Path(invocations[1][0]).name.lower() == "evtxecmd.exe"

