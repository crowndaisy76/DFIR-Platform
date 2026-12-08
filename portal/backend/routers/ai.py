from fastapi import APIRouter

from lab.orchestrator.config_loader import Config
from .. import responses
from ..services import cases_service, splunk_service

router = APIRouter(prefix="/ai", tags=["AI 실습"])


@router.get("/status")
def status() -> responses.AiStatus:
    cfg = Config()
    splunk = splunk_service.get_health()
    probes = [dict(name="Splunk REST", path=splunk["rest_url"], ready=splunk["reachable"])]
    for name, group, key in (("KAPE", "forensics", "kape_exe"), ("Volatility 3", "forensics", "volatility3_exe"),
                             ("tshark", "forensics", "tshark_exe"), ("vmrun", "vmware", "vmrun_exe")):
        path = cfg.path(cfg.tooling[group][key])
        probes.append(dict(name=name, path=str(path), ready=path.is_file()))
    names = ["MCP + LangGraph Autonomous Agent", "Hybrid/GraphRAG + Socratic Mentor",
             "Multi-Agent Noise Factory + DFIR Eval", "Colab QLoRA + Triage ML"]
    levels = [dict(level=n, title=title, status="planned") for n, title in enumerate(names, 1)]
    ids = cases_service.case_ids()
    bench_case = ids[0] if ids else "IR-00"
    return dict(levels=levels, probes=probes, benchmark_slot=dict(case_id=bench_case, status="planned",
                participants=["human", "agent"], metrics=["ioc_f1", "timeline_accuracy", "elapsed_seconds",
                                                          "hallucination_rate"]))
