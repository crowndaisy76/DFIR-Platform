# DFIR & AI Security Personal Platform

실제 기업 보안 환경(Splunk, Suricata, Sysmon, Windows AD/Linux)을 구축·공격·채증하고, 현업/디지털포렌식전문가 2급 실기 도구(`FTK Imager`, `Autopsy`, `KAPE`, `Volatility 3`, `Wireshark`, `HxD` 등)로 분석하며, **AI 엔지니어링(MCP · LangGraph Agent · Hybrid/GraphRAG · Eval · QLoRA)**을 깊이 있게 학습·적용하는 개인 장기 플랫폼입니다.

---

## 3-Tier Storage Architecture (성능 + 용량 최적화)

| Tier | 경로 | 매체 / 용량 | 역할 & 규칙 |
| :--- | :--- | :--- | :--- |
| **Code Repo** | `C:\Users\gksgm\.gemini\antigravity\scratch\dfir-platform` | NVMe SSD | 코드, 케이스 메타데이터(`case_manifest.yaml`, `ground_truth.json`, `ticket.md`), 플레이북, AI/MCP/웹 소스 (Git 관리, 대용량 파일 금지) |
| **Tier 1 (Hot)** | `C:\dfir-hot\` | NVMe SSD (여유 ~75GB, 상한 30GB 권장) | 현재 구축·분석 중인 활성 VM(Linked Clone), KAPE/Autopsy 임시 DB, 채증 스테이징. **짧은 경로로 Windows `MAX_PATH` 에러 방지.** 작업 종료 후 반드시 Warm/Cold로 이동 후 비움. |
| **Tier 2 (Warm)** | `D:\DFIR-Platform\` & `D:\Tools\` | WD My Passport 5TB USB HDD (여유 ~3.14TB) | OS 베이스 VM 템플릿(`base-templates`), 케이스별 침해 직후 동결 골든 이미지(`golden-images`), 원시 증거물(`evidence-vault`), Splunk 백업, ISO, 휴대용 포렌식·리버싱 도구(`D:\Tools`) |
| **Tier 3 (Cold)** | `Google Drive / DFIR-Platform` | Google Drive 20TB (여유 ~20.1TB) | 전체 케이스 영구 아카이브, AI 학습용 데이터셋(Colab GPU 마운트용), 향후 외부 배포 스토리지 |

---

## Repository Layout

```text
dfir-platform/
├── config/
│   └── storage.yaml              # C:(Hot) / D:(Warm) / Google Drive(Cold) 경로 & Folder ID 설정
├── schemas/
│   ├── case_manifest.schema.yaml # 오프라인 증거 + 라이브 VM 인스턴스 표준 스키마
│   └── ground_truth.schema.json  # 채점 & AI Eval 벤치마크 공용 정답지 스키마
├── cases/
│   └── _template/                # 새 케이스 생성용 템플릿 (manifest, ticket, ground_truth, playbooks)
├── lab/
│   ├── splunk/                   # WSL2 Docker Splunk Enterprise 구성
│   ├── targets/                  # 취약 웹앱 / 타깃 서비스 구성
│   └── orchestrator/             # VMware vmrun.exe 기반 Linked Clone · 스냅샷 · vmss2core 자동화
├── portal/                       # 경량 로컬 웹 포털 (FastAPI + Next.js)
├── ai/
│   ├── mcp-servers/              # splunk-dfir-mcp, forensic-tools-mcp
│   ├── agents/                   # LangGraph 자율 DFIR 에이전트 & Multi-Agent 노이즈 생성기
│   ├── rag/                      # Hybrid RAG + Forensic GraphRAG + 소크라테스 멘토
│   ├── evals/                    # Human vs AI 벤치마크 & LLM-as-a-Judge 채점 하네스
│   └── training/                 # Google Drive + Colab GPU QLoRA 파인튜닝 / ML 실험
└── scripts/                      # C: <-> D: <-> Google Drive 스테이징/아카이브 유틸리티
```

---

## Case Lifecycle (오프라인 증거 + 라이브 VM 인스턴스 동시 지원)

1. **Build (Hot `C:\dfir-hot\active-vms`)**: 깨끗한 Base VM에서 Linked Clone 생성 -> 정상 업무 노이즈 + 공격 체인 실행.
2. **Freeze & Acquire**:
   - **라이브 인스턴스용**: 침해 완료 직후 스냅샷(`post-incident-frozen`) 및 골든 이미지 동결 -> `D:\DFIR-Platform\golden-images\<case_id>` + Google Drive 보관.
   - **오프라인 포렌식용**: `FTK Imager`(`.E01`), `vmss2core`(`.mem`), `KAPE`(`KAPE.zip`), `tcpdump`(`.pcap`), `Splunk Export` 채증 -> 해시 기록 후 `D:\DFIR-Platform\evidence-vault\<case_id>` + Google Drive 보관.
3. **Investigate (Hot `C:\dfir-hot\active-analysis`)**:
   - 오프라인 원시 증거를 `D:\Tools` · `Program Files` 실무 도구로 분석하거나,
   - 골든 이미지에서 **Linked Clone 인스턴스**를 5초 만에 띄워 실제 침해 서버에 직접 접속해 라이브 대응/채증 수행.
4. **Archive & Clean**: 분석 완료 후 리포트·SPL·AI 벤치마크 결과를 저장하고 `C:\dfir-hot\` 임시 파일 정리.
