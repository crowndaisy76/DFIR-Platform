# Full-Stack IR Lab Production Pipeline Architecture (`pluggable-stage2-multihost-v3`)

본 문서는 `dfir-platform`("쑥갓 농장 / Ssukgat Farm")에서 **임의의 단일·다중 호스트 실전 침해사고(IR) 케이스를 무인 명령(`lab_pipeline.py build` / `topology_pipeline.py build`)으로 자동 제작·채증·적재·패키징하는 풀스택 파이프라인 아키텍처**와 표준 운영 절차(SOP), 그리고 기술 면접 대응 포인트를 정의합니다.

---

## 1. 설계 배경 및 핵심 아키텍처

### 1.1 왜 합성 로그가 아닌 Full-Stack VM 기반 무인 파이프라인인가?
단순 스크립트로 가짜 JSON 로그 몇 줄만 생성하는 방식은 Windows Security/Sysmon EVTX, `Prefetch`, `$MFT`, Registry 하이브, 휘발성 메모리(`.dmp`), 네트워크 패킷(`.pcap`) 간 타임스탬프·PID·inode 정합성이 깨지며 실무 포렌식 도구(`KAPE`, `FTK Imager`, `Eric Zimmerman Tools`, `Hayabusa`, `Volatility 3`, `Wireshark`, `Splunk SPL`) 교차 분석 훈련이 불가능합니다.

반대로 매번 VM을 수동으로 띄워 공격을 손으로 실행하면 케이스를 확장·반복 재현하기 어렵습니다. 이를 해결하기 위해 **Splunk Attack Range / DetectionLab 등 실무 Detection Engineering 표준 구조**를 따라 **Stage 2 행위 재현을 플러그인 어댑터(`atomic` · `caldera` · `hook`)로 무인 자동화**하되, 필요 시 수동 재현(`hitl`)도 병행할 수 있도록 6단계 유한 상태 머신으로 설계했습니다.

### 1.2 6단계 무인 파이프라인 구조 (`lab_pipeline.py build`)

```mermaid
flowchart LR
    S0["Stage 0: INIT -> PROVISIONED\n(vm_manager.py Linked Clone + VMCI + Boot)\n+ Stage 0.5: --setup-script 앱·서비스 구축"] --> S1["Stage 1: BASELINE_READY\n(noise_generator.py 정상 업무 노이즈\n+ pre-incident-baseline 스냅샷)"]
    S1 --> S2["Stage 2: STAGE2_RUNNING -> SIMULATION_COMPLETED\n플러그인 어댑터 무인 실행:\n1) atomic (Red Canary Invoke-AtomicTest 오프라인 번들)\n2) caldera (MITRE Caldera v5 REST API)\n3) hook (로컬 시나리오 훅, 격리 서브넷 가드)\n※ 선택: hitl 수동 게이트"]
    S2 --> S3["Stage 3: RFC 3227 채증 (capture_lab_ir.py)\n1) RAM 덤프(vmss2core) 최우선 -> VM 자동 재개\n2) _dfir_pre_triage 스냅샷 격리\n3) KAPE / Native / Linux 수집\n4) 격리 스냅샷 복원·삭제\n5) post-incident 골든 VM 동결"]
    S3 --> S4["Stage 4: SIEM 정규화 적재\n(ingest_logs.py: 7za Deflate64 + EvtxECmd\n/ Linux tar / Apache -> Splunk HEC)"]
    S4 --> S5["Stage 5: ACQUIRED -> PUBLISHED\n(storage_sync.py SHA-256 아카이빙\n+ case_manifest.yaml + build_provenance.json\n+ C:\\dfir-hot 0 GiB 회수)"]
```

---

## 2. Stage 2 무인 행위 재현 어댑터 3종 (`stage2_runners.py`)

생성형 AI가 임의로 원시 공격 스크립트를 작성하도록 맡기지 않고, 검증된 공식 퍼플팀·방어 테스트 프레임워크와 선언적 스키마([`stage2_plan.schema.yaml`](../schemas/stage2_plan.schema.yaml))를 통해 결정적(deterministic)으로 실행합니다.

| 어댑터 | 연동 대상 | 동작 방식 및 안전·운영 설계 | 주요 산출물 |
|---|---|---|---|
| **`atomic`** | **Red Canary Atomic Red Team** (`Invoke-AtomicRedTeam` + 353개 공식 ATT&CK 기법 YAML) | 호스트 Windows Defender 오탐을 원천 차단하기 위해 `D:\DFIR-Platform\purple-team\`에 **밀봉된 공식 zip 3종**(`atomic-red-team.zip`, `invoke-atomicredteam.zip`, `powershell-yaml.zip`)을 유지하고, 실행 시 **요청된 기법 폴더만 추출한 경량 오프라인 번들**을 격리 VM에 전송해 인터넷 없이 `Invoke-AtomicTest` 실행. Linux VM은 YAML 기반 `sh`/`bash` 실행기 지원. | `stage2_execution_log.json`, 공식 `atomic_execution_log.csv` (UTC·GUID·PID·ExitCode 포함 → Ground Truth 타임라인 자동 대조) |
| **`caldera`** | **MITRE Caldera v5** REST API | `/api/v2/health` · `/api/v2/agents` 확인 → `POST /api/v2/operations` 자동 실행 → 완료 상태(`finished`) 폴링 → `POST /api/v2/operations/{id}/report` 추출. API 키(`CALDERA_API_KEY`)는 로그·원장·계보에 일절 기록하지 않음. | `stage2_execution_log.json`, `caldera_operation_report.json` |
| **`hook`** | **사용자 로컬 시나리오 훅** (`guest` / `host`) | 사용자가 로컬에 작성·보유한 스크립트(`.ps1`, `.py`, `.sh`, `.bat`)를 실행하고 파일 SHA-256·종료 코드·UTC 구간을 `build_provenance.json`에 기록. `host` 모드에서는 대상 게스트 IP가 **격리된 VMware 서브넷(`10.10.10.0/24` VMnet8, `192.168.213.0/24` VMnet1) 내부인지 강제 검증**해 외부·LAN 오실행을 차단. | `stage2_execution_log.json`, `stage2_hook_output.txt` |
| **`hitl`** (선택) | 수동 분석가/제작자 실행 | `lab_pipeline.py init` 후 `AWAITING_HUMAN_SIMULATION`에서 정지하여 격리 랩에서 수동 재현 후 `finalize` 실행 (`reset-baseline`으로 `pre-incident-baseline` 즉시 복원 가능). | `session_ledger.json`, `build_provenance.json` |

---

## 3. 포렌식 무결성(RFC 3227) & 증거 오염 방지 설계

1. **RFC 3227 휘발성 순서 강제**: `capture_lab_ir.py`는 호스트 내부를 건드리는 KAPE/Linux 트리아지 수집보다 **휘발성 RAM 덤프(`acquire.py memory` / `vmss2core`)를 먼저 실행**합니다.
2. **`_dfir_pre_triage` 스냅샷 격리**: `hybrid` 모드에서 KAPE나 네이티브 수집 스크립트가 `Prefetch`(`KAPE.EXE-*.pf`)와 EVTX에 남기는 도구 흔적이 골든 VM에 섞이지 않도록, 트리아지 직전에 `_dfir_pre_triage` 임시 스냅샷을 찍고 수집 완료 직후 `finally` 블록에서 복원·삭제한 뒤 `post-incident` 골든 VM을 동결합니다.
3. **실제 KAPE Deflate64 호환성**: 실제 `kape.exe --zip`이 생성하는 Deflate64(method 9) 압축은 Python 표준 `zipfile`이 해제하지 못하므로, `ingest_logs.py`가 경로 탈출(Zip Slip)·심볼릭 링크·용량 상한을 사전 검증한 뒤 `D:\Tools\7zip\x64\7za.exe`로 안전하게 폴백 해제하여 `EvtxECmd.exe`에 전달합니다.
4. **Zero-Npcap 게스트 커널 패킷 캡처 (`pktmon` / `tcpdump`)**: 호스트 OS에 Npcap 드라이버나 관리자(UAC) 권한이 없더라도, `capture_lab_ir.py`가 Stage 2 직전 대상 게스트 내부에서 커널 패킷 캡처(Windows 내장 서명 바이너리 `C:\Windows\System32\pktmon.exe start --capture --comp nics --pkt-size 0` → `pktmon etl2pcap` → 호스트 `Wireshark\editcap.exe -F pcap`, Linux `tcpdump -i any -s 0`)를 시작하고 Stage 2 완료 직후 회수하여 전체 페이로드가 보존된 실제 `.pcap`을 생성합니다.
5. **PowerShell 정책 및 부팅 안정화**: 정상 노이즈(`noise_generator.py`), 오프라인 Atomic 실행(`stage2_runners.py`), 수집 스크립트(`capture_lab_ir.py`) 모두 `-ExecutionPolicy RemoteSigned`를 사용해 불필요한 Bypass 탐지 오탐을 줄이고, `wait_for_guest_rpc()`는 VMware Tools 기동 상태(`running`/`installed`) 확인 후 인증을 시도합니다. 다중 VM 토폴로지에서는 외장 USB HDD(`D:\`) 디스크 경합을 막기 위해 노드별 순차 부팅(Staggered Sequential Boot) 후 동시 가동 상태를 유지합니다.

---

## 3.5 다중 호스트 토폴로지 오케스트레이터 & 멀티 OS 확장 (`topology_pipeline.py` · `credentials.py`)

단일 호스트 침해에 그치지 않고 **워크스테이션 → 내부 서버 측면 이동(Lateral Movement), 내부 웹/파일 서비스 교차 통신, 또는 별도 공격자 노드(Kali Linux + Metasploit 등)가 포함된 다중 VM 시나리오**를 선언적 YAML([`schemas/topology.schema.yaml`](../schemas/topology.schema.yaml))로 정의·실행합니다.

- **동적 IP 해석 및 교차 주입**: 각 노드 부팅 직후 `vmrun getGuestIPAddress`로 실제 `VMnet8`/`VMnet1` IP를 조회하고, Stage 0.5/1/2의 모든 스크립트·훅에 `DFIR_NODE_<ALIAS>_IP`, `DFIR_NODE_<ALIAS>_HOSTNAME` 환경 변수를 자동 주입합니다.
- **멀티 OS 자격 증명 레지스트리 (`credentials.py`)**: `D:\DFIR-Platform\base-templates\LOCAL_CREDENTIALS.txt`에 Windows(`win10-22h2-base`, `winserver2022-base`, `win11-25h2-base`)뿐 아니라 Linux(`ubuntu-2404-base`, `debian12-base`, `rocky9-base`) 및 Kali Linux 템플릿 자격 증명을 통합 등록(`register`)·실시간 RPC 검증(`verify-template`)할 수 있습니다.
- **공격자 노드(Kali Linux) 확장 경로**: `topology.yaml`의 `nodes` 목록에 `role: attacker` Linux/Kali 템플릿 노드를 추가하고 Stage 2 `steps`의 `target_node`를 해당 노드로 지정하면, 격리된 `VMnet8`/`VMnet1` 내부에서 실제 대상 Windows/Linux 서버로 트래픽을 발생시키면서 대상 서버의 `pktmon`/`tcpdump` PCAP, EVTX/Sysmon, RAM, 골든 VM을 그대로 채증할 수 있습니다(`collect_evidence: false` 옵션으로 공격자 노드는 증거물/골든 VM에서 제외 가능).

---

## 4. 3가지 실전 채증 모드 (`acquisition_mode`)

포털(`schemas/case_manifest.schema.yaml`, FastAPI, React UI)과 채증 엔진은 학습 목적에 따라 3가지 모드를 지원합니다.

| 모드 | 오프라인 사전 증거물 | 라이브 골든 VM | 분석가 수행 범위 |
|---|---|---|---|
| **`pre_acquired`** | KAPE/Linux 트리아지, RAM, PCAP, 디스크, Splunk 인덱스 제공 | 미제공 | 사전 채증된 원시 증거물과 Splunk 심층 분석에 집중 |
| **`live_acquisition`** | 호스트 아티팩트·RAM 미제공 (선택적 게이트웨이 PCAP만 허용) | `post-incident` 골든 VM + 포털 `라이브 현장 채증 모드` 가이드 제공 | **분석가가 직접 라이브 VM에 접속해 포털 `RAM 채증(vmss2core)` → KAPE/FTK/UAC 수집 → `ingest_logs.py` 적재 → 분석까지 초동 대응 전 과정 수행** |
| **`hybrid`** | 사전 채증 증거물 제공 | `post-incident` 골든 VM 동시 제공 | 오프라인 심층 분석과 라이브 VM 상태 대조 병행 (`IR-00` 등) |

---

## 5. 모듈 구성 명세

| 파일 | 역할 | 주요 진입점 / 산출물 |
|---|---|---|
| [`lab/orchestrator/lab_pipeline.py`](../lab/orchestrator/lab_pipeline.py) | 단일 호스트 6단계 상태 머신 오케스트레이터 | `build`(단일 무인 실행), `init`, `run-stage2`, `status`, `reset-baseline`, `finalize`, `abort` |
| [`lab/orchestrator/topology_pipeline.py`](../lab/orchestrator/topology_pipeline.py) | 다중 VM 동시 기동·교차 통신 토폴로지 오케스트레이터 | `validate`, `build` (Staggered Boot, `DFIR_NODE_<ALIAS>_IP` 주입, 게스트 PCAP, 다중 골든 VM, 통합 Splunk 적재) |
| [`schemas/topology.schema.yaml`](../schemas/topology.schema.yaml) | 다중 호스트 IR 토폴로지 JSON Schema (Draft 2020-12) | `nodes`, `pcap_capture`, `stage2_steps`, `splunk` 엄격 검증 |
| [`lab/orchestrator/credentials.py`](../lab/orchestrator/credentials.py) | 멀티 OS(Windows/Linux/Kali) 템플릿 자격 증명 레지스트리 | `list`, `register`, `verify-template` (`LOCAL_CREDENTIALS.txt` 파싱·갱신) |
| [`lab/orchestrator/stage2_runners.py`](../lab/orchestrator/stage2_runners.py) | Stage 2 플러그인 어댑터 & 공식 Atomic 카탈로그 인덱서 | `atomic` / `caldera` / `hook`, `list-atomics`, `validate-plan`, `planner-prompt` |
| [`schemas/stage2_plan.schema.yaml`](../schemas/stage2_plan.schema.yaml) | Stage 2 무인 실행 플랜 JSON Schema (Draft 2020-12) | `atomic_tests`, `caldera`, `hook` 엄격 검증 |
| [`examples/stage2_plans/`](../examples/stage2_plans/) | Stage 2 공식 Atomic 예제 플랜 | `windows_discovery_telemetry.yaml` |
| [`lab/orchestrator/noise_generator.py`](../lab/orchestrator/noise_generator.py) | 시나리오 맞춤 정상 업무 노이즈 엔진 | `run`, `validate-spec`, `persona-prompt` |
| [`schemas/noise_spec.schema.yaml`](../schemas/noise_spec.schema.yaml) | 정상 업무 페르소나 스펙 JSON Schema | 허용 경로·확장자·진단 명령 화이트리스트 검증 |
| [`examples/noise_specs/`](../examples/noise_specs/) | Windows 파일서버 / Linux DMZ 정상 노이즈 예제 스펙 | `enterprise_fileserver_q4.yaml`, `dmz_linux_webapp.yaml` |
| [`lab/orchestrator/capture_lab_ir.py`](../lab/orchestrator/capture_lab_ir.py) | RFC 3227 풀스택 채증·Zero-Npcap 게스트 PCAP(`pktmon`/`tcpdump`)·골든 VM 동결·카탈로그 갱신·매니페스트 패키저 | `capture`, `pcap-helper`, `start_guest_pcap`, `stop_and_retrieve_guest_pcap` |
| [`lab/orchestrator/ingest_logs.py`](../lab/orchestrator/ingest_logs.py) | 호스트 아티팩트 → Splunk HEC 정규화 적재기 | `.evtx`, KAPE `.zip`(`7za` + `EvtxECmd`), Linux `.tar.gz`, 혼합 디렉터리(`mixed_dir`), `.jsonl` |
| [`portal/backend/routers/lab.py`](../portal/backend/routers/lab.py) | 포털 라이브 VM 제어 & 원클릭 RAM 채증 API | `POST /api/lab/vms/{instance_name}/acquire-memory` |

---

## 6. 표준 운영 절차 (SOP Runbook)

### 6.1 단일 명령 무인 케이스 제작 (`lab_pipeline.py build`)
시나리오별 앱·서비스(웹앱, SMB 파일공유, DB 등)가 필요한 경우 `--setup-script`로 Stage 0.5를 추가하여 베이스 OS를 매번 다른 환경으로 분화시킬 수 있습니다.

```powershell
# 1) 공식 Atomic Red Team 카탈로그 검색 및 플랜 사전 검증 (353개 기법 오프라인 조회)
python lab/orchestrator/stage2_runners.py list-atomics --os windows --query discovery --limit 10
python lab/orchestrator/stage2_runners.py validate-plan --plan examples/stage2_plans/windows_discovery_telemetry.yaml --os windows

# 2) 드라이런으로 템플릿·Stage 0.5·노이즈·Stage 2 플랜·상태 전이 사전 검증
python lab/orchestrator/lab_pipeline.py build `
  --case IR-02 --template winserver2022-base --mode hybrid `
  --noise-spec examples/noise_specs/enterprise_fileserver_q4.yaml `
  --stage2-plan examples/stage2_plans/windows_discovery_telemetry.yaml `
  --dry-run

# 3) 단일 무인 실행 (자격 증명은 credentials.py가 LOCAL_CREDENTIALS.txt에서 자동 조회하며, 필요 시 DFIR_GUEST_PASSWORD로 재정의 가능)
$env:DFIR_GUEST_PASSWORD = "<guest-password>"
python lab/orchestrator/lab_pipeline.py build `
  --case IR-02 --template winserver2022-base --mode hybrid `
  --title "신규 침해사고 시나리오 제목" `
  --setup-script D:\DFIR-Platform\local-playbooks\setup_ir02_service.ps1 `
  --noise-spec examples/noise_specs/enterprise_fileserver_q4.yaml `
  --stage2-plan examples/stage2_plans/windows_discovery_telemetry.yaml `
  --triage-method kape --kape-target "!SANS_Triage" `
  --capture-memory --verify-vol3 `
  --ingest-splunk --archive --write-manifest --destroy-work-vm
```

### 6.2 로컬 시나리오 훅(`hook`) 또는 Caldera 어댑터로 무인 실행
```powershell
# 로컬 시나리오 훅 사용 (guest 내부 실행 또는 격리 서브넷 host 실행)
python lab/orchestrator/lab_pipeline.py build `
  --case IR-03 --template winserver2022-base --mode live_acquisition `
  --noise-spec examples/noise_specs/enterprise_fileserver_q4.yaml `
  --stage2-adapter hook --hook-script D:\DFIR-Platform\local-playbooks\scenario_03.ps1 --hook-target guest `
  --archive --write-manifest --destroy-work-vm

# MITRE Caldera v5 (`lab/caldera`, dfir-caldera on http://127.0.0.1:8888) 상태 확인 및 실행
# CALDERA_API_KEY는 lab/caldera/.env에서 자동 조회됩니다.
python lab/orchestrator/stage2_runners.py caldera-status
python lab/orchestrator/lab_pipeline.py build `
  --case IR-04 --template winserver2022-base --mode hybrid `
  --stage2-adapter caldera --caldera-url http://127.0.0.1:8888 --caldera-adversary-id <uuid> `
  --ingest-splunk --archive --write-manifest --destroy-work-vm
```

### 6.3 다중 호스트 토폴로지 무인 제작 (`topology_pipeline.py build`)
```powershell
# 1) 멀티 OS 자격 증명 등록·검증 (예: Linux / Kali Base VM 추가 시)
python lab/orchestrator/credentials.py list
python lab/orchestrator/credentials.py register --template ubuntu-2404-base --user dfiradmin --password "<password>"
python lab/orchestrator/credentials.py verify-template --template winserver2022-base

# 2) 다중 VM 토폴로지 스키마 검증 및 드라이런
python lab/orchestrator/topology_pipeline.py validate --topology lab/scenarios/ir01-multihost/ir01_topology.yaml
python lab/orchestrator/topology_pipeline.py build --topology lab/scenarios/ir01-multihost/ir01_topology.yaml --dry-run

# 3) 2대 이상 VM 동시 실행 + 게스트 커널 PCAP + RAM/KAPE 채증 + 다중 골든 VM + 통합 Splunk 적재 + 아카이빙
python lab/orchestrator/topology_pipeline.py build `
  --topology lab/scenarios/ir01-multihost/ir01_topology.yaml `
  --ingest-splunk --archive --clean-hot --write-manifest --destroy-work-vms
```

### 6.4 수동 재현이 필요한 경우 (`init` → 수동 → `finalize`)
```powershell
python lab/orchestrator/lab_pipeline.py init --case IR-05 --template winserver2022-base --mode hybrid --gui
# (VMware 콘솔에서 수동 재현; 재시도 필요 시 reset-baseline)
python lab/orchestrator/lab_pipeline.py finalize --case IR-05 --capture-memory --ingest-splunk --archive --write-manifest --destroy-work-vm
```

### 6.5 인터랙티브 Purple Team 실습 (`purple_session.py`: Kali + Vulhub + 자동 채증)
```powershell
# 1) 시나리오 검증 및 드라이런
python lab/orchestrator/purple_session.py validate --spec lab/scenarios/purple-01-cve-rce/purple_lab.yaml
python lab/orchestrator/purple_session.py start --spec lab/scenarios/purple-01-cve-rce/purple_lab.yaml --dry-run

# 2) Phase A: Kali(GUI) + Vulhub 타겟 동시 기동, 사전 노이즈 주입, 커널 PCAP 시작, 학습 워크북 자동 생성
python lab/orchestrator/purple_session.py start --spec lab/scenarios/purple-01-cve-rce/purple_lab.yaml
# -> docs/attack-logs/PURPLE-01_study_log.md 및 Kali 바탕화면 ATTACK_PLAYBOOK.md 생성

# 3) Phase B: 실습 완료 후 후속 단계·사후 노이즈·PCAP/트리아지/Docker 로그 채증·Splunk 적재·Warm/Drive 백업·Hot 정리
python lab/orchestrator/purple_session.py finalize --case PURPLE-01
```

### 6.6 Tier-3 Google Drive 증분 콜드 백업 (`storage_sync.py sync-cold`)
```powershell
# 변경된 파일만 크기 + 원격 .drive-sync-manifest.json 기준으로 증분 백업 (LOCAL_CREDENTIALS.txt·.lck·vmware*.log 자동 제외)
python scripts/storage_sync.py sync-cold --scope all --dry-run
python scripts/storage_sync.py sync-cold --scope evidence
python scripts/storage_sync.py sync-cold --scope reports
python scripts/storage_sync.py sync-cold --scope golden --case IR-01
```

---

## 7. 기술 면접·포트폴리오 설명 포인트

면접관이 **"이 DFIR 플랫폼에서 공격 행위 재현과 증거물 생성은 어떻게 자동화했나요?"**라고 질문할 때 근거 코드와 실측 결과로 설명할 수 있는 핵심 포인트입니다.

1. **Splunk Attack Range 수준의 플러그인 어댑터 무인 자동화**:
   - *"AI에게 공격 스크립트를 임의로 생성하게 하지 않고, 실무 Purple Team / Detection Engineering 표준에 맞춰 Stage 2를 플러그인 어댑터(`atomic` · `caldera` · `hook`)로 설계했습니다. `lab_pipeline.py build` 또는 `topology_pipeline.py build` 명령 한 번으로 Base VM 복제 → 정상 업무 노이즈 주입 → 공식 Red Canary Atomic Red Team / MITRE Caldera REST / 로컬 시나리오 훅 무인 실행 → RFC 3227 채증 → Splunk 적재 → 골든 VM 동결 → Google Drive 증분 백업까지 자동 완주합니다."*
2. **호스트 보안 · 무흔적(Zero-Footprint) YAML 실행 및 더미값 차단**:
   - *"Red Canary `atomic-red-team`(353개 기법)을 호스트 OS에 압축 해제하면 Windows Defender 오탐과 파일 삭제가 발생합니다. 이를 방지하기 위해 Tier-2 Warm에 공식 아카이브 zip을 SHA-256 고정 상태로 밀봉 보관하고, Windows 기본 실행(`execution_mode='direct'`)에서는 호스트가 YAML을 직접 파싱·인자 치환·더미 기본값(`Atomic Red Team`, `atomictest`, `/TN spawn`) 차단 검증 후 순수 `cmd.exe` 또는 단일 PowerShell 명령만 게스트에 실행합니다. 따라서 피해 VM의 `PowerShell/Operational 4104`·Sysmon·Prefetch·`$MFT`에 `Invoke-AtomicRedTeam.psm1` 로더 흔적이 전혀 남지 않으며, 호스트 측 `atomic_execution_log.csv`(UTC·GUID·명령 SHA-256)와 `build_provenance.json`으로 완전한 감사 추적을 유지합니다."*
3. **포렌식 무결성(RFC 3227)과 증거 오염 방지**:
   - *"단순 합성 로그가 아니라 실제 Windows/Linux 커널과 파일시스템이 만든 EVTX, Sysmon, Prefetch, Registry, Memory, PCAP을 채증합니다. `hybrid` 모드에서는 휘발성 RAM 덤프(`vmss2core`)를 최우선 수행하고, 트리아지 도구(`kape.exe`) 실행 전후를 `_dfir_pre_triage` 스냅샷으로 격리해 골든 VM 오염을 방지했습니다. 또한 실제 KAPE의 Deflate64 압축 한계를 `7za.exe` 안전 폴백으로 해결해 라이브 Windows Server 2022 E2E에서 14,000건 이상의 실제 이벤트를 무손실 파싱·검증했습니다."*
4. **초동 대응(`live_acquisition`)과 향후 AI 엔지니어링(`ai/`) 확장**:
   - *"분석가가 이미 수집된 증거만 보는 한계를 넘기 위해 포털에서 직접 Linked Clone 기동 → 원클릭 `RAM 채증(vmss2core)` → KAPE/FTK 수집 → `ingest_logs.py` 적재까지 수행하는 `live_acquisition` 모드를 구현했습니다. 아울러 이 파이프라인이 생산한 100% 실제 증거물과 Splunk 인덱스를 공통 기준선으로 삼아, 이후 `ai/` 단계에서 직접 구축할 MCP + LangGraph + Hybrid/GraphRAG 분석 에이전트와 Human 분석을 정량 비교(Eval)할 수 있도록 설계했습니다."*
