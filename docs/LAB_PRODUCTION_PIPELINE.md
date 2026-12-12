# Full-Stack IR Lab Production Pipeline Architecture (`separation-of-concerns-hitl-v1`)

본 문서는 `dfir-platform`("쑥갓 농장 / Ssukgat Farm")에서 **임의의 실전 침해사고(IR) 케이스를 무한히 제작·채증·검증·배포하는 핵심 아키텍처**와 표준 운영 절차(SOP), 그리고 AI 엔지니어링 연계 구조를 정의합니다.

---

## 1. 설계 배경 및 핵심 원칙

### 1.1 왜 합성 로그가 아닌 Full-Stack VM 기반 실증 파이프라인인가?
단순 스크립트로 가짜 JSON 로그 몇 줄만 생성하는 방식은 다음 한계를 가집니다.
- **아티팩트 불일치**: Windows Security/Sysmon EVTX, `C:\Windows\Prefetch\*.pf`, `$MFT`, Registry 하이브(`SYSTEM`/`SOFTWARE`/`SAM`/`DEFAULT`/`NTUSER.DAT`), `.lnk`, 휘발성 메모리(`.dmp`), 네트워크 패킷(`.pcap`) 간 타임스탬프·PID·inode·해시 정합성이 깨집니다.
- **실무 도구 학습 불가**: `FTK Imager`, `KAPE`, `Eric Zimmerman Tools`, `Hayabusa`, `Volatility 3`, `Wireshark`, `Splunk SPL`을 교차 검증하는 실전 IR 역량을 기를 수 없습니다.

### 1.2 책임 분리(Separation of Concerns) & AI 안전 경계 설계
본 플랫폼은 **책임 있는 보안 연구(Responsible Security Research)**와 **생성형 AI의 안전 경계(AI Safety Boundary)**를 구조적으로 준수하기 위해, 케이스 제작 수명주기를 **자동화 가능한 방어·인프라 영역**과 **Human-in-the-Loop(HITL) 공격 재현 영역**으로 명확히 분리합니다.

| 영역 | 담당 주체 | 책임 범위 |
|---|---|---|
| **Stage 0: 격리 랩 프로비저닝** | 플랫폼 자동화 (`vm_manager.py`, `lab_pipeline.py`) | 멀티 OS Base VM Linked Clone 생성, VMCI·클립보드 설정, 격리 네트워크(`VMnet1`/`VMnet8`) 부팅, VMware Tools RPC 대기 |
| **Stage 1: 시나리오 정상 업무 노이즈 주입** | 플랫폼 자동화 + AI 학습 모듈 (`noise_generator.py`, `schemas/noise_spec.schema.yaml`) | 직무 페르소나별 정상 문서·백업·바로가기·진단 실행 및 승인된 변경 티켓(`approved_change_tickets`) 기록, `pre-incident-baseline` 스냅샷 고정 |
| **Stage 2: 공격 행위 재현 (HITL Gate)** | **Human Operator (분석가·제작자)** | **AI가 공격 코드·페이로드를 생성하거나 자동 실행하지 않음.** 상태 머신이 `AWAITING_HUMAN_SIMULATION`에서 정지하며, 제작자가 격리된 랩에서 공개 CVE/보안 연구 자료(NVD, 공식 어드바이저리 등)를 근거로 수동 재현 |
| **Stage 3: RFC 3227 원클릭 풀스택 채증** | 플랫폼 자동화 (`capture_lab_ir.py`, `acquire.py`) | 휘발성 순서(RAM → `_dfir_pre_triage` 스냅샷 격리 → KAPE/Native/Linux 트리아지 → 격리 스냅샷 복원·삭제 → PCAP/디스크 스테이징 → 골든 VM 동결) 준수 |
| **Stage 4: SIEM 정규화 적재** | 플랫폼 자동화 (`ingest_logs.py`) | 실제 채증된 `.evtx` / KAPE `.zip` (`EvtxECmd.exe`) 및 Linux `/var/log` `.tar.gz`(Apache/Syslog/Audit)을 Splunk HEC에 정규화 적재 |
| **Stage 5: 3-Tier 아카이빙·계보 고정** | 플랫폼 자동화 (`storage_sync.py`, `lab_pipeline.py`) | MD5/SHA-256 Chain of Custody 생성, Tier-2 Warm(`D:\DFIR-Platform`)·Tier-3 Cold(Google Drive) 아카이빙, `case_manifest.yaml` 스키마 검증, `build_provenance.json` 계보 저장, `C:\dfir-hot` 0 GiB 회수 |

---

## 2. 6단계 유한 상태 머신(Finite State Machine) 아키텍처

```mermaid
flowchart LR
    S0["Stage 0: INIT -> PROVISIONED\n(vm_manager.py Linked Clone + Boot)"] --> S1["Stage 1: BASELINE_READY\n(noise_generator.py + pre-incident-baseline 스냅샷)"]
    S1 --> S2["Stage 2: AWAITING_HUMAN_SIMULATION\n(Human-in-the-Loop Gate / 격리 랩 수동 재현)"]
    S2 -- "재시도 필요 시\nreset-baseline" --> S2
    S2 -- "finalize 실행" --> S3["Stage 3: RFC 3227 채증\n1) RAM(vmss2core)\n2) _dfir_pre_triage 스냅샷\n3) KAPE/Linux 수집\n4) 스냅샷 복원·삭제\n5) Golden VM 동결"]
    S3 --> S4["Stage 4: SIEM 정규화 적재\n(ingest_logs.py -> Splunk HEC)"]
    S4 --> S5["Stage 5: ACQUIRED -> PUBLISHED\n(storage_sync.py + case_manifest.yaml\n+ build_provenance.json)"]
```

### 2.1 채증 도구로 인한 증거 오염 방지(Anti-Contamination) 설계
`hybrid` 모드(오프라인 사전 채증 증거물 + 라이브 골든 VM 동시 제공)에서 `kape.exe`나 네이티브 수집 스크립트를 라이브 VM 내부에서 실행하면, 수집 도구 자체가 `Prefetch`(`KAPE.EXE-*.pf`)와 `Security`/`Sysmon` 이벤트 로그에 흔적을 남깁니다.

이를 방지하기 위해 `capture_lab_ir.py`는 다음 순서를 강제합니다.
1. **RFC 3227 휘발성 순서 준수**: 호스트 내부를 건드리는 트리아지 수집보다 **휘발성 RAM 덤프(`acquire.py memory` / `vmss2core`)를 먼저 실행**합니다.
2. **`_dfir_pre_triage` 스냅샷 격리**: 트리아지 수집 직전에 임시 스냅샷 `_dfir_pre_triage`를 촬영하고, 수집 완료 직후 `finally` 블록에서 `_dfir_pre_triage`로 복원 및 삭제한 뒤 골든 VM을 동결합니다. 결과적으로 골든 VM(`post-incident` 스냅샷)에는 수집 도구 흔적이 전혀 남지 않습니다.
3. **PowerShell 실행 정책 정렬**: `noise_generator.py`와 `collect_windows_triage()` 모두 `-ExecutionPolicy Bypass`나 `-EncodedCommand` 대신 `-ExecutionPolicy RemoteSigned`를 사용하여 방어 탐지 룰(`dfir_base`)의 불필요한 오탐을 방지합니다.
4. **부팅 중 계정 잠금 방지**: `lab_pipeline.py`의 `wait_for_guest_rpc()`는 `vmrun checkToolsState`가 `running`에 도달한 이후에만 인증 호출(`listProcessesInGuest`)을 수행하므로, 부팅 도중 반복 실패로 인한 Windows 계정 잠금을 방지합니다.

---

## 3. 3가지 실전 채증 모드 (`acquisition_mode`)

포털(`schemas/case_manifest.schema.yaml`, FastAPI, React UI)과 채증 엔진(`capture_lab_ir.py`, `lab_pipeline.py`)은 학습 목적에 따라 3가지 모드를 일관되게 지원합니다.

| 모드 | 오프라인 사전 증거물 | 라이브 골든 VM | 분석가 수행 범위 | 적합한 훈련 유형 |
|---|---|---|---|---|
| **`pre_acquired`** | KAPE/Linux 트리아지, RAM, PCAP, 디스크, Splunk 인덱스 제공 | 미제공 | 이미 채증된 원시 증거물과 Splunk를 분석하는 데 집중 | 대규모 로그/메모리/디스크 심층 분석, 디포전 2급 실기형 |
| **`live_acquisition`** | 호스트 아티팩트·RAM 미제공 (선택적 게이트웨이 PCAP만 허용) | `post-incident` 골든 VM 제공 + 포털 `라이브 현장 채증 모드` 가이드 | **분석가가 직접 라이브 VM에 접속해 `RAM 채증(vmss2core)` → KAPE/FTK Imager/UAC 수집 → `ingest_logs.py` 적재 → 분석까지 전 과정 수행** | 초동 대응(First Responder), 현장 증거 수집 및 Chain of Custody 훈련 |
| **`hybrid`** | 사전 채증 증거물 제공 | `post-incident` 골든 VM 동시 제공 | 오프라인 증거물로 심층 분석하면서 필요 시 라이브 VM 내부 상태 직접 대조 | 종합 엔터프라이즈 IR 시나리오 (`IR-00` 등) |

---

## 4. 모듈 구성 및 인터페이스 명세

| 파일 | 역할 | 주요 진입점 / 산출물 |
|---|---|---|
| [`lab/orchestrator/lab_pipeline.py`](../lab/orchestrator/lab_pipeline.py) | 6단계 상태 머신 오케스트레이터 & 세션 원장 관리 | `init`, `status`, `reset-baseline`, `finalize`, `abort` / `session_ledger.json`, `build_provenance.json` |
| [`lab/orchestrator/noise_generator.py`](../lab/orchestrator/noise_generator.py) | 선언적 페르소나 스펙 기반 정상 업무 노이즈 엔진 | `run`, `validate-spec`, `persona-prompt` / `baseline_noise_manifest.json` |
| [`schemas/noise_spec.schema.yaml`](../schemas/noise_spec.schema.yaml) | JSON Schema Draft 2020-12 노이즈 스펙 공식 스키마 | `additionalProperties: false`, 허용 경로·확장자·진단 명령 엄격 검증 |
| [`examples/noise_specs/`](../examples/noise_specs/) | Windows 파일서버 / Linux DMZ 웹서버 정상 노이즈 예제 스펙 | `enterprise_fileserver_q4.yaml`, `dmz_linux_webapp.yaml` |
| [`lab/orchestrator/capture_lab_ir.py`](../lab/orchestrator/capture_lab_ir.py) | RFC 3227 풀스택 채증·골든 VM 동결·카탈로그 갱신·매니페스트 패키저 | `capture`, `pcap-helper` / KAPE `.zip`, Linux `.tar.gz`, `.dmp`, `case_manifest.yaml` |
| [`lab/orchestrator/ingest_logs.py`](../lab/orchestrator/ingest_logs.py) | 호스트 아티팩트 → Splunk HEC 정규화 적재기 | `.evtx`, KAPE `.zip`(`EvtxECmd.exe`), Linux `.tar.gz`(Apache/Syslog/Audit), 혼합 작업 디렉터리(`mixed_dir`), `.jsonl` |
| [`portal/backend/routers/lab.py`](../portal/backend/routers/lab.py) | 포털 라이브 VM 제어 & 원클릭 RAM 채증 API | `POST /api/lab/vms/{instance_name}/acquire-memory` (`vmss2core` + Volatility 3 검증) |

---

## 5. 표준 운영 절차 (SOP Runbook)

새 실전 IR 케이스(예: `IR-02`)를 처음부터 끝까지 제작하는 정확한 CLI 절차입니다.

### Step 1. (선택) 시나리오 맞춤 정상 노이즈 스펙 작성 또는 AI Structured Output 생성
```powershell
# 기존 예제 스펙 검증
python lab/orchestrator/noise_generator.py validate-spec --spec examples/noise_specs/enterprise_fileserver_q4.yaml

# AI 학습용 프롬프트 + 스키마 템플릿 생성 (로컬 sLM / Structured Outputs 검증 루프 실습용)
python lab/orchestrator/noise_generator.py persona-prompt `
  --brief "Q4 정산 기간 내부 파일서버 정상 백업 및 회계 파일 관리" `
  --os windows --department "IT Infrastructure"
```

### Step 2. Stage 0–2 실행: Base VM 복제 + 정상 노이즈 주입 + `pre-incident-baseline` 스냅샷 고정
```powershell
# (선택) 사전 드라이런으로 템플릿·스펙·상태 전이 검증
python lab/orchestrator/lab_pipeline.py init `
  --case IR-02 --template winserver2022-base --mode hybrid `
  --noise-spec examples/noise_specs/enterprise_fileserver_q4.yaml `
  --public-cve CVE-2021-42013 --dry-run

# 실제 실행 (완료 후 AWAITING_HUMAN_SIMULATION 상태에서 정지)
$env:DFIR_GUEST_PASSWORD = "DfirLab2026!"
python lab/orchestrator/lab_pipeline.py init `
  --case IR-02 --template winserver2022-base --mode hybrid `
  --title "신규 침해사고 시나리오 제목" `
  --noise-spec examples/noise_specs/enterprise_fileserver_q4.yaml `
  --public-cve CVE-2021-42013 --gui
```

### Step 3. Stage 2 (Human-in-the-Loop Gate): 격리 랩에서 수동 시나리오 재현
1. 열린 VMware Workstation 콘솔(격리 네트워크 `VMnet8`/`VMnet1`)에서 제작자가 공개 CVE·보안 연구 자료를 바탕으로 침해 행위를 직접 재현합니다.
2. 필요 시 별도 터미널이나 Linux 게이트웨이 VM에서 패킷을 캡처합니다(`python lab/orchestrator/capture_lab_ir.py pcap-helper --list-interfaces --case IR-02`로 명령어 확인).
3. 실수가 있거나 깨끗한 직전 상태로 되돌리고 싶다면 `pre-incident-baseline`으로 즉시 복원합니다.
```powershell
python lab/orchestrator/lab_pipeline.py reset-baseline --case IR-02 --gui
```

### Step 4. Stage 3–5 실행: RFC 3227 원클릭 채증 · Splunk 적재 · 골든 VM 동결 · 아카이빙
```powershell
# 하이브리드 케이스 패키징 예시 (RAM -> 스냅샷 격리 -> KAPE -> Splunk 적재 -> 골든 VM -> Warm 아카이브 -> 작업 VM 정리)
python lab/orchestrator/lab_pipeline.py finalize `
  --case IR-02 --triage-method kape --kape-target "!SANS_Triage" `
  --capture-memory --verify-vol3 `
  --ingest-splunk --archive --write-manifest --destroy-work-vm

# 라이브 현장 채증 전용 케이스(live_acquisition)로 패키징할 경우:
# init 시 --mode live_acquisition을 지정하고, finalize에서 --archive --write-manifest --destroy-work-vm 실행
# (호스트 KAPE/RAM 수집을 건너뛰고 골든 VM 동결 + live_acquisition_guide 자동 생성)
```

### Step 5. 풀이 후 공개 출처(`provenance.json`) 등록 및 Hot 스토리지 확인
1. `cases/IR-02/provenance.json`에 참고한 공개 어드바이저리/NVD/분석 보고서 출처를 기록합니다(포털에서는 풀이 완료 전까지 잠금 상태로 보호됨).
2. 작업 완료 후 `python scripts/storage_sync.py status`로 `C:\dfir-hot` 사용량이 `0 / 30 GiB`로 회수되었는지 확인합니다.

---

## 6. AI 엔지니어링 학습 연계 구조 (상용 API 래퍼 지양)

본 파이프라인은 단순한 상용 LLM 원클릭 호출이 아니라, **사용자가 AI 엔지니어링 기법을 직접 구현·실험·평가할 수 있는 인터페이스**로 설계되었습니다.

1. **Structured Outputs + 결정적 검증 루프 (`ai/` Level 1–2 확장)**:
   - `noise_generator.py persona-prompt`와 `schemas/noise_spec.schema.yaml`을 활용해 모델(로컬 sLM 또는 오픈웨이트 모델)이 시나리오 브리프에서 정상 페르소나 JSON을 생성하면, `validate_noise_spec()`가 허용 경로·확장자·메타문자 위반을 정량 검출하고 오류 피드백으로 자가 수정(Self-Correction Retry Loop)하는 파이프라인을 직접 구현·측정할 수 있습니다.
2. **Human vs AI 동일 기준선 벤치마크 (`ai/` Level 1–3)**:
   - 본 파이프라인이 생성한 100% 실제 원시 증거물(`.zip`, `.tar.gz`, `.dmp`, `.pcap`)과 Splunk 인덱스를 대상으로, **사용자의 수동 DFIR 분석 결과**와 **직접 구현한 MCP + LangGraph + Hybrid/GraphRAG 분석 에이전트 결과**를 동일한 `ground_truth.json`과 `build_provenance.json` 기준으로 비교·평가합니다.
3. **데이터셋 누적 및 Colab QLoRA 파인튜닝 (`ai/` Level 4)**:
   - 케이스 제작 시 축적되는 `build_provenance.json`, 정상 노이즈 매니페스트, 정규화된 Splunk 이벤트, IR 보고서를 Tier-3 Google Drive(`ai-datasets/`)에 누적하여 향후 도메인 특화 sLM 파인튜닝 및 트리아지 분류기 학습 데이터로 활용합니다.

---

## 7. 기술 면접·포트폴리오 설명 포인트

면접관이 **"침해사고 시나리오와 증거 데이터는 어떻게 만들었나요? AI가 공격 코드를 짜준 건가요?"**라고 질문할 때 근거 코드와 함께 설명할 수 있는 핵심 포인트입니다.

1. **AI 안전 경계와 책임 분리 아키텍처**:
   - *"생성형 AI에게 공격 코드나 자동 침투를 맡기지 않고, 6단계 상태 머신(`lab_pipeline.py`)으로 인프라·정상 노이즈·채증·적재·계보 기록을 자동화하되 공격 재현만 명시적인 `AWAITING_HUMAN_SIMULATION` Human-in-the-Loop 게이트로 분리했습니다. 모든 케이스에는 `ai_offensive_code_used: false`와 베이스 스냅샷·노이즈 스펙 해시·시간 윈도우가 기록된 `build_provenance.json`이 생성됩니다."*
2. **포렌식 무결성(RFC 3227)과 증거 오염 방지**:
   - *"단순 합성 로그가 아니라 실제 Windows/Linux VM 커널과 파일시스템이 만든 Prefetch, EVTX, Registry, Memory, PCAP을 채증합니다. 특히 `hybrid` 모드에서는 RAM 덤프를 최우선 수행하고(RFC 3227), 트리아지 수집 전후를 `_dfir_pre_triage` 임시 스냅샷으로 격리해 수집 도구(`kape.exe`) 자체가 골든 VM 아티팩트를 오염시키지 않도록 설계했습니다."*
3. **실무 초동 대응(`live_acquisition`)부터 사전 채증(`pre_acquired`)까지 포괄**:
   - *"분석가가 이미 수집된 증거만 보는 한계를 넘기 위해, 포털에서 직접 Linked Clone을 띄우고 `RAM 채증(vmss2core)` → KAPE/FTK 수집 → `ingest_logs.py` 적재까지 수행하는 `live_acquisition` 모드를 스키마·API·UI 전 계층에 구현했습니다."*
4. **AI를 도구가 아닌 엔지니어링 학습 대상으로 통합**:
   - *"정상 업무 노이즈 생성도 단순 텍스트 프롬프트가 아니라 JSON Schema(`noise_spec.schema.yaml`) + 엄격한 Allowlist Validator(`validate_noise_spec`)를 두어, 향후 로컬 sLM의 Structured Outputs 검증 루프와 MCP/LangGraph 자율 DFIR 에이전트 평가(Eval)로 자연스럽게 확장되도록 설계했습니다."*
