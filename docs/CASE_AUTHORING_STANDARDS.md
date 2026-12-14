# DFIR 케이스 제작 표준 및 안티-아티팩트(Anti-Artificiality) 체크리스트

이 문서는 `dfir-platform`에서 향후 모든 IR(침해사고 분석) 및 DF(디지털 포렌식) 케이스를 설계·구축·검증할 때 반드시 준수해야 하는 영구 제작 기준입니다.
실전 사건의 몰입감을 해치거나 "문제를 만들기 위해 인위적으로 실행한 흔적"이 포렌식 증거에 노출되는 것을 구조적으로 차단하는 것이 목적입니다.

---

## 1. 근거 및 출처 원칙 (IR 단일 보고서 · 3중 출처 표준)

모든 실전 IR 케이스는 `schemas/provenance.schema.json` 스키마를 통과해야 하며, 아래 3가지 공식 출처를 반드시 갖춰야 합니다.

1. **공식 CVE 및 벤더 보안 권고 (`cves`)**: NVD 공식 URL과 벤더 공식 보안 권고 URL, 영향 버전·패치 버전·CVSS·CISA KEV 여부 명시.
2. **공식 도구·모듈 출처 (`official_tool_references`)**: Rapid7 Metasploit Framework 공식 모듈 소스/문서, Red Canary Atomic Red Team 공식 테스트 ID 등 검증된 공개 프레임워크 출처 명시.
3. **단일 공인 침해사고 분석 보고서 1건 (`primary_incident_report`)**:
   - 후속 공격 체인(Post-Exploitation)은 임의로 창작하거나 여러 보고서를 섞어 짜깁기하지 않습니다.
   - 반드시 단일 공인 보고서 1건(예: CISA/FBI Joint CSA, DFIR Report, Mandiant 등)을 지정하고, 원문의 핵심 단계(예: Lateral Movement `T1021.001` 포함)를 빠뜨리지 않고 `chain_traceability_table`로 1:1 추적 가능하게 구현합니다.
   - 보안·안전상 랩에서 그대로 실행할 수 없는 실전 악성 바이너리(예: 실제 Mimikatz, 실제 암호화폐 채굴기)는 무해한 대체 아티팩트·행위로 치환하되, 그 차이를 `lab_adaptation` 표에 투명하게 명시합니다.
4. **스포일러 차단**:
   - 풀이 중에는 `public_cves` 번호까지만 선공개합니다(분석가가 NVD·벤더 권고를 직접 조사할 수 있도록 함).
   - `primary_incident_report`, `official_tool_references`, `chain_traceability_table`, 방어 관점 공격 노트(`attack_notes`), 핵심 개념서(`concepts.json`)는 모든 체크포인트 및 탐지 룰 통과 후 자동 해금됩니다(서버 측에서 잠금 상태 응답 시 내용 제외).

---

## 2. 100% 실제 실행 채증 원칙 (가짜 로그 주입 금지)

- EVTX, Sysmon, Prefetch, `$MFT`, 레지스트리, PCAP, JSON 로그를 텍스트로 수동 작성하거나 합성 주입하는 방식을 금지합니다.
- 모든 아티팩트는 격리된 `VMnet8` 가상 머신 내부에서 실제 프로세스 실행·네트워크 통신을 통해 OS 커널과 서비스가 직접 생성한 원시 파일(`.dmp`, KAPE `.zip`, `.pcap`, 서비스 로그, `@post-incident` 골든 VM)이어야 합니다.
- 단일 취약점(1막 Initial Access)으로 끝나는 구성을 금지합니다. 반드시 **침투 이후(Post-Exploitation) + 다중 호스트 측면 이동(보고서에 포함된 경우) + 95% 이상 정상 업무 노이즈 및 승인된 변경 티켓 기반 Red Herring**을 포함합니다.
- `FLAG{...}` 형식의 인위적 플래그를 금지하며, 실제 침해조사 산출물(해시 무결성, UTC 타임라인, IOC, Root Cause, Scope, MITRE ATT&CK, Splunk SPL 탐지 룰, IR 보고서)로만 검증합니다.

---

## 3. 시나리오 시각 현실감 및 시간 조작 무흔적 원칙

문제 제작 당시의 실제 호스트 시각(예: 평일 정오)이 증거에 그대로 드러나지 않도록 현실적인 침해 시간대(예: 새벽/야간 침투)를 적용하되, **시간 조작 행위 자체가 포렌식 증거에 남아서는 안 됩니다.**

1. **게스트 OS 내부 시간 변경 명령 금지**:
   - 실행 중인 Windows 게스트 내부에서 `Set-Date`, `date`, `time`, `w32tm /resync` 등을 호출하면 `Security.evtx Event ID 4616`(시스템 시간 변경), `System.evtx Event ID 1 (Kernel-General)`, `Sysmon EventCode=1/11`, `PowerShell/Operational 4104`에 시간 조작 흔적이 남습니다. 이 방식을 금지합니다.
2. **VMware 하드웨어 BIOS RTC (`rtc.startTime`) 방식 의무화**:
   - 전원 꺼짐(Powered-Off) 베이스 스냅샷(예: `clean-monitored`, `.vmem` 없음)에서 Linked Clone을 생성한 뒤, **VM 부팅 전** `.vmx` 파일에 아래 하드웨어 시계 설정을 기록합니다(`purple_session.py`의 `scenario_clock.start_utc`).
     - `tools.syncTime = "FALSE"`
     - `time.synchronize.continue / restore / resume.disk / shrink / tools.startup / tools.enable = "FALSE"`
     - `rtc.startTime = "<시나리오 UTC Unix Epoch>"`
   - 가상 머신은 부팅 틱 0부터 해당 시나리오 시각을 하드웨어 시계로 인식하므로 `Event ID 4616`과 `Kernel-General 1`이 **0건**입니다.
   - **외부 NTP 재동기화 원천 차단 (`network_mode: "hostonly"`)**: `VMnet8`(NAT)은 외부 인터넷으로 연결되어 Windows `w32time`이 부팅 직후 `time.windows.com`과 자동 동기화(`Event ID 52`)하며 현재 시각으로 되돌립니다. `scenario_clock`을 사용하는 케이스는 반드시 `network_mode: "hostonly"`(`VMnet1` `192.168.213.0/24` 완전 에어갭 격리)로 부팅해 외부 NTP·Windows Update 트래픽을 네트워크 계층에서 차단합니다.
3. **`$MFT` 타임라인 모순 및 Windows 커널 시계 하한 보호 금지**:
   - `scenario_clock.start_utc`는 반드시 해당 Base VM 스냅샷의 **최종 종료 시각**(예: `winserver2022-base` `@clean-monitored` 종료 시각 `2026-12-12T07:45Z`) **이후**의 날짜여야 합니다. 설치일 또는 스냅샷 종료 시각 이전으로 설정하면 시스템 파일이 미래에 생성되는 `$MFT` 모순이 발생하거나 Windows 커널이 스냅샷 종료 시각으로 시계를 강제 보정합니다.
4. **다중 호스트 및 PCAP 시계 정합성 유지**:
   - Phase B(`finalize`)에서 지연 기동(`boot_phase: "finalize"`)되는 2차 피해 호스트(예: `srv-int01`)는 부팅 전 `rtc_base_epoch + (현재 호스트 시각 - Phase A 시작 호스트 시각)`으로 `rtc.startTime`을 계산해 적용합니다.
   - `pktmon` ETW 커널 패킷 캡처 실행 도중에는 게스트 시계를 임의로 점프시키지 않아 PCAP 타임스탬프와 양쪽 호스트 EVTX 간 Clock Skew를 0초 수준으로 유지합니다.

---

## 4. 문제 제작 흔적(Authoring Artifacts) 제거 및 경로 현실화 체크리스트

케이스 채증 완료 후 분석가 시점에서 `Sysmon`, `Security`, `PowerShell 4104`, `Prefetch`, `$MFT`, `Tasks XML`, `Volatility 3`를 검증할 때 아래 항목을 **전수 통과**해야 합니다.

| 점검 항목 | 금지 패턴 (분석 몰입감 저해 / 제작 흔적) | 올바른 실전 기준 |
| --- | --- | --- |
| **임시 경로 실행** | 정상 업무·유지보수 스크립트를 `C:\Windows\Temp\` 또는 `C:\Users\Public\`에서 실행 | 정상 IT 운영 스크립트는 `C:\CorpOps\Scripts\DailyOpsMaintenance.ps1`, 서버 배포는 `C:\CorpOps\Deploy\` 등 고정 운영 경로 사용 |
| **스크립트 내부 주석·문자열** | `# Benign baseline noise plan`, `seed=101`, `rounds=2`, `aa22320a`, `emulation`, `dfir`, `purple`, `test` | 실제 기업 운영 스크립트 주석(변경 티켓 `CHG-YYYY-NNNN` 포함) 또는 실제 침해 구성 파일 형식 사용 |
| **래퍼·환경변수 노출** | `C:\Windows\Temp\dfir_hook_*\run_wrapper.ps1`, `$env:DFIR_CASE_ID`, `$env:DFIR_NODE_*` | 불필요한 `run_wrapper.ps1` 미생성(환경변수·인자 없을 때 직접 실행), `DFIR_*` 환경변수 게스트 주입 금지 |
| **Atomic Red Team 더미값** | `Invoke-AtomicRedTeam.psm1`, `Atomic Red Team`, `atomictest`, `/TN spawn`, `C:\AtomicRedTeam` | `stage2_runners.py` 기본값 `execution_mode="direct"`(호스트 측 YAML 해석 + 더미값 차단 가드) 사용 |
| **시드 번호·자동화 명명** | `corp_routine_101.ps1`, `dfir_pcap`, `purple-ir-01` 등 게스트 내부 노출 | 게스트 내부 파일명은 일반 운영/시스템 파일명 사용(`DailyOpsMaintenance.ps1`, `C:\ProgramData\NetDiag\capture`) |
| **정상 vs 악성 경로 대비** | 정상과 악성이 모두 같은 `Temp` 경로를 쓰거나 둘 다 비현실적 경로 사용 | 정상 운영(`C:\CorpOps\`, `C:\CorpGateway\scripts\`, `CHG-*`) vs 침해 스테이징(`C:\ProgramData\RuntimeBroker\` 등)의 명확한 실무 대비 |
| **시간 변경 이벤트** | `Security 4616`, `Kernel-General 1`, `_dfir_set_clock.ps1` | VMware `.vmx` `rtc.startTime` 사용으로 시간 변경 이벤트 0건 |

---

## 5. 로컬 자원(32 GB RAM / Hot SSD 30 GB) 최적화 원칙

- **동시 실행 VM 최대 2대 (8 GB RAM) 상한 유지**:
  - 다중 피해 호스트(예: 경계 서버 → 내부 서버 Lateral Movement) 구축 시에도 3대를 동시에 띄우지 않습니다.
  - Phase A(`start`): 경계 피해 VM + Kali 공격 VM (2대)
  - Phase B(`finalize`): Kali를 먼저 종료·삭제해 RAM 4 GB·SSD를 회수한 뒤, `boot_phase: "finalize"` 내부 피해 VM을 기동(경계 VM + 내부 VM = 2대)하여 실제 측면 이동을 수행합니다.
- **호스트별 순차 채증 및 즉시 Warm(`D:`) 이관**:
  - 다중 호스트 채증 시 `pre-incident-baseline` 스냅샷 삭제 → RAM 덤프 → KAPE/로그 수집 → `@post-incident` 골든 VM 동결(`D:`) → Splunk 적재 → `D:\DFIR-Platform\evidence-vault\` 즉시 아카이브 및 Hot 정리 → 해당 Hot VM 삭제 순으로 호스트 1대씩 완료해 `C:` 피크 점유를 최소화합니다.
- **3-Tier 스토리지 및 민감 정보 분리**:
  - 대용량 증거물(`.dmp`, `.E01`, `.pcap`, `.vmdk`)과 로컬 자격 증명(`LOCAL_CREDENTIALS.txt`, `.env`, `local.yml`)은 절대 Git에 커밋하지 않으며, 런타임에 주입한 비밀번호는 `build_provenance.json` 저장 전 `<REDACTED>`로 자동 마스킹합니다.

---

## 6. 학습 가이드·개념 노트·소통 원칙

- **인과관계 기반 가이드**: 증거가 갑자기 등장하지 않도록, 이전 단계에서 확인한 단서(IP, PID, 파일 경로, 이벤트 ID)가 다음 단계 조사 대상으로 논리적으로 연결되게 작성합니다.
- **방어 관점 학습 강화**: 각 케이스의 `concepts.json`에는 `attack_notes`(공격 메커니즘, 포렌식 아티팩트 매핑, 탐지 전략·우회 주의점, 완화 조치, 실무·면접 Q&A)와 핵심 개념서를 함께 제공합니다.
- **설명 스타일**: 모든 문서와 응답에서 비유를 사용하지 않고 사실적이고 직접적인 기술 용어로 설명합니다.
