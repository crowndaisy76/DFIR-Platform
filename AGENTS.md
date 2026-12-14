# Project Rules & Persistent Context (`dfir-platform`)

이 프로젝트는 기간이 정해져 있지 않고 **장기적으로 꾸준히 관리·확장하는 개인 Real-World DFIR(침해사고 분석) & AI Security 플랫폼**입니다.
이 프로젝트에서 열리는 모든 대화는 아래 원칙, 환경, 진행 상태를 기본 컨텍스트로 삼습니다.

---

## 1. 핵심 목표 & 리소스 배분 원칙

- **궁극적 비전**: 드림핵 / Hack The Box(Sherlocks)처럼 다양한 실전 침해사고를 직접 분석할 수 있는 플랫폼을 구축·운영하며, 장기적으로는 외부 서버 배포 및 온디맨드 라이브 VM 인스턴스까지 확장. (당장은 로컬 웹서버 + 로컬 랩 중심)
- **노력 배분**:
  - **웹 UI / CRUD (10%)**: AI 코딩으로 최소 기능만 빠르게 구현. 웹 프론트/백엔드 완성도에 과도한 시간을 쓰지 않는다.
  - **실전 보안 솔루션 구축 · 공격 · DFIR / 디포전 2급 실기 분석 (45%)**: 채용 JD(국내/글로벌 CERT·DFIR·SOC) 공통 요구 역량과 디지털포렌식전문가 2급 실기 도구를 직접 손으로 경험.
  - **깊이 있는 AI 엔지니어링 학습 & 구현 (45%)**: 단순 API 챗봇이 아닌 MCP · LangGraph Agent · Hybrid/GraphRAG · Multi-Agent · Eval-Driven Development · QLoRA/ML을 단계적으로 직접 학습·구현.

## 2. 절대 준수 설계 원칙 (Do / Don't)

- **Don't — 기존 프로젝트 억지 연결 금지**: 이전 탐지 프로젝트나 `eBPF` 같은 기술을 억지로 끼워 넣지 않는다.
- **Don't — 가짜 웹 포렌식 / CTF식 설계 금지**:
  - 웹 UI에서 이미 파싱된 요약 정보만 보여주지 않는다. 반드시 **원시 증거물(`.E01`, `.mem`, `KAPE.zip`, `.pcap`)**과 **실제 보안 솔루션(Splunk 등)**을 제공해 `FTK Imager`, `Autopsy`, `KAPE`, `Volatility 3`, `HxD`, `Wireshark`, `Splunk SPL` 등 실무 도구를 직접 쓰게 한다.
  - `FLAG{...}` 같은 인위적 플래그 금지. 실제 침해조사 산출물(해시 무결성, UTC 타임라인, IOC, Root Cause, Scope, MITRE ATT&CK, SPL 쿼리, IR 보고서)로 검증한다.
  - Log4j / React2Shell 같은 단일 취약점 분석으로 끝내지 않는다. 취약점은 **1막(Initial Access)**일 뿐이며, 침투 이후(Post-Exploitation) + 결손 증거 + 95% 이상 정상 노이즈/Red Herring이 필수다.
- **Do — Offline + Live VM Hybrid 설계**:
  - 모든 케이스는 `schemas/case_manifest.schema.yaml`에 따라 **오프라인 원시 증거**와 **침해 직후 동결 골든 이미지 기반 라이브 VM 인스턴스**(로컬: VMware Linked Clone / 향후 배포: KVM-QCOW2 Backing File + Guacamole/WireGuard)를 모두 수용한다.
- **Do — 3-Tier 스토리지 & Google Drive 지속 백업 규칙 엄수**:
  - 활성 구축·분석은 성능을 위해 반드시 NVMe SSD(`C:\dfir-hot\`, 30GB 상한, `MAX_PATH` 방지용 짧은 경로)에서 수행한다.
  - 작업 완료 후 대용량 산출물(`.E01`, `.mem`, VM 골든 이미지, `.pcap`, Splunk 백업)은 반드시 `D:\DFIR-Platform\`(Warm)으로 아카이브하고, `python scripts/storage_sync.py sync-cold`로 Google Drive `DFIR-Platform`(Cold)에 **지속적으로 증분 백업**한 뒤 `C:\dfir-hot\`을 비운다. (`LOCAL_CREDENTIALS.txt`·`.env`·`local.yml` 등 민감 파일은 클라우드 백업 및 Git에서 자동 제외한다.)
  - 대용량 증거물/VM 파일은 절대 Git 레포에 커밋하지 않는다(`.gitignore` 준수).
- **Do — IR 단일 보고서 · 3중 출처 원칙 (`schemas/provenance.schema.json`)**:
  - 모든 실전 IR 케이스의 `provenance.json`은 반드시 3가지 공식 출처를 갖춰야 한다: ① **공식 CVE 및 벤더 보안 권고**(NVD + Vendor Advisory), ② **공식 도구·모듈 출처**(Rapid7 Metasploit Framework 모듈 소스/문서, Atomic Red Team 등), ③ **단일 공인 침해사고 분석 보고서 1건(`primary_incident_report`)**(예: CISA/FBI Joint CSA, DFIR Report, Mandiant 등).
  - 후속 공격 체인(Post-Exploitation)은 임의로 지어내거나 여러 보고서를 섞어 짜깁기하지 않고, 반드시 지정한 **단일 핵심 보고서**에 기록된 단계·TTP(Lateral Movement 포함)를 `chain_traceability_table`로 1:1 추적 가능하게 구현한다.
- **Do — 케이스 제작 현실감 & 안티-아티팩트 원칙 (`docs/CASE_AUTHORING_STANDARDS.md` 필수 준수)**:
  - **시간 조작 무흔적**: 문제 제작 시각 대신 현실적인 침해 시간대를 적용하되, 게스트 내부 `Set-Date` 실행을 금지한다(`Security 4616`·`Kernel-General 1` 차단). 반드시 전원 꺼짐 스냅샷 부팅 전 VMware `.vmx` 하드웨어 BIOS 시계(`rtc.startTime` + `time.synchronize.* = "FALSE"`)로 설정하며 Base VM 설치일보다 과거로 설정하지 않는다.
  - **문제 제작 흔적 제거**: 게스트 내부 파일명·경로·주석·환경변수에 `DFIR_CASE_ID`, `dfir_hook_*`, `run_wrapper.ps1`, `Benign baseline noise plan`, `seed=*`, `emulation`, `purple`, `aa22320a` 같은 제작 흔적을 남기지 않는다. 정상 IT 운영 스크립트는 `C:\Windows\Temp\`가 아닌 고정 운영 경로(`C:\CorpOps\Scripts\`, `C:\CorpOps\Deploy\`)에 배치해 공격자 스테이징 경로(`C:\ProgramData\RuntimeBroker\` 등)와 실무 그대로 대비시킨다.
  - **자원 최적화 다중 호스트**: 동시 실행 VM을 2대(8 GB RAM) 이하로 유지하기 위해 Phase B(`finalize`)에서 공격자 VM을 먼저 삭제한 뒤 내부 타겟(`boot_phase: "finalize"`)을 기동해 실제 Lateral Movement를 수행하고, 호스트별 순차 채증·즉시 Warm(`D:`) 이관·Hot VM 삭제로 SSD 점유를 최소화한다.
  - 상세 전수 체크리스트는 `docs/CASE_AUTHORING_STANDARDS.md`를 매 케이스 제작 전후로 반드시 확인한다.
- **Do — 무흔적(Zero-Footprint) Windows Atomic 실행 및 더미값 차단**:
  - `lab/orchestrator/stage2_runners.py`의 Windows Atomic 실행은 기본값 `execution_mode="direct"`(호스트 측 YAML 해석 + `cmd.exe` / 단일 명령 PowerShell 직접 실행 + 더미 기본값 차단 가드)를 사용해 피해 VM의 `PowerShell/Operational 4104`·Sysmon·Prefetch·`$MFT`에 `Invoke-AtomicRedTeam.psm1` 또는 테스트 더미 문자열(`Atomic Red Team`, `atomictest`, `/TN spawn`)이 남지 않게 한다.
- **Do — 설명 스타일 원칙**:
  - 사용자에게 기술 개념·아키텍처·분석 내용을 설명할 때 **비유를 사용하지 않고** 직관적·사실적 기술 언어로 설명한다.

---

## 3. 실제 호스트 환경 & 기설치 자산 (상세 경로는 `config/storage.yaml`, `config/images_catalog.yaml` 참조)

- **하드웨어**: Intel Core Ultra 7 255H (16코어) · **32GB RAM** · Windows 11 Pro · Intel Arc 140T 통합 GPU (NVIDIA 외장 GPU 없음 -> 딥러닝/파인튜닝은 **Google Drive 20TB + Google Colab GPU** 연계)
- **3-Tier 스토리지 & 도구 분리**:
  - **Code Repo**: `C:\Users\gksgm\.gemini\antigravity\scratch\dfir-platform` (Python `.venv` + `pytest` 77개)
  - **Tier 1 (Hot, NVMe SSD, ~75GB 여유)**: `C:\dfir-hot\{active-vms, active-analysis, splunk-data, staging}` (30GB 상한, 작업 완료 후 비움)
  - **Tier 2 (Warm, WD My Passport 5TB USB HDD, ~3.14TB 여유)**: `D:\DFIR-Platform\{base-templates, golden-images, evidence-vault, splunk-exports, ai-datasets, iso}` + 휴대용 분석 도구 **`D:\Tools`** (`C:\Tools` 제거 완료)
  - **Tier 3 (Cold, Google Drive 20TB, ~20.1TB 여유)**: 루트 `DFIR-Platform` (`1KaxUGFGTydZcFsSeHIEG8vkAh6vNfmTk`) 및 하위 6개 폴더 (`config/storage.yaml`에 ID 저장 및 검증 완료)
- **가상화 / 컨테이너 / 네트워크**:
  - **VMware Workstation 26** (`vmware.exe`, `vmrun.exe`, `vmrest.exe`, `vmss2core.exe`) — `VMnet8` NAT(`10.10.10.1/24`), `VMnet1` Host-Only(`192.168.213.1/24`)
  - **WSL2 Ubuntu (`.wslconfig`: `memory=8GB`, `processors=6`, `swap=2GB`, `nat`) + Docker `29.9.2`**:
    - 공용 **`dfir-splunk` (Splunk Enterprise 10.6.2.5)** (`http://localhost:8000`, REST `8089`, HEC `8088`, UF `9997`, Syslog `5140`, `dfir_base` 기본 탐지 룰 7종, `vmware-ingress.ps1` 포트 전달 적용 완료)
    - 공용 **`dfir-caldera` (MITRE Caldera v5.2.0)** (`http://127.0.0.1:8888`, 11개 플러그인, 29 Adversaries, 1,838 Abilities, `lab/caldera/`)
  - **멀티 OS Base VM 풀 (`config/images_catalog.yaml`, 즉시 Linked Clone 가능 Base VM 10종)**:
    - **Windows Base VM 3종 (`D:\DFIR-Platform\base-templates\`, `clean-unmonitored` + `clean-monitored` 스냅샷)**: `win10-22h2-base`, `winserver2022-base`, `win11-25h2-base` (로컬 자격 증명은 `D:\DFIR-Platform\base-templates\LOCAL_CREDENTIALS.txt`)
    - **Linux Base VM 7종 (`clean-base` 스냅샷)**: 공격자용 **`kali-rolling-base` (`D:\DFIR-Platform\base-templates\kali-rolling-base`)** + Vulhub 타겟용 **`ubuntu24-vulhub-base` (`D:\DFIR-Platform\base-templates\ubuntu24-vulhub-base`, Docker+Compose+tcpdump+auditd)** + 서버 타겟 5종 (`D:\VMs`: `Ubuntu 20.04/22.04/24.04 Server`, `Debian 12`, `Rocky Linux 9`)
    - **공식 Purple Team 자산 (`D:\DFIR-Platform\purple-team\`)**: `atomic-red-team.zip`, `vulhub` (공식 CVE Docker 환경 155종), `lab/orchestrator/purple_session.py` (2단계 인터랙티브 직접 공격 → 자동 채증·노이즈·Splunk·Drive 백업), `docs/OFFENSIVE_PURPLE_GUIDE.md` & `docs/attack-logs/`
    - **공식 ISO & 모바일/레거시 자산**: `Win10 22H2`, `WinServer 2022`, `WinServer 2025` Eval ISO + 기존 Win11/Win10-1903/Win7/WinXP/WinServer2003/RH9/Ubuntu/Debian + `android.ova` + Android SDK(`adb`, `emulator`, `android14`/`android6` AVD; 부팅 시 `system.img` 설치 필요)
  - VirtualBox 7.2.12, QEMU
- **기설치 포렌식·보안 도구 (모두 `config/storage.yaml` 반영 및 실기 검증 완료)**:
  - **휴대용 도구 (`D:\Tools`, 시작 메뉴 `DFIR Tools` 바로가기 및 User `PATH` 등록 완료)**:
    - **Eric Zimmerman Tools `.NET 10` 풀세트 (`D:\Tools\ZimmermanTools\net`)**: `LECmd`, `JLECmd`, `PECmd`, `MFTECmd`, `MFTExplorer`, `EvtxECmd (+Maps)`, `RECmd (+Batch)`, `RegistryExplorer`, `TimelineExplorer`, `AmcacheParser`, `AppCompatCacheParser`, `RBCmd`, `SBECmd`, `ShellBagsExplorer`, `JumpListExplorer`, `SQLECmd (+Maps)`, `SrumECmd`, `SumECmd`, `WxTCmd`, `rla`, `bstrings`, `SDBExplorer`, `EZViewer`, `Hasher`, `VSCMount` 등 29종 (구버전 2013 `LinkParser` 제거)
    - **위협헌팅 · 디스크 · 악성코드 트리아지**: `Hayabusa v4.5.2 (풀 Sigma 룰)`, `Chainsaw v2.18.1 (풀 룰/매핑)`, `The Sleuth Kit v4.15.0 (Windows CLI: mmls/fls/icat/fsstat 등)`, `YARA v4.6.0`, `Mandiant CAPA v10.0.0`, `Mandiant FLOSS v3.2.0`, `ExifTool v13.68`, `SQLite3 CLI v3.55.0`, `7-Zip CLI (7za/7zr)`
    - **리버싱 · 국내 디포전 2급 · 유틸**: `IDA Pro 9.1` (`idapro.hexlic` + IDAPython Python 3.10 활성화, 작업 표시줄 고정), `Ghidra 11.4.3 (+ GhidraMCP)`, `KAPE`, `Volatility 3`, `REGA`, `NTFS Log Tracker`, `analyzeMFT`, `RawCopy`, `Arsenal Image Mounter`, `SysinternalsSuite (최신 갱신: Sysmon64/procexp64/Autoruns64/Procmon64/sigcheck64/strings64)`, `DCode`, `DIE`, `JADX (GUI/CLI)`, `CyberChef`, `SDelete`, `BlueBell Decoder`, `NirSoft` 6종
  - **설치형 도구 (`C:\Program Files`)**: `FTK Imager`, `Autopsy 4.23.1`, `HxD`, `DB Browser for SQLite`, **`Wireshark 4.6.10` (`tshark`)**, `Burp Suite`
  - **확장 예정**: `pfSense+Suricata`, `Velociraptor` (Phase 3), 필요 시 `Npcap` (Windows 호스트 NIC 직접 캡처 시)

---

## 4. 4단계 AI 엔지니어링 학습 로드맵 (`ai/`)

1. **AI Level 1 (`ai/mcp-servers`, `ai/agents`)**: `splunk-dfir-mcp` + `forensic-tools-mcp` 직접 구현 & LangGraph 자율 DFIR 분석 에이전트 -> **Human(나) vs AI 분석 벤치마크**
2. **AI Level 2 (`ai/rag`)**: BM25+Dense **Hybrid RAG** + Reranker + **Forensic GraphRAG**(멀티-홉 침해 경로 추론) + 스포일러 방지 **소크라테스식 DFIR 멘토**
3. **AI Level 3 (`ai/agents`, `ai/evals`)**: **Multi-Agent 시나리오 & 정상 업무 노이즈 생성 공장**(`vmrun.exe` 연동) + **DFIR Eval Suite** (LLM-as-a-Judge IR 보고서/SPL 리뷰 + 에이전트 IOC/타임라인/환각률 정량 평가)
4. **AI Level 4 (`ai/training`)**: Google Drive 20TB에 누적된 자체 DFIR 데이터셋으로 **Colab GPU QLoRA 파인튜닝(오프라인 sLM)** & 악성 명령줄/트리아지 ML 분류기 학습

---

## 5. 참조 문서 & 현재 진행 상태

- 전체 상세 마스터 설계안: `docs/BLUEPRINT.md`
- 구축 완료 환경 완전 이해 가이드: `docs/ENVIRONMENT_GUIDE.md`
- 스토리지·도구·멀티 OS 이미지 설정: `config/storage.yaml`, `config/images_catalog.yaml`
- 표준 스키마 및 케이스 템플릿: `schemas/case_manifest.schema.yaml`, `schemas/ground_truth.schema.json`, `cases/_template/`
- 랩 인프라 & 자동화: `lab/splunk/`, `lab/orchestrator/`, `lab/templates/windows/`, `scripts/`
- **완료 (Phase 0 — 100% 검증 통과)**:
  - 3-Tier 스토리지 + Google Drive 6개 폴더 연동
  - 휴대용 도구 `D:\Tools` 마이그레이션 (`C:\Tools` 제거로 5.53 GiB 회수) · IDA Pro 9.1 (라이선스 + IDAPython) · Wireshark 4.6.10 설치 및 검증
  - WSL2 `.wslconfig` + Docker `dfir-splunk` (Splunk 10.6.2.5 + `dfir_base` 기본 탐지 룰 7종 + `vmware-ingress.ps1` 포트 전달)
  - 멀티 OS Base VM 8종 (`win10-22h2-base`, `winserver2022-base`, `win11-25h2-base`, Linux 5종) + 공식 ISO 3종 + 프로비저닝 자료 구축
  - OS 중립 오케스트레이터(`vm_manager.py`, `acquire.py`), 3-Tier 동기화(`storage_sync.py`), 통합 검증(`verify_env.py` 119/119 통과, `pytest` 77/77 통과)
- **다음 단계 (Phase 1)**: 첫 번째 실전 케이스 제작 및 수동 완주 (`IR-01` 기업 웹 RCE→내부 침투 또는 `DF-01` 디포전 2급 실기형 USB 유출 중 선택, Windows/Linux/Mobile 등 원하는 대상 OS로 확장 가능).
