# DFIR Platform 환경 완전 가이드 (Phase 0 구축 완료 기준)

이 문서는 Phase 0에서 구축·검증한 로컬 DFIR & AI Security 플랫폼의 전체 구조를 처음부터 끝까지 이해하고, 실제 케이스 제작·분석에 바로 활용할 수 있도록 정리한 영구 운영 매뉴얼입니다.

---

## 1. 전체 시스템 큰 그림 (내 노트북 안의 미니 기업 + 과학수사 실험실)

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  [1] Windows 11 호스트 본체 = 분석가 책상                                     │
│   - 브라우저: http://localhost:8000 (Splunk Web UI)                         │
│   - 설치형 도구 (C:\Program Files): FTK Imager, Autopsy, HxD, SQLite,        │
│     Wireshark 4.6.10 (tshark)                                              │
│   - 휴대용 도구 (D:\Tools): IDA Pro 9.1(IDAPython), Ghidra, KAPE, Vol3,      │
│     PECmd, RegistryExplorer, REGA, NTFS Log Tracker, Sysinternals, NirSoft │
│   - 자동화 CLI (dfir-platform\.venv): vm_manager / acquire / storage_sync  │
└───────────────┬─────────────────────────────────────────┬──────────────────┘
                │ localhost (8000/8088/8089/9997/5140)    │ VMnet8 (10.10.10.1/24)
                ▼                                         │ VMnet1 (192.168.213.1/24)
┌─────────────────────────────────────────┐               ▼
│  [2] WSL2 Ubuntu + Docker (리눅스 서버실) │◄──(portproxy)─┬───────────────────────────┐
│   - 자원 상한: 8GB RAM / 6 CPU / 2GB Swap│  10.10.10.1:  │ [3] VMware Workstation    │
│   - dfir-splunk (Splunk 10.6.2.5, 4GB)  │   9997 (UF)   │  (피해 PC / 서버 / 공격자) │
│     · ext4 볼륨: splunk_etc, splunk_var  │   8088 (HEC)  │  - 원본 8종은 D:에 읽기전용 │
│     · dfir_base 앱 (인덱스 5 + 룰 7종)   │   5140 (Syslog│  - 실습 시 C:\dfir-hot\에  │
│   - (케이스별) 취약 웹앱 컨테이너 추가 가능 │               │    5초 Linked Clone 기동  │
└─────────────────────────────────────────┘               └───────────────────────────┘
```

### 3-Tier 스토리지 역할 분담
| 계층 | 실제 경로 | 현재 상태 | 용도 & 규칙 |
| :--- | :--- | :--- | :--- |
| **Code Repo** | `C:\Users\gksgm\.gemini\antigravity\scratch\dfir-platform` | Git용 경량 코드 | 스크립트, 스키마, Splunk 설정, 케이스 메타데이터(`case_manifest.yaml`, `ground_truth.json`, `ticket.md`). 대용량 파일 커밋 금지. |
| **Tier 1 (Hot)** | `C:\dfir-hot\` | NVMe SSD, **0 B / 30 GiB 상한** (`C:` 여유 75.19 GiB) | 활성 Linked Clone VM(`active-vms`), 현재 분석 중인 임시 DB(`active-analysis`), 채증 임시 저장(`staging`). 작업 종료 후 반드시 비움. |
| **Tier 2 (Warm)** | `D:\DFIR-Platform\` + `D:\Tools\` | 5TB USB HDD (여유 3.14 TiB) | 원본 Base VM(`base-templates`), 침해 동결 이미지(`golden-images`), 원시 증거(`evidence-vault`), ISO(`iso`), Splunk 내보내기(`splunk-exports`), 휴대용 도구(`D:\Tools`). |
| **Tier 3 (Cold)** | Google Drive `DFIR-Platform` | 20TB 클라우드 (6개 폴더 검증 완료) | 영구 아카이브, 향후 Colab GPU 파인튜닝 데이터셋. |

---

## 2. Splunk 완전 이해 — 무엇이고, Docker에 어떻게 띄웠고, 케이스마다 어떻게 쓰나?

### 2-1. Splunk란 무엇인가?
- **Splunk Enterprise**는 실무 SOC/CERT에서 가장 널리 쓰이는 **SIEM(보안 정보 및 이벤트 관리) 중앙 로그 관제 서버**입니다.
- 비유하면 `FTK Imager`/`Autopsy`/`Volatility 3`가 사건 **후** 현장을 감식하는 **과학수사 도구**라면, **Splunk는 사건 전부터 회사 전체 서버·PC에 CCTV를 달아 24시간 녹화해 두는 중앙 관제실**입니다.
- 해커가 피해 PC를 뚫고 로컬 로그를 삭제해도, 삭제 직전까지 중앙 Splunk로 이미 전송된 로그가 남기 때문에 실무 분석가는 **Splunk(실시간·과거 중앙 로그)** + **포렌식 도구(디스크·메모리·PCAP)**를 교차 검증합니다.

### 2-2. 우리 환경에서 Docker로 어떻게 띄워져 있나? (`lab/splunk/`)
- **실행 위치**: Windows의 무거운 Docker Desktop 대신, **WSL2 Ubuntu 내부 Docker**에서 컨테이너 `dfir-splunk` (`splunk/splunk:latest`, 버전 `10.6.2.5`)로 실행됩니다.
- **메모리 보호**:
  - Windows 호스트 전체(32 GB RAM) 중 `.wslconfig`가 WSL2 전체를 **8 GB RAM / 6 CPU**로 제한하고,
  - `docker-compose.yml`이 `dfir-splunk` 컨테이너를 **4 GB RAM**으로 제한해 VMware VM(4~8 GB)과 동시에 켜도 충돌하지 않습니다.
- **데이터 저장 위치 (안정성 설계)**:
  - Splunk의 `/opt/splunk/var`와 `/opt/splunk/etc`를 Windows NTFS 폴더(`/mnt/c/...`)에 직접 마운트하면 파일 권한·락 충돌로 KVStore(`mongod`)가 망가집니다.
  - 따라서 WSL2 내부 리눅스 파일시스템(ext4)의 **Docker Named Volume**(`splunk_var`, `splunk_etc`)에 저장하며, `wsl --shutdown`이나 재부팅 후에도 데이터가 그대로 유지됩니다.
  - 각 인덱스에는 용량 상한(`maxTotalDataSizeMB = 2048`, `dfir_smoke = 128`)이 걸려 있어 SSD가 무한정 차오르지 않습니다.
- **포트 & 네트워크 연결 구조 (VMware ↔ WSL2)**:
  - WSL2는 `nat` 모드라 기본적으로 Windows `localhost`만 열려 있습니다.
  - 우리가 관리자 권한으로 실행한 `lab/splunk/vmware-ingress.ps1`이 Windows `netsh portproxy` + 방화벽 규칙을 설정하여, **VMware 격리망에서만** 호스트 IP로 들어오는 로그를 `127.0.0.1`(WSL2 Splunk)로 안전하게 전달합니다.

| 포트 | 프로토콜 / 주소 | 역할 |
| :--- | :--- | :--- |
| **`8000`** | `http://localhost:8000` | 분석가가 Chrome으로 접속해 SPL 검색·대시보드·알람을 보는 **Splunk Web UI** (계정 `admin`, 암호는 `lab/splunk/.env`) |
| **`8089`** | `https://localhost:8089` | **Splunk REST 관리·검색 API**. 추후 AI Level 1의 **`splunk-dfir-mcp` 서버**가 바로 이 포트로 SPL을 자동 실행함 |
| **`8088`** | `https://10.10.10.1:8088` (및 `localhost`) | **HEC(HTTP Event Collector)**. 웹앱·스크립트·외부 JSON 로그를 HTTP POST로 주입 (`SPLUNK_HEC_TOKEN` 사용) |
| **`9997`** | `10.10.10.1:9997` / `192.168.213.1:9997` | **Splunk Universal Forwarder 수신 포트**. Windows/Linux 피해 VM 안의 전송기가 Sysmon·EventLog·auditd 로그를 실시간 전송 |
| **`5140`** | `10.10.10.1:5140` (TCP) / WSL UDP `5140` | **Syslog 수신 포트**. Linux `rsyslog`(TCP→`linux` 인덱스) 및 네트워크 장비/방화벽 로그(UDP→`network` 인덱스) 수신 |

### 2-3. Splunk 내부 구성 (`dfir_base` 앱 — 공용 vs 케이스별)
- **공용 인덱스 5개** (`lab/splunk/apps/dfir_base/default/indexes.conf`): `windows`, `linux`, `network`, `mobile`, `dfir_smoke`
- **공용 기본 탐지 룰 7종** (`savedsearches.conf`, Splunk Web → `Settings > Searches, reports, and alerts` → 앱 `dfir_base`):
  1. `DFIR-WIN-T1059.001` — 인코딩(`-enc`) 또는 우회(`-executionpolicy bypass`) PowerShell 실행
  2. `DFIR-WIN-T1053.005` — 스크립트 실행을 포함한 의심 스케줄 작업 생성 (`4698` / `schtasks /create`)
  3. `DFIR-WIN-T1003.001` — LSASS 메모리 접근/자격 증명 덤프 징후 (Sysmon Event ID `10`)
  4. `DFIR-WIN-T1190` — 웹서버(`w3wp`/`httpd`/`nginx`/`tomcat`)가 `cmd`/`powershell`을 실행 (웹셸)
  5. `DFIR-LIN-T1110` — Linux SSH 5분 내 8회 이상 로그인 실패/무차별 대입
  6. `DFIR-LIN-T1059.004` — Linux `/dev/tcp`, `socat`, `ncat` 리버스 셸 실행
  7. `DFIR-NET-T1041` — 정상 기준선 대비 4배 이상 & 100 MiB 초과 외부 대량 유출 스파이크
- **케이스별로 달라지는 부분**:
  1. **케이스 전용 인덱스 생성**: `.\lab\splunk\manage_splunk.ps1 add-case-index IR-01` → `case_ir_01` 생성 (케이스끼리 로그가 섞이지 않음!)
  2. **사건별 룰(시나리오 연출 vs 분석가 작성)**:
     - 제작 시: "SOC에 특정 알람이 떴다(또는 우회됐다)"를 연출할 룰을 추가하거나 기본 7종으로 확인
     - 분석 시: 분석가가 직접 `index=case_ir_01 ...` SPL 위협 헌팅 쿼리를 짜서 침해 타임라인을 복원하고, 마지막에 **재발 방지용 신규 탐지 룰**을 작성해 저장
  3. **케이스 종료 후 아카이브**: `.\manage_splunk.ps1 export-index case_ir_01 D:\DFIR-Platform\splunk-exports\IR-01.jsonl.gz`로 영구 보관

---

## 3. 보유 멀티 OS VM & 이미지 카탈로그 (`config/images_catalog.yaml` — 총 30개)

### 3-1. 즉시 5초 Linked Clone 가능한 Base VM 8종

#### Windows Base VM 3종 (`D:\DFIR-Platform\base-templates\`)
세 VM 모두 **스냅샷 2단 구성**이 완료되어 있으며, 로컬 관리자 `dfiradmin` 비밀번호는 `D:\DFIR-Platform\base-templates\LOCAL_CREDENTIALS.txt`에 보관되어 있습니다.
- **`clean-unmonitored`**: 관제 에이전트가 **없는** 순정 상태 (UTC 시간대, RDP, WinRM, VMware Tools, 보안 이벤트 `4688` 명령줄 로깅, PowerShell ScriptBlock `4104` 활성화) → 디포전 2급 실기형/비관리 단말 케이스용
- **`clean-monitored`**: 위 상태 + **`Sysmon64`**(SwiftOnSecurity 룰셋) + **`Splunk Universal Forwarder`**(`10.10.10.1:9997` 자동 전송 설정) → 기업 침해사고(CERT/SOC) 케이스용

| ID | OS 버전 | 용량 | 활용 시나리오 예 |
| :--- | :--- | ---: | :--- |
| `win10-22h2-base` | Windows 10 Enterprise Eval 22H2 (EN) | 12.63 GiB | 표준 기업 직원 워크스테이션, 피싱·USB 유출·메모리 포렌식 |
| `win11-25h2-base` | Windows 11 Pro 25H2 (KO) | 17.88 GiB | 최신 한국어 Windows 11 단말, 최신 아티팩트·내부자 유출 |
| `winserver2022-base` | Windows Server 2022 Standard Desktop (EN) | 11.36 GiB | 사내 파일/웹/AD 서버 침투, 측면 이동(Lateral Movement), 랜섬웨어 |

#### Linux Base VM 5종 (`D:\VMs\`, `clean-base` 스냅샷)
| ID | OS 버전 | 비고 |
| :--- | :--- | :--- |
| `linux-ubuntu2404-server` | Ubuntu 24.04.5 LTS Server | 최신 Ubuntu 웹/애플리케이션 서버 (Linked Clone + `vmss2core` 실기 통과) |
| `linux-ubuntu2204-server` | Ubuntu 22.04.5 LTS Server | 실무 표준 LTS 서버 |
| `linux-ubuntu2004-server` | Ubuntu 20.04.6 LTS Server | 구형 Ubuntu 서버 / 레거시 취약점 재현 |
| `linux-debian12` | Debian GNU/Linux 12 (Bookworm) | 데비안 기반 서버 |
| `linux-rocky9` | Rocky Linux 9 (RHEL 계열) | 기업 RHEL 호환 서버 (Linked Clone + `vmss2core` 실기 통과) |

*(참고: Linux 복제본에 `auditd` + `rsyslog` + Splunk UF를 한 번에 얹으려면 `lab/templates/windows/provision_linux_monitored.sh`를 게스트에서 실행하면 됩니다.)*

### 3-2. 추가 보유 ISO · 레거시 · 모바일 자산 (22개)
- **신규 확보 공식 평가판 ISO (`D:\DFIR-Platform\iso\`)**: `Win10_22H2_Enterprise_Eval_x64_EN.iso`, `WinServer2022_Eval_x64_EN.iso`, `WinServer2025_Eval_x64_EN.iso`
- **기존 보유 ISO / 레거시 VM (`D:\VM Images\`)**: Win11 25H2, Win10 1903(KO/EN), Win7 Ultimate, WinXP SP3, Windows Server 2003 VM, Red Hat 9(2003) VM, Ubuntu 20/22/24/26 Desktop & Server ISO, Debian 12 ISO
- **모바일 자산**: `D:\VM Images\android.ova` (13.99 GB), Android SDK(`adb`, `emulator`, `android14`/`android6` AVD 등록됨 — 필요 시 `sdkmanager`로 `system.img`만 내려받아 바로 부팅 가능)
- **프로비저닝 번들 (`D:\DFIR-Platform\base-templates\_provisioning\`)**: `sysmonconfig.xml`, `uac-3.4.0.tar.gz`(Linux 아티팩트 수집기), Windows/Linux `splunkforwarder-10.6.1.1`

---

## 4. 분석 도구 배치 현황 (`config/storage.yaml`)

- **휴대용 도구 (`D:\Tools\`, 시작 메뉴 `DFIR Tools` 바로가기 + User `PATH` 등록 완료)**:
  - Eric Zimmerman `.NET 10` 풀세트 (`D:\Tools\ZimmermanTools\net\`): `LECmd`, `JLECmd`, `PECmd`, `MFTECmd`, `MFTExplorer`, `EvtxECmd (+Maps)`, `RECmd (+Batch)`, `RegistryExplorer`, `TimelineExplorer`, `AmcacheParser`, `AppCompatCacheParser`, `RBCmd`, `SBECmd`, `ShellBagsExplorer`, `JumpListExplorer`, `SQLECmd (+Maps)`, `SrumECmd`, `WxTCmd`, `rla`, `bstrings`, `SDBExplorer`, `EZViewer`, `Hasher`, `VSCMount` 등 29종 (구버전 2013 `LinkParser` 제거)
  - 위협헌팅 · 디스크 · 악성코드 트리아지: `Hayabusa v4.5.2 (풀 Sigma 룰)`, `Chainsaw v2.18.1 (풀 룰/매핑)`, `The Sleuth Kit v4.15.0 (Windows CLI)`, `YARA v4.6.0`, `Mandiant CAPA v10.0.0`, `Mandiant FLOSS v3.2.0`, `ExifTool v13.68`, `SQLite3 CLI v3.55.0`, `7-Zip CLI (7za/7zr)`
  - 리버싱: **`IDA Pro 9.1`**(`D:\Tools\IDA-Pro-9.1`, `idapro.hexlic` + IDAPython Python 3.10 활성화, 작업 표시줄 고정), `Ghidra 11.4.3 (+ GhidraMCP)`, `DIE`, `JADX (GUI/CLI)`
  - Windows 포렌식 · 디포전 2급: `KAPE`, `Volatility 3`, `REGA`, `NTFS Log Tracker`, `analyzeMFT`, `RawCopy`, `Arsenal Image Mounter`, `DCode`, `SysinternalsSuite (최신 갱신: Sysmon64/procexp64/Autoruns64/Procmon64/sigcheck64/strings64)`, `SDelete`, `CyberChef`, `BlueBell Decoder`, `NirSoft` 6종
- **설치형 도구 (`C:\Program Files\`)**: `FTK Imager`, `Autopsy 4.23.1`, `HxD`, `DB Browser for SQLite`, `Wireshark 4.6.10` (`tshark`)

---

## 5. 실제 케이스 제작 & 분석 워크플로우 (앞으로 이렇게 진행합니다)

### Step A. 새 케이스 폴더 생성
`cases\_template\`을 `cases\IR-01\`(또는 `cases\DF-01\`)로 복사해 `ticket.md`, `case_manifest.yaml`, `ground_truth.json` 초안을 잡습니다.

### Step B. 실습 환경 기동 (모두 `C:\dfir-hot\`에서 고속 실행)
1. **Splunk 켜기** (SIEM이 필요한 케이스일 때만):
   ```powershell
   cd C:\Users\gksgm\.gemini\antigravity\scratch\dfir-platform\lab\splunk
   .\manage_splunk.ps1 start
   .\manage_splunk.ps1 add-case-index IR-01
   ```
2. **원하는 OS Base VM을 5초 만에 Linked Clone으로 생성·부팅**:
   ```powershell
   cd C:\Users\gksgm\.gemini\antigravity\scratch\dfir-platform
   # 예: 관제 에이전트가 깔린 Windows 10 복제
   .\.venv\Scripts\python.exe lab\orchestrator\vm_manager.py clone-linked --template win10-22h2-base --name ir01-win10 --snapshot clean-monitored
   .\.venv\Scripts\python.exe lab\orchestrator\vm_manager.py start ir01-win10

   # 예: Linux 서버도 동시에 띄우기
   .\.venv\Scripts\python.exe lab\orchestrator\vm_manager.py clone-linked --template linux-ubuntu2404-server --name ir01-web
   .\.venv\Scripts\python.exe lab\orchestrator\vm_manager.py start ir01-web
   ```
   *(원본 Base VM은 절대 변경되지 않으며, 복제본은 `C:\dfir-hot\active-vms\`에 변경분만 저장됩니다.)*

### Step C. 정상 노이즈(95%+) + 공격 체인 실행
- 정상 업무 활동(웹 브라우징, 문서 편집, 정상 관리 명령, Red Herring)을 먼저 쌓고,
- 1막(초기 침투) → 2막(지속성·권한 상승·내부 이동) → 3막(기밀 유출·일부 로그 삭제) 시나리오를 실행합니다.

### Step D. 동결(Golden Image) 및 원시 증거 채증
1. **라이브 VM 인스턴스용 동결**:
   ```powershell
   .\.venv\Scripts\python.exe lab\orchestrator\vm_manager.py snapshot ir01-win10 post-incident-frozen
   ```
   *(필요 시 동결 VM을 `D:\DFIR-Platform\golden-images\IR-01\`로 보관 → 나중에 몇 번이든 5초 만에 침해 직후 상태로 리셋/재접속 가능!)*
2. **오프라인 원시 증거 채증 (`C:\dfir-hot\staging\IR-01\`)**:
   ```powershell
   # 메모리 덤프 (.dmp / .core) + Volatility 3 자동 검증 + MD5/SHA-256 해시
   .\.venv\Scripts\python.exe lab\orchestrator\acquire.py memory --vmx ir01-win10 --case IR-01 --os windows --verify-vol3

   # Splunk 로그 내보내기 (.jsonl.gz)
   .\.venv\Scripts\python.exe lab\orchestrator\acquire.py splunk-export --index case_ir_01 --case IR-01

   # 디스크 이미지(.E01)는 FTK Imager로 채증, KAPE/UAC/PCAP 수집 후 해시 생성:
   .\.venv\Scripts\python.exe lab\orchestrator\acquire.py hash C:\dfir-hot\staging\IR-01 --format yaml
   ```

### Step E. 분석 (직접 손으로!) → 보관(Warm/Cold) → `C:\dfir-hot` 정리
1. **분석**: `D:\Tools`·`Program Files` 도구(`FTK Imager`, `Autopsy`, `KAPE`, `Volatility 3`, `Wireshark`, `IDA Pro 9.1`, `HxD`)와 `http://localhost:8000`(Splunk SPL)으로 직접 분석하며 `C:\dfir-hot\active-analysis\`를 작업 공간으로 사용합니다.
2. **영구 보관 & 검증 & `C:` 정리**:
   ```powershell
   # 스키마/정답지 검증
   .\.venv\Scripts\python.exe scripts\storage_sync.py validate --case-dir cases\IR-01

   # C:\dfir-hot\staging\IR-01 -> D:\DFIR-Platform\evidence-vault\IR-01 복사 + SHA-256 검증 후 Hot 정리
   .\.venv\Scripts\python.exe scripts\storage_sync.py archive --case IR-01 --clean-hot

   # 임시 Linked Clone VM 파기 (C:\dfir-hot\active-vms 비우기)
   .\.venv\Scripts\python.exe lab\orchestrator\vm_manager.py destroy ir01-win10
   .\.venv\Scripts\python.exe scripts\storage_sync.py status
   ```

---

## 6. 언제든 전체 환경 건강 상태 점검하기
```powershell
cd C:\Users\gksgm\.gemini\antigravity\scratch\dfir-platform
.\.venv\Scripts\python.exe scripts\verify_env.py --full
# 실제 Windows 복제 + 메모리 덤프까지 포함해 점검하려면:
.\.venv\Scripts\python.exe scripts\verify_env.py --full --live-vm-test win10-22h2-base
```
