# Purple Team 학습 및 공격-아티팩트 매핑 가이드 (`OFFENSIVE_PURPLE_GUIDE`)

이 문서는 `dfir-platform`의 **인터랙티브 Purple Team 랩(`purple_session.py`)** 운영 절차와, 공격 단계별(MITRE ATT&CK) 행위가 Windows·Linux·네트워크·Splunk에 어떤 포렌식 흔적을 남기는지 체계적으로 학습·기록하기 위한 기준 문서입니다.

> **운영 범위 및 안전 원칙**: 모든 실습은 호스트와 격리된 VMware `VMnet8 (10.10.10.0/24)` 또는 `VMnet1 (192.168.213.0/24)` 내부 랩 VM을 대상으로만 수행합니다.

---

## 1. 랩 아키텍처 및 역할 분담

| 구성 요소 | 위치 / 엔드포인트 | 역할 |
| --- | --- | --- |
| **Kali Linux Base VM** (`kali-rolling-base`) | `D:\DFIR-Platform\base-templates\kali-rolling-base` (`@clean-base`) | 학습자가 직접 조작하는 평가/점검 클라이언트 (`VMnet8`, GUI 부팅) |
| **취약 타겟 VM** (Linux / Windows) | `linux-ubuntu2204-server`, `win10-22h2-base`, `winserver2022-base` | 공식 Vulhub 컨테이너 또는 내부 업무 서버 역할 |
| **공식 Vulhub 저장소** | `D:\DFIR-Platform\purple-team\vulhub` | 공개 CVE 취약 버전 Docker 환경 모음 (155개 소프트웨어) |
| **MITRE Caldera v5.2.0** | `http://127.0.0.1:8888` (`10.10.10.1:8888` ingress 선택) | 공식 퍼플팀 에뮬레이션 콘솔 (29 Adversaries, 1,838 Abilities) |
| **Splunk Enterprise** | `http://localhost:8000` (UF `9997` / HEC `8088` / Syslog `5140`) | 피해 호스트 로그 통합 분석 및 탐지 룰 검증 |
| **Purple Session 오케스트레이터** | `lab/orchestrator/purple_session.py` | 2단계(Start → 학습자 실습 → Finalize) 자동 노이즈·채증·아카이브·Drive 백업 |

---

## 2. 2단계 인터랙티브 실습 흐름 (`Start` → `Finalize`)

### Phase A: 랩 기동 (`purple_session.py start`)
```powershell
python lab/orchestrator/purple_session.py start --spec lab/scenarios/purple-01-cve-rce/purple_lab.yaml
```
1. 타겟 VM(백그라운드)과 Kali Linux VM(VMware GUI 창 자동 표시)을 Linked Clone으로 동시 기동하고 `VMnet8` IP를 자동 수집합니다.
2. 타겟 VM에 지정된 공식 Vulhub 환경(`docker compose up -d`) 또는 설정 스크립트를 배포합니다.
3. 공격 전 정상 업무 노이즈(`noise_generator.py`)를 주입하고 `pre-incident-baseline` 스냅샷을 저장합니다.
4. 타겟 커널 수준 패킷 캡처(`tcpdump` 또는 `pktmon`, Npcap 불필요)를 시작합니다.
5. 실시간 IP가 반영된 학습 워크북을 세 곳에 생성합니다:
   - 호스트 스테이징: `C:\dfir-hot\staging\<CASE_ID>\operator_guide.md`
   - Kali 바탕화면: `/home/kali/Desktop/ATTACK_PLAYBOOK.md`
   - 영구 학습 기록: `docs/attack-logs/<CASE_ID>_study_log.md`

### 학습자 실습 및 기록 단계
- 학습자는 공식 CVE 권고문(NVD / 벤더 자문) 및 로컬 Vulhub 디렉터리의 `README.md`를 참고해 취약점 원리를 학습하고 격리 랩에서 직접 검증합니다.
- 실습하면서 사용한 명령어, 관찰한 응답, 확인된 가설을 `docs/attack-logs/<CASE_ID>_study_log.md`에 직접 기록합니다.

### Phase B: 후속 노이즈 · 자동 채증 · Splunk 적재 · Drive 백업 (`purple_session.py finalize`)
```powershell
python lab/orchestrator/purple_session.py finalize --case PURPLE-01
```
1. 시나리오에 정의된 선택적 후속 자동화(`post_attack_steps`)와 사후 정상 업무 노이즈(`post_noise_profile`)를 실행해 실제 업무 배경과 혼합합니다.
2. 라이브 PCAP 캡처를 종료·회수합니다.
3. 모든 타겟 VM에 대해 RFC 3227 순서로 휘발성 메모리(`.dmp`/`.core`) → 격리 스냅샷(`_dfir_pre_triage`) → 트리아지(KAPE / Linux 로그 + Docker 로그) → 격리 스냅샷 복구·삭제 → 사고 직후 골든 VM(`@post-incident`) 동결을 수행합니다.
4. 수집 로그를 Splunk `index=case_<id>`로 적재합니다.
5. Tier-2 Warm(`D:\DFIR-Platform\`) 아카이브 및 Tier-3 Cold(Google Drive) 증분 백업을 실행하고, `docs/attack-logs/<CASE_ID>_study_log.md` 하단에 채증 증거물 SHA-256과 UTC 구간을 자동 기록합니다.
6. 임시 Hot 클론 VM을 정리해 `C:\dfir-hot\`을 `0 / 30 GiB` 상태로 되돌립니다.

---

## 3. 공격 단계별 DFIR 아티팩트 매핑 학습표

공격 기법을 학습할 때는 항상 **"이 행위가 피해 시스템의 어느 계층에 어떤 증거를 남기는가"**를 1:1로 대응해 정리합니다.

| MITRE ATT&CK 전술 | 대표 행위 범주 | Linux 피해자 핵심 아티팩트 | Windows 피해자 핵심 아티팩트 | 네트워크 / SIEM 단서 |
| --- | --- | --- | --- | --- |
| **Reconnaissance / Discovery** (`T1046`, `T1082`, `T1049`, `T1057`) | 포트·서비스 식별, 호스트/계정/프로세스 열거 | `/var/log/auth.log`, `auditd` (`EXECVE`), 웹 `access.log` (404/403 급증) | Sysmon `EC=1` (프로세스 생성), Prefetch(`.pf`), `Security 4688` | 짧은 시간 내 다수 포트 SYN/RST, 비표준 `User-Agent`, 단일 출발지 IP의 경로 탐색 |
| **Initial Access** (`T1190`, `T1133`) | 공개 취약 웹/서비스 악용 | 웹 서버 `access.log`·`error.log`, Docker 컨테이너 로그, 비정상 URI 인코딩 패턴 | IIS/웹 로그, 웹 프로세스(`w3wp.exe`, `java.exe`, `httpd`)의 비정상 자식 쉘 | HTTP 요청 URI/Body 인코딩 이상, 응답 코드 200/500 패턴, 비정상 페이로드 길이 |
| **Execution** (`T1059`) | 쉘·스크립트·인터프리터 실행 | `/proc/<pid>/cmdline`, `auditd` `SYSCALL`/`EXECVE`, `.bash_history`, 메모리 프로세스 목록 | Sysmon `EC=1`, `PowerShell/Operational 4104`, Amcache, Shimcache, Prefetch | 웹 데몬(`www-data`, `apache`, `daemon`)이 `/bin/sh`·`cmd.exe`·`powershell.exe`를 자식 프로세스로 생성 |
| **Persistence** (`T1053`, `T1547`, `T1505`) | 예약 작업, 레지스트리 Run 키, 웹쉘, SSH 키 | `/etc/crontab`, `/var/spool/cron`, `~/.ssh/authorized_keys`, `systemd` unit, 웹 루트 신규 파일 | `C:\Windows\System32\Tasks\*` XML, `NTUSER.DAT`/`SOFTWARE` Run 키, Sysmon `EC=11`/`13`, `Security 4698` | 비업무 시간 신규 파일 생성 및 자동 실행 등록 이벤트 |
| **Privilege Escalation / Credential Access** (`T1003`, `T1548`) | SUID/sudo 오남용, 메모리/자격증명 파일 접근 | `/etc/shadow` 접근 감사(`auditd`), `sudo` 로그(`/var/log/auth.log`), 프로세스 UID 변화 | Sysmon `EC=10` (LSASS 접근), `Security 4672`, SAM/SECURITY 하이브 접근 | 권한 상승 직후 `euid=0` 또는 `NT AUTHORITY\SYSTEM` 전환 |
| **Command & Control / Exfiltration** (`T1071`, `T1041`, `T1560`) | 비컨 통신(예: Caldera Sandcat), 아카이브 스테이징 및 전송 | `ss`/`netstat` 소켓(메모리 덤프), `/tmp`·`/var/tmp` 압축 파일, 비정상 아웃바운드 연결 | RAM 프로세스/네트워크 소켓(`Volatility 3`), Sysmon `EC=3` (NetworkConnect), `$MFT`/`$UsnJrnl` 압축 파일 | 일정 주기 비컨(Beacon) 패킷 간격, 비인가 포트 HTTP POST/업로드, 패킷 내 ZIP/아카이브 시그니처(`50 4B 03 04`) |

---

## 4. 학습 복습 체크리스트 (매 실습 종료 시 작성)

1. **취약점 근본 원인(Root Cause)**: 어떤 입력 검증/경로 정규화/권한 설정 결함이 원인인가?
2. **행위-증거 대응**: 내가 실행한 각 단계가 PCAP, 메모리, 디스크/로그, Splunk 중 어디에 가장 선명하게 남았는가?
3. **탐지 공백과 SPL 개선**: 기본 탐지 룰이 놓친 단계는 무엇이며, 정상 노이즈(Red Herring)와 구분되는 핵심 필드 조합은 무엇인가?
4. **방어·완화 조치**: 패치 버전, 설정 강화(`Require all denied`, 최소 권한, egress 차단), 모니터링 강화 항목은 무엇인가?
