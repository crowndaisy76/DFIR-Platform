# [IR-01 · 실전 2호스트 침해사고] SOC-2026-1212-01 · 재무 워크스테이션 비인가 정찰·지속성 및 내부 정산 서버 기밀 원장 반출

> **실전 다중 호스트 침해사고 (`acquisition_mode: hybrid`)**: 본 사건은 실제 Windows 10 워크스테이션(`ir01-wkstn01`)과 Windows Server 2022 내부 정산 서버(`ir01-srvfile01`) 두 대를 격리된 `VMnet8`(`10.10.10.0/24`)에서 동시 가동하여 발생시킨 원시 증거물 5종(`PCAP`, `4.29 GB RAM 덤프`, 양 호스트 `KAPE` 트리아지, 서버 `access.log`), 70,418건의 통합 Splunk 인덱스(`case_ir_01`), 그리고 사고 직후 동결된 2대의 라이브 골든 VM을 제공합니다.

| 접수 항목 | 내용 |
| :--- | :--- |
| 접수 시각 (UTC) | `2026-12-12 10:15:00Z` |
| 인계 경로 | 보안관제 1차 담당(SOC L1) → 침해사고 대응팀 (DFIR) |
| 워크스테이션 | `ir01-wkstn01` · OS 호스트명 `win10-22h2-base` · IP `10.10.10.36` · 계정 `dfiradmin` |
| 내부 정산 서버 | `ir01-srvfile01` · OS 호스트명 `winserver2022-b` · IP `10.10.10.37` · HTTP 포트 `18080` |
| 우선순위 | **P1** — 기밀 Q4 급여·상여 원장 유출 여부, 양 호스트 지속성 및 확산 범위 확인 필요 |

---

## 최초 탐지 및 관제 메모

1. 내부 정산 포털(`10.10.10.37:18080`) 접근 로그에서 관리자 전용 설정 경로(`/admin/export-config`)에 대한 **`HTTP 403 Forbidden`** 응답이 발생했고, 직후 동일 클라이언트에서 원장 내보내기 및 파일 업로드 요청이 연이어 기록되었습니다.
2. 발신지 IP가 재무팀 워크스테이션(`10.10.10.36`, `win10-22h2-base`)으로 확인되어 양 호스트에 대해 RFC 3227 순서에 따른 긴급 채증(워크스테이션 휘발성 RAM 덤프 최우선 확보 → 내부망 패킷 캡처 → 양 호스트 KAPE 트리아지 및 서버 웹 접근 로그 확보 → 사후 상태 골든 VM 동결)을 완료했습니다.
3. 두 호스트의 EVTX/Sysmon 로그(총 70,418건)와 서버 접근 로그는 Splunk 인덱스 **`case_ir_01`**에 통합 적재되어 있습니다.

---

## 사전 승인된 정상 운영 작업 및 채증 노이즈 (오탐 구분 참고)

조사 과정에서 아래 승인 작업과 대응 흔적이 침해 행위와 섞여 나타나므로 반드시 구분해야 합니다.

- **서버 운영팀 변경 티켓 `CHG-2026-4102` (`10:05Z`대, `winserver2022-b`)**:
  - `C:\CorpShares\Operations\backup_runbook.txt`에 대한 `certutil.exe -hashfile ... SHA256` 무결성 검증
  - `C:\Users\dfiradmin\Documents\OpsNotes\` 운영 인수인계 노트 갱신 및 정기 백업 점검
- **재무팀 일상 업무 (`10:05Z`대, `win10-22h2-base`)**:
  - `C:\Users\dfiradmin\Documents\CorpWork\quarterly_budget.csv`에 대한 `certutil.exe -hashfile ... SHA256` 확인
  - 바탕화면 `CorpWork_Weekly_Status.lnk` (`weekly_status.md`) 작성
- **정산 포털 정상 헬스체크**:
  - 서버 기동 직후 로컬 상태 확인(`127.0.0.1 GET /healthz 200`) 및 정상 헬스체크 클라이언트(`CorpHealthCheck/1.0 GET /healthz 200`)
- **정상 Windows Defender 및 초동 대응 채증 흔적**:
  - `MsMpEng.exe`의 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsDefender` 레지스트리 이벤트
  - 워크스테이션 메모리 덤프(`10:08:34Z`) 이후인 **`10:11Z` 이후**에 기록된 초동 대응팀의 `kape.exe` 실행 이벤트는 증거 수집 과정에서 발생한 정상 대응 흔적입니다.

---

## 분석 환경 참고 사항

1. **호스트명 매핑**: 증거 파일·골든 VM 이름(`ir01-wkstn01`, `ir01-srvfile01`)과 Windows EVTX 내부 `ComputerName`(`win10-22h2-base`, `winserver2022-b`)이 다르며, `ir01:apache_access` 이벤트의 `host` 필드는 `ir01-srvfile01`입니다.
2. **호스트 간 시계 오차(Clock Skew)**: `win10-22h2-base`와 `winserver2022-b` 사이에 약 3~4초의 물리적 시계 차이가 존재합니다. 타임라인 재구성 시 절대 초 단위보다 네트워크·프로세스 간 인과관계를 함께 검증하세요.
3. **Splunk JSON 필드 추출**: `case_ir_01` 인덱스는 HEC JSON 자동 추출이 적용되어 있어 `EventCode`, `Image`, `CommandLine`, `TargetObject`, `TimeCreated`, `uri`, `user_agent` 등을 `| spath` 없이 바로 조회할 수 있습니다(`| spath`를 중복 적용하면 필드가 다중값으로 중복 표시됩니다).

---

## 조사 목표

1. `D:\DFIR-Platform\evidence-vault\IR-01\` 원시 증거물 5종의 SHA-256 무결성을 검증합니다.
2. `IR01_srvfile01_access.log`, `IR01_vmnet8_capture.pcap`(`Wireshark`/`tshark`), Splunk `ir01:apache_access`를 대조하여 비인가 클라이언트 식별자, HTTP 403/200/201 흐름, 실제 유출된 압축 파일 및 내부 CSV 내용을 복원·입증합니다.
3. `IR-01_ir01-wkstn01_kape.zip`(`PECmd`, `LECmd`, `rla`+`RECmd`/`RegistryExplorer`, `Hayabusa`)과 Splunk `ir01:sysmon`을 교차 분석해 초기 정찰 4종, 스테이징·지속성 등록(Run 키 및 예약 작업 시도), 오탐(LOLBIN `certutil.exe`, `MsMpEng.exe`)을 구분합니다.
4. `Volatility 3`로 `IR01_ir01-wkstn01.dmp`를 분석하여 지속성 스크립트의 실제 메모리 상주 실행과 PID를 입증합니다.
5. `IR-01_ir01-srvfile01_kape.zip`과 Splunk에서 내부 서버(`winserver2022-b`) 측 추가 정찰 행위를 확인하고, 다중 호스트 탐지 룰 3종(`DET-01`~`DET-03`)과 PICERL 침해사고 보고서를 완료합니다.
