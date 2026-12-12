# IR-00 · 0단계 전 과정 따라하기 실전 가이드 (`쑥갓 농장`)

이 문서는 **쑥갓 농장 (`Ssukgat Farm`)** 플랫폼의 전체 DFIR 파이프라인을 처음부터 끝까지 **근거의 인과관계를 타고 추적하며** 직접 경험하기 위한 **0단계 온보딩 실전 가이드**입니다. 포털 사건 상세 화면의 **`실습 가이드`** 탭에서도 동일한 내용을 대화형 체크리스트·원클릭 복사 UI로 보실 수 있습니다.

- **대상 사건**: `IR-00` — 재무 단말(`win10-22h2-base`) 비표준 스크립트 침투 · 위장 스테이징 · 소용량 유출
- **예상 소요 시간**: 약 50분
- **원본 증거 보관함 (Warm HDD)**: `D:\DFIR-Platform\evidence-vault\IR-00\`
- **분석 작업 폴더 (Hot NVMe)**: `C:\dfir-hot\active-analysis\IR-00\`
- **Splunk 전용 인덱스**: `case_ir_00` (`407`건 실제 Windows Sysmon/Security + HTTP 로그)
- **골든 VM 이미지**: `D:\DFIR-Platform\golden-images\IR-00\ir00-wkstn01\ir00-wkstn01.vmx` (`@post-incident`)

---

## Step 0. 사건 접수 및 작업 공간 준비 (3분)

1. 포털(`http://127.0.0.1:8001/#/cases/IR-00`)의 **`티켓 · 증거물`** 탭에서 현재 확보된 1차 사실 3가지만 정리합니다.
   - 사용자 신고: 다운로드 폴더에서 `Q4_Invoice_Review_2026`을 열었을 때 검은 창이 잠깐 떴다가 사라짐.
   - 관제 메모: 기존 `dfir_base` 기본 룰은 0건이었지만, 게이트웨이(`10.10.10.1:8443`)에서 승인되지 않은 HTTP POST 업로드가 포착됨.
   - 승인된 정상 작업(`CHG-2026-0412`, 오탐 구분 기준): `C:\ProgramData\ITOps\asset-audit.ps1`, `POST /telemetry/heartbeat` (`ITOps-AssetAgent/2.1`), `ITOps-WeeklyAssetAudit`, `E:\Finance\Archive\Q3_Audit_Backup.zip`.
2. PowerShell에서 NVMe 핫 작업 폴더를 만들고 원시 증거 5종을 확인합니다:
   ```powershell
   New-Item -ItemType Directory -Force "C:\dfir-hot\active-analysis\IR-00" | Out-Null
   Get-ChildItem "D:\DFIR-Platform\evidence-vault\IR-00" | Select-Object Name, Length
   ```

---

## Step 1. 증거 무결성 검증 — Chain of Custody (3분, `Q1`)

- **도구**: PowerShell `Get-FileHash` (선택: `FTK Imager` `Verify Drive/Image`는 내부 원시 섹터 MD5/SHA-1 검증용)
- **명령어**:
  ```powershell
  Get-FileHash "D:\DFIR-Platform\evidence-vault\IR-00\IR00_finance_vol.E01" -Algorithm SHA256
  Get-FileHash "D:\DFIR-Platform\evidence-vault\IR-00\IR00_finance_vol.E01" -Algorithm MD5
  ```
- **검증**: 출력된 해시가 포털 Chain of Custody 표와 일치하는지 확인하고, SHA-256 앞 16자리를 **`체크포인트` → `Q1`**에 제출합니다.

---

## Step 2. Splunk SIEM 역추적 — 게이트웨이 이상 POST에서 프로세스 트리·레지스트리까지 (9분, `Q2`)

- **도구**: 포털 **`Splunk SIEM`** (`http://127.0.0.1:8001/#/splunk?index=case_ir_00`)
1. **기본 룰 미탐 확인 & 전체 로그 분포 파악**:
   - `저장된 탐지 룰` 탭에서 `DFIR-WIN-T1059.001`, `DFIR-WIN-T1053.005`, `DFIR-NET-T1041`의 **`case_ir_00에서 실행`**을 눌러 모두 **0건(미탐)**임을 확인합니다.
   - `SPL 검색` 탭에서 전체 407건의 로그 구성을 먼저 확인합니다:
     ```spl
     index=case_ir_00 | spath | fillnull value="(none)" EventCode | stats count by sourcetype EventCode
     ```
2. **[출발점] 게이트웨이 HTTP 로그(`ir00:http`)에서 비정상 POST 특정**:
   - 티켓에서 확인된 유일한 이상 징후인 게이트웨이 HTTP 로그 6건을 먼저 조회합니다(`ir00:http`는 JSON 자동 추출되므로 `| spath` 생략):
     ```spl
     index=case_ir_00 sourcetype="ir00:http" | sort 0 _time | table _time event_uid src_ip dest_ip dest_port method uri user_agent bytes_in payload_sha256
     ```
   - **확보한 근거**: 정상 `/telemetry/heartbeat` 외에 비정상 `POST /upload/sync?id=fin04` (`Mozilla/5.0 (SsukgatSync/1.4)`, `2,910 bytes`, `payload_sha256 = 2362d3a9...`) 확인.
3. **[1차 역추적] 확보한 단서 2개(`Downloads` + `upload/sync`)로 단말 프로세스 조회**:
   - 사전에 내부 파일명을 알지 않고도, 티켓의 `Downloads`, 방금 찾은 `upload/sync`, 정상 비교군 `ITOps`만으로 `EventCode=1`을 조회합니다:
     ```spl
     index=case_ir_00 | spath | search EventCode=1 (CommandLine="*Downloads*" OR CommandLine="*upload/sync*" OR CommandLine="*ITOps*") | sort 0 _time | table _time EventCode event_uid ProcessId ParentProcessId Image ParentImage CommandLine
     ```
   - **확보한 근거**: 앞 3건은 승인된 정상 작업(`CHG-2026-0412`)이고, 뒤에 **`PID=2256` `wscript.exe` (`Downloads\Q4_Invoice_Review_2026.vbs`, `Q2` 답안)**와 **`PID=2956` (`PPID=4128` `cmd.exe`) `curl.exe` (`@E:\Temp\thumb_cache_04.jpg` → `/upload/sync`)**가 잡힙니다.
4. **[2차 역추적] `PID=2256`과 `PPID=4128`의 전체 프로세스 트리 펼치기**:
   - 두 실행 사이 2초 동안 어떤 명령들이 실행됐는지 PID/PPID 관계만으로 전체 사슬을 확인합니다:
     ```spl
     index=case_ir_00 | spath | search EventCode=1 (ProcessId=2256 OR ParentProcessId=2256 OR ProcessId=4128 OR ParentProcessId=4128) | sort 0 _time | table _time event_uid ProcessId ParentProcessId Image ParentImage CommandLine
     ```
   - **도출된 공격 사슬 (8건)**: `wscript.exe(2256)` → `cmd.exe(4128) winupdate_sync.cmd` → `whoami`/`ipconfig`/`net` 정찰 → `tar.exe`가 `E:\Temp\thumb_cache_04.zip` 생성 → `reg.exe`가 `HKCU\...\Run`에 `OneDriveHealthSync`(= `sync_monitor.cmd`) 등록 → `curl.exe`가 `E:\Temp\thumb_cache_04.jpg` 전송.
   - **제기된 의문**: `tar.exe`는 `.zip`을 만들었는데 왜 `curl.exe`는 `.jpg`를 보냈는가?
5. **[3차 역추적] `reg.exe`가 실제로 기록한 레지스트리 경로 확인(`EventCode=13`)**:
   ```spl
   index=case_ir_00 | spath | search EventCode=13 | table _time event_uid Image TargetObject Details
   ```
   - **확보한 근거**: 명령줄은 `HKCU`였지만 실제 `TargetObject`는 **`HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run\OneDriveHealthSync`**입니다. (게이트웨이 `05:58:40Z`와 단말 `05:58:46Z` 간 ~6초 차이는 호스트·게스트 시계 오차입니다.)
   - Downloads의 `Q4_Invoice_Review_2026.vbs`를 직접 실행한 프로세스 이름을 **`체크포인트` → `Q2`**에 제출합니다.

---

## Step 3. Step 2의 3가지 의문을 디스크(`.E01`)와 KAPE 아티팩트로 실물 입증 (12분, `Q3`, `Q4`)

- **도구**: `FTK Imager`, `HxD`, `RegistryExplorer`, `LECmd`, `PECmd`
1. **[의문 1 검증 — `.zip` vs `.jpg` 모순] FTK Imager (`C:\Program Files\AccessData\FTK Imager\FTK Imager.exe`)**:
   - `File` → `Add Evidence Item` → `Image File` → `D:\DFIR-Platform\evidence-vault\IR-00\IR00_finance_vol.E01` 열기.
   - `Partition 1` → `FINANCE_VOL [NTFS]` → `[root]` → `Temp` 폴더에서 빨간 X(삭제 표시) `thumb_cache_04.jpg`를 우클릭 → `Export Files`로 `C:\dfir-hot\active-analysis\IR-00\recovered`에 복원합니다.
2. **HxD (`C:\Program Files\HxD\HxD.exe`)로 확장자 위장 입증 및 압축 해제**:
   - 복원한 `thumb_cache_04.jpg`를 HxD로 열어 첫 4바이트가 JPEG(`FF D8 FF`)가 아닌 **`50 4B 03 04` (`PK..` = ZIP)**임을 확인합니다.
   - 해시가 Step 2 게이트웨이 로그의 `payload_sha256`과 일치하는지 확인하고 `.zip`으로 복사해 내부 유출 문서 3종을 확인합니다:
     ```powershell
     $rec = "C:\dfir-hot\active-analysis\IR-00\recovered\thumb_cache_04.jpg"
     Get-FileHash $rec -Algorithm SHA256
     Copy-Item $rec "C:\dfir-hot\active-analysis\IR-00\recovered\extracted.zip" -Force
     Expand-Archive "C:\dfir-hot\active-analysis\IR-00\recovered\extracted.zip" -DestinationPath "C:\dfir-hot\active-analysis\IR-00\recovered\unzipped" -Force
     Get-ChildItem "C:\dfir-hot\active-analysis\IR-00\recovered\unzipped"
     ```
   - 삭제 파일명과 실제 포맷을 **`체크포인트` → `Q3`**에 제출합니다.
3. **[의문 2·3 검증 준비] KAPE 트리아지 압축 해제**:
   ```powershell
   Expand-Archive "D:\DFIR-Platform\evidence-vault\IR-00\IR00_kape_triage.zip" -DestinationPath "C:\dfir-hot\active-analysis\IR-00\kape" -Force
   ```
4. **[의문 2 검증 — `HKU\.DEFAULT` 실물 확인] RegistryExplorer (`D:\Tools\ZimmermanTools\net\RegistryExplorer\RegistryExplorer.exe`)**:
   - Step 2 `EventCode=13`의 `TargetObject`가 `HKU\.DEFAULT`였으므로, `File` → `Load hive` → `C:\dfir-hot\active-analysis\IR-00\kape\C\Windows\System32\config\DEFAULT`를 엽니다.
   - `Software\Microsoft\Windows\CurrentVersion\Run`에서 악성 자동 실행 값 이름을 확인해 **`체크포인트` → `Q4`**에 제출합니다.
5. **[의문 3 검증 — `Downloads\.vbs` 생존 여부 확인 중 `.lnk` 발견] `LECmd` & `PECmd`**:
   - Step 2에서 `wscript.exe`가 실행한 `Q4_Invoice_Review_2026.vbs`가 실제로 남아 있는지 `Downloads` 폴더를 조회하면 `.vbs`는 삭제되고 **`Q4_Invoice_Review_2026.lnk`**만 남아 있습니다. `LECmd.exe`로 `.lnk` 내부의 타깃(`wscript.exe`)과 인자(`//B ...Q4_Invoice_Review_2026.vbs`)를 즉시 파싱하고, `PECmd.exe`로 프리페치 실행 기록을 교차 검증합니다:
     ```powershell
     Get-ChildItem "C:\dfir-hot\active-analysis\IR-00\kape\C\Users\dfiradmin\Downloads"
     & "D:\Tools\ZimmermanTools\net\LECmd.exe" -f "C:\dfir-hot\active-analysis\IR-00\kape\C\Users\dfiradmin\Downloads\Q4_Invoice_Review_2026.lnk"
     & "D:\Tools\ZimmermanTools\net\PECmd.exe" -f "C:\dfir-hot\active-analysis\IR-00\kape\C\Windows\prefetch\CMD.EXE-0BD30981.pf"
     ```
   - 사용자가 더블클릭한 문서 위장 파일이 `.lnk`였고, 실행 후 공격자가 `.vbs`만 지웠다는 초기 침투 고리가 완성됩니다.

---

## Step 4. Volatility 3 메모리 포렌식 — 지속성 스크립트 상주 여부 검증 (6분, `Q5`)

- **도구**: `D:\Tools\volatility3\vol.exe`
- **배경 의문**: Step 2(`reg.exe`)와 Step 3(`DEFAULT` 하이브)에서 확인한 `sync_monitor.cmd`가 등록만 된 것인지, 사고 직후에도 실제로 메모리에 살아 돌고 있었는지 확인합니다.
- **명령어**:
  ```powershell
  & "D:\Tools\volatility3\vol.exe" -f "D:\DFIR-Platform\evidence-vault\IR-00\IR00_memory.dmp" windows.info
  & "D:\Tools\volatility3\vol.exe" -f "D:\DFIR-Platform\evidence-vault\IR-00\IR00_memory.dmp" windows.pstree | Select-String -Pattern "cmd.exe|ping.exe"
  & "D:\Tools\volatility3\vol.exe" -f "D:\DFIR-Platform\evidence-vault\IR-00\IR00_memory.dmp" windows.cmdline | Select-String -Pattern "sync_monitor"
  ```
- **검증**: `sync_monitor.cmd`를 실행 중인 `cmd.exe`의 PID를 **`체크포인트` → `Q5`**에 제출합니다.

---

## Step 5. Wireshark 네트워크 패킷 분석 — 유출 본문 카빙 및 해시 교차 입증 (6분, `Q6`)

- **도구**: `C:\Program Files\Wireshark\Wireshark.exe` / `tshark.exe`
- **배경 의문**: Step 2 게이트웨이 로그와 Step 3 `.E01` 삭제 파일 복원 결과가 실제 네트워크 패킷 바이트와 100% 일치하는지 검증합니다.
1. `Wireshark`로 `D:\DFIR-Platform\evidence-vault\IR-00\IR00_capture.pcap`을 열고 디스플레이 필터에 `http.request.method == "POST"`를 입력합니다.
2. 승인된 정상 하트비트(`/telemetry/heartbeat`, `ITOps-AssetAgent/2.1`)와 악성 업로드 패킷을 구분하고, 악성 패킷을 우클릭 → `Follow` → `HTTP Stream`으로 `PK..` ZIP 바디를 확인합니다.
3. CLI 요약 조회 및 HTTP 유출 페이로드 카빙 · SHA-256 교차 검증:
   ```powershell
   & "C:\Program Files\Wireshark\tshark.exe" -r "D:\DFIR-Platform\evidence-vault\IR-00\IR00_capture.pcap" -Y "http.request" -T fields -e frame.number -e ip.src -e ip.dst -e tcp.dstport -e http.request.method -e http.request.uri -e http.user_agent
   New-Item -ItemType Directory -Force "C:\dfir-hot\active-analysis\IR-00\http_objects" | Out-Null
   & "C:\Program Files\Wireshark\tshark.exe" -r "D:\DFIR-Platform\evidence-vault\IR-00\IR00_capture.pcap" --export-objects "http,C:\dfir-hot\active-analysis\IR-00\http_objects"
   Get-FileHash "C:\dfir-hot\active-analysis\IR-00\http_objects\sync%3fid=fin04" -Algorithm SHA256
   ```
   - 추출된 `sync%3fid=fin04`(2,910 bytes)의 SHA-256이 Step 3에서 `.E01`에서 복원한 `thumb_cache_04.jpg`의 해시(`2362d3a9...`)와 100% 일치합니다.
4. 악성 POST 요청의 목적지 URI(쿼리 포함)를 **`체크포인트` → `Q6`**에 제출합니다.

---

## Step 6. 라이브 VM 인스턴스 현장 점검 (6분)

1. 포털 우측 **`VM 인스턴스`** 카드에서 **`인스턴스 생성하기 (Linked Clone)`** → `생성 후 시작`과 **`VMware 화면으로 열기 (GUI)`**를 모두 체크하고 생성해 `ir00-wkstn01`을 실행합니다 (USB HDD에서 첫 콜드 부팅 시 Windows 로그인 화면까지 약 2분 소요).
2. VMware Workstation 창에서 `dfiradmin` 계정(호스트 `D:\DFIR-Platform\base-templates\LOCAL_CREDENTIALS.txt`의 `win10-22h2-base` 비밀번호)으로 로그인한 뒤 게스트 PowerShell에서 오프라인 분석으로 특정한 제거(Eradication) 대상을 현장에서 직접 확인합니다:
   ```powershell
   Get-ChildItem "C:\Users\dfiradmin\Downloads", "C:\Users\Public\Documents"
   reg query "HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run"
   schtasks /query /tn "ITOps-WeeklyAssetAudit" /fo LIST
   ```
   - `OneDriveHealthSync` 지속성 키는 `HKCU`가 아니라 `HKEY_USERS\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run`에 기록되어 있습니다. `E:\` 데이터 볼륨은 `.E01` 이미징 후 안전 분리되어 있으므로 재무 문서 원본은 Step 3의 `.E01`에서 확인합니다.
3. 점검 후 포털 우측 **`VM 인스턴스`** 카드에서 `종료` → `삭제`로 핫 스토리지(`C:\dfir-hot\active-vms`)를 정리합니다.

---

## Step 7. Detection Engineering — 신규 Splunk 탐지 룰 작성 및 TP/FP 채점 (10분, `DET-01`, `DET-02`)

포털 **`탐지 룰`** 탭에서 Step 2~5에서 밝혀낸 사각지대를 메우는 신규 SPL을 작성해 실제 `dfir-splunk`에서 채점(`Ctrl+Enter`)하고, PASS 후 **`이 룰을 Splunk dfir_base에 저장`**을 클릭합니다.

- **`DET-01` (비표준 VBS 로더 · 위장 압축 · Run 키 지속성 — TP 3, FP 0)**:
  ```spl
  index=case_ir_00 | spath | where (EventCode="1" AND ((like(lower(Image), "%wscript.exe") AND like(lower(CommandLine), "%downloads%.vbs%")) OR (like(lower(Image), "%tar.exe") AND like(lower(CommandLine), "%thumb_cache_04%")))) OR (EventCode="13" AND like(lower(TargetObject), "%onedrivehealthsync%")) | table _time host EventCode event_uid Image CommandLine TargetObject Details
  ```
- **`DET-02` (소용량 HTTP POST 유출 — TP 2, FP 0, 정상 `/telemetry/heartbeat` 제외)**:
  ```spl
  index=case_ir_00 | spath | where (sourcetype="ir00:sysmon" AND EventCode="1" AND like(lower(Image), "%curl.exe") AND like(lower(CommandLine), "%/upload/sync%")) OR (sourcetype="ir00:http" AND method="POST" AND uri_path!="/telemetry/heartbeat" AND like(user_agent, "%SsukgatSync%")) | table _time host sourcetype event_uid uri user_agent bytes_in payload_sha256 CommandLine
  ```

---

## Step 8. PICERL IR 보고서 제출, 핵심 개념 복습 및 작업 공간 정리 (5분)

1. 포털 **`IR 보고서`** 탭에 Root Cause, UTC 타임라인(시계 오차 포함), IOC, 확산 차단(단말 격리·`10.10.10.1:8443` 차단·PID 종료), 원인 제거(`HKU\.DEFAULT` Run 키·배치 스크립트·바로가기 제거), 복구 및 교훈(`wscript` 통제·`DET-01`/`DET-02` 배포·유출 급여/계좌 대응)을 작성해 저장하고 루브릭 100% 충족을 확인합니다.
2. 체크포인트 6/6과 탐지 룰 2/2를 모두 통과하면 자동 해금되는 **`핵심 개념`** 탭에서 이번 사건의 핵심 원리 8가지를 복습합니다.
3. 임시 분석 폴더를 비워 NVMe SSD를 정리합니다:
   ```powershell
   Remove-Item -Recurse -Force "C:\dfir-hot\active-analysis\IR-00" -ErrorAction SilentlyContinue
   ```
