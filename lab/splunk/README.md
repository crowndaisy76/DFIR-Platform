# 로컬 Splunk 실습

Windows에서 [Splunk Web](http://localhost:8000)을 열고 `admin`으로 로그인합니다. 암호는 이 폴더의 `.env`에서 확인합니다. 로그를 보낼 때 쓰는 열쇠 `SPLUNK_HEC_TOKEN`도 같은 파일에 있습니다. 이 호스트에는 두 값이 이미 생성돼 있습니다.

## 시작과 중지

프로젝트의 `lab\splunk` 폴더에서 PowerShell로 실행합니다. `start`는 Ubuntu와 컨테이너를 시작하고 준비가 끝날 때까지 기다립니다. 실습 중 WSL이 쉬는 상태로 들어가지 않도록 숨겨진 `docker wait` 프로세스 하나를 둡니다. `stop`은 컨테이너를 멈추고 데이터는 보존합니다.

```powershell
.\manage_splunk.ps1 start
.\manage_splunk.ps1 status
.\manage_splunk.ps1 smoke-test
.\manage_splunk.ps1 logs
.\manage_splunk.ps1 stop
```

처음 복사한 환경에서는 `.env.example`을 `.env`로 복사합니다. `SPLUNK_PASSWORD`에는 영문 대·소문자와 숫자가 섞인 긴 새 암호를, `SPLUNK_HEC_TOKEN`에는 PowerShell의 `[guid]::NewGuid()` 결과를 넣습니다. 관리 도구는 Windows의 Python 3과 Ubuntu의 Docker Compose를 사용합니다. 검사는 실습용 로컬 인증서를 허용하며 암호를 루프백 주소로만 보냅니다.

## 로그를 받는 곳

| 용도 | 주소 | 저장할 곳 |
|---|---|---|
| 웹 로그인 | `http://localhost:8000` | Windows와 Ubuntu에서 사용 |
| 관리·검색 API | `https://localhost:8089` | 계정 인증 필요 |
| HTTP 이벤트 수집기(HEC) | `https://localhost:8088/services/collector/event` | 기본값은 `dfir_smoke`. `windows`, `linux`, `network`, `mobile`도 선택 가능 |
| Splunk 전송기(Universal Forwarder) | TCP `9997` | 보내는 쪽 입력 설정에서 `index` 지정 |
| 일반 시스템 로그(Syslog) | WSL TCP·UDP `5140` | TCP는 `linux`, UDP는 `network` |

이 호스트는 WSL의 독립된 사설망(NAT)을 사용합니다. 미러 모드에서 Windows의 `localhost`는 열렸지만 VMware 어댑터 주소는 시간 초과였습니다. VMware에서 들어오는 길은 **관리자 PowerShell**에서 아래 명령으로 설치합니다. Windows 호스트의 루프백으로 연결하므로 WSL의 내부 IP가 바뀌어도 주소를 다시 적을 필요가 없습니다.

```powershell
.\vmware-ingress.ps1
netsh interface portproxy show v4tov4
```

VMnet8에서는 `10.10.10.1:9997`과 `10.10.10.1:8088`, VMnet1에서는 `192.168.213.1:9997`을 사용합니다. 방화벽은 해당 가상 어댑터와 같은 /24 대역에서 오는 TCP 연결만 허용합니다. 8000·8089는 루프백용입니다. Windows의 `portproxy`는 TCP를 전달합니다. 5140의 두 입력은 WSL 안에서 사용할 수 있습니다. VM에서 직접 TCP 연결을 확인하는 예입니다.

```powershell
Test-NetConnection 10.10.10.1 -Port 9997
```

Windows 또는 Linux 전송기의 `etc/system/local/outputs.conf`에는 아래처럼 받는 주소를 지정합니다. 이 랩의 9997은 격리된 VMware 망에서 쓰는 일반 Splunk TCP입니다. 전송기 입력의 `index = windows` 또는 `index = linux`를 확인하고 전송기를 재시작합니다.

```ini
[tcpout]
defaultGroup = dfir_lab

[tcpout:dfir_lab]
server = 10.10.10.1:9997
```

## 사건별 기록과 탐지 규칙

다음 명령은 사건 `IR-01`의 저장 공간(인덱스) `case_ir_01`을 만듭니다. HEC로도 이 인덱스에 보내려면 Splunk의 **Settings → Data inputs → HTTP Event Collector → dfir_hec**에서 허용 인덱스에 추가합니다.

```powershell
.\manage_splunk.ps1 add-case-index IR-01
.\manage_splunk.ps1 export-index case_ir_01 D:\DFIR-Platform\splunk-exports\IR-01.jsonl.gz
```

내보내기는 검색 기간 전체에서 사건 원문(`_raw`), 시각(`_time`), 출처를 한 줄에 한 건씩 보관합니다. 대상 이름이 이미 있으면 중단합니다. 이 파일은 이벤트 보관본입니다. Splunk 자체를 복구할 때는 설정과 인덱스 버킷을 별도로 백업합니다.

일곱 기본 규칙은 Splunk의 **Settings → Searches, reports, and alerts**에서 앱 `dfir_base`로 찾습니다. 자동 실행은 꺼져 있습니다. Windows 규칙은 Sysmon 또는 보안 이벤트의 필드 이름을 사용합니다. 네트워크 규칙에는 출발지·송신 바이트·외부 전송 방향이 필요합니다. 실제 로그 한 건을 먼저 열어 필드 이름을 확인하세요. 아래처럼 앱의 **Search**에서 사건 인덱스를 검색하고, 결과가 맞으면 **Save As → Report**로 사건 전용 이름을 붙입니다.

```spl
index=case_ir_01 EventCode=4698 | table _time host TaskName
```

파일로 관리하려면 `apps/dfir_base/default/savedsearches.conf`에 고유한 검색 이름과 `search = ...`를 추가합니다. 이때 검증 도구가 확인하는 기본 규칙 일곱 개의 이름은 그대로 둡니다. `stop`과 `start`를 차례로 실행하면 새 설정이 적용됩니다. UI에서 저장한 `local/` 설정은 유지됩니다.

## 저장 공간

실시간 데이터와 설정은 Ubuntu의 ext4 Docker 볼륨 `splunk_var`, `splunk_etc`에 둡니다. Docker가 부팅할 때 읽기 전용 앱 원본을 설정 볼륨으로 복사합니다. 로그와 설정의 실제 사용량은 다음 명령으로 확인합니다.

```powershell
wsl -d Ubuntu -- docker exec -u splunk dfir-splunk du -sh /opt/splunk/var /opt/splunk/etc
```

`dfir_smoke`는 128MB·7일, 기본 분석 인덱스 네 개와 사건 인덱스는 각각 2,048MB·90일로 제한합니다. 오래된 데이터는 제한에 닿으면 사라질 수 있으므로 사건 종료 시 외장 드라이브로 내보냅니다. Docker 이미지, Splunk 내부 로그, 검색 임시 파일도 C드라이브를 사용합니다. 인덱스별 제한만으로 C드라이브 전체의 사용량이 제한되지는 않습니다.
