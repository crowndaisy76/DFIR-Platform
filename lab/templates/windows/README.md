# Windows 기본 VM 만들기

Wave 2에서 저장소 루트의 PowerShell로 실행한다. 빌더가 빈 가상 디스크에 Windows를 설치하고, 게스트가 재부팅한 뒤 VMware Tools가 완료 신호를 보낸 시점에 전원을 끄고 스냅샷을 만든다. 스냅샷은 나중에 복제할 수 있도록 보관하는 한 시점의 상태다.

| 프로필 | 설치 ISO와 기본 선택 |
| --- | --- |
| Win10_1903 | 한국어 Business, Enterprise 2번. `-Media1903 RetailEN`은 영어 Pro 3번 |
| Win10_22H2 | 영어 Enterprise Evaluation 1번 |
| Win11_25H2 | 한국어 Pro 3번. EFI와 Secure Boot를 켜고 설치 단계에서 TPM·Secure Boot·저장 용량 검사를 건너뛴다 |
| WinServer2022 | 영어 Standard Evaluation, 데스크톱 환경 2번. `-ServerIndex 4`는 Datacenter 데스크톱 환경 |

각 ISO의 전체 경로는 `config/images_catalog.yaml`에 있다. `-Name`에는 영문으로 시작하는 63자 이내의 새 VM 이름을 쓴다. Windows 안에서 쓰는 컴퓨터 이름은 앞 15자에서 끝의 붙임표를 뺀 값이다. 작업 폴더와 보관 폴더에는 전체 이름을 쓴다.

## 설치 전 확인

다음 명령은 ISO와 VMware 도구를 확인하고 실제 설치에 쓸 응답 XML을 메모리에서 만든다. 설치 대상, 언어, 디스크 크기를 출력한다.

~~~powershell
.\lab\templates\windows\build_windows_base.ps1 -Profile Win11_25H2 -DryRun
~~~

## 기본 VM 설치

다음 명령은 `dfiradmin`의 새 암호를 터미널에서 한 번 입력받는다. 무인 설치에서는 PowerShell이 암호를 보호하는 값(`SecureString`)을 `-AdminPassword`에 넘기거나, 실행 프로세스에 `DFIR_VM_ADMIN_PASSWORD` 환경 변수를 설정한다. W5의 VM별 암호는 16자 이상이며 D 드라이브의 `base-templates\LOCAL_CREDENTIALS.txt`에 보관한다. Windows 설치 중 필요한 일반 제품 키는 에디션 선택용이다. 정품 인증은 보유한 라이선스나 평가판 조건을 따른다.

~~~powershell
.\lab\templates\windows\build_windows_base.ps1 -Profile Win10_22H2
~~~

기본값은 vCPU 2개, RAM 4 GiB, SATA 디스크 40 GiB, NAT(VMnet8), e1000e 네트워크 카드다. 디스크 파일은 쓴 만큼 커진다. Windows 11에는 `-DiskGiB 64`를 쓴다. Windows 11 설치 프로그램은 운영체제 파일을 압축해서 저장한다. 빌더는 C 드라이브 작업 영역 전체의 30 GiB 한도에 여유를 두고 사용량을 점검한다.

설치 DVD가 키 입력을 기다리면 화면 없이 시작한 VM은 첫 부팅을 놓칠 수 있다. 빌더는 D 드라이브에 임시 DVD 파일을 만들고 그 안의 부팅 파일을 같은 Microsoft ISO에 든 무인 부팅용 파일로 바꾼다. 이 설치 DVD, 응답 DVD, VMware Tools DVD를 가상 SATA 포트 1~3에 연결한다. 작업이 끝나면 임시 DVD를 지운다.

같은 설치를 재시도할 때는 `new_boot_media.ps1`로 해당 원본 ISO에서 이미 만든 DVD 경로를 `-PreparedBootIso`에 넘길 수 있다. 이 경우 호출한 쪽이 재시도 후 DVD 파일을 지운다. Windows 설치 중에는 `stage_guest.cmd`가 초기 설정 파일을 게스트 디스크에 복사한다. 첫 관리자 로그인 때 Windows 작업 스케줄러가 이 파일을 시스템 계정으로 실행한다.

첫 스냅샷 `clean-unmonitored`에는 UTC 시각, 원격 데스크톱(RDP), PowerShell 원격 관리(WinRM), 프로세스 실행 기록(보안 이벤트 4688), PowerShell 명령 내용 기록이 들어 있다. 응답 DVD의 암호는 설치 중 로컬 관리자와 SYSTEM만 접근할 수 있는 빌드 미디어 폴더에 담긴다. 스냅샷 전에 DVD 연결을 해제하고, 호스트에서 응답 DVD를 지운다.

## 감시 도구가 있는 스냅샷

`-Monitored`를 추가하면 첫 스냅샷을 만든 뒤 Sysmon을 설치한다. 아래 예는 Splunk 전달기도 함께 설치한다. 게스트는 다음 부팅 때 준비된 DVD의 파일을 SHA-256 목록과 대조한 뒤 설치하고 일회용 예약 작업을 지운다.

~~~powershell
$msi = 'D:\DFIR-Platform\base-templates\_provisioning\splunkforwarder-10.6.1.1-b2ae2962645c-windows-x64.msi'
.\lab\templates\windows\build_windows_base.ps1 -Profile WinServer2022 -Monitored -SplunkMsi $msi
~~~

Sysmon은 `D:\Tools\SysinternalsSuite\Sysmon64.exe`와 보관 폴더의 `sysmonconfig.xml`을 사용한다. Splunk의 목적지는 `10.10.10.1:9997/TCP`다. 보안·Sysmon·PowerShell 이벤트를 읽도록 설정한다. 빌더는 게스트 서비스가 실행되는지 확인하고 `clean-monitored`를 만든다. 여러 복제본을 동시에 쓸 때는 각 게스트의 호스트 이름과 Splunk 인스턴스 ID를 고유하게 정한다.

## 보관과 오류 확인

작업 위치는 `C:\dfir-hot\active-vms\<이름>`이다. 설치를 마치면 전원이 꺼진 VM을 D 드라이브의 임시 폴더로 복사한다. 각 파일의 SHA-256과 보관 위치의 스냅샷 목록을 확인한 뒤 `D:\DFIR-Platform\base-templates\<이름>`을 결과로 남기고 C의 작업본을 지운다.

오류가 나면 게스트 내부의 `C:\ProgramData\DFIR\setup.log`, Windows 설치 로그 `C:\Windows\Panther\setuperr.log`, 호스트 작업 폴더의 `vmware.log`를 확인한다. 설치 화면은 VMware Workstation의 `vmcli.exe <VMX 경로> MKS captureScreenshot <PNG 경로>`로 확인할 수 있다. 빌더는 실패한 VM을 중지하고 조사할 수 있도록 작업본을 보존한다.

다음 명령은 D 드라이브에 보관한 Windows 10에서 임시 복제본을 부팅한다. VMware Tools와 IP 주소로 부팅을 확인한 뒤 메모리를 저장하고 Volatility의 `windows.info`로 Windows 빌드 정보를 읽는다. 결과는 JSON으로 출력하며 임시 복제본과 메모리 파일은 지운다.

~~~powershell
.\.venv\Scripts\python.exe .\lab\templates\windows\verify_windows_base.py win10-22h2-base --memory
~~~

## Linux 감시 도구

`provision_linux_monitored.sh`는 실험용 Linux 게스트 안에서 root로 실행한다. 명령 실행과 계정 파일 변경을 auditd에 기록하고, rsyslog를 통해 `10.10.10.1:5140/UDP`로 로그를 보낸다. 수신기가 TCP를 쓰면 `SYSLOG_PROTOCOL=tcp`로 바꾼다. 패키지가 설치되어 있지 않으면 게스트에서 해당 배포판 저장소에 접속할 수 있어야 한다.

~~~bash
sudo bash provision_linux_monitored.sh
sudo bash provision_linux_monitored.sh ./splunkforwarder-10.6.1.1-b2ae2962645c-linux-amd64.tgz
~~~

두 번째 명령은 배포사 해시를 확인하고 audit 로그를 Splunk의 9997/TCP로 보낸다. 다른 버전의 패키지는 해당 버전의 배포사 SHA-512를 `SPLUNK_SHA512`에 지정한다.
