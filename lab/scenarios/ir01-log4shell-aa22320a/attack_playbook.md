# {{CASE_ID}} — {{TITLE}}

- **실습 세션 시작 (호스트 UTC)**: `{{STARTED_UTC}}`
- **분석용 Splunk 인덱스**: `index={{SPLUNK_INDEX}}` (`{{SPLUNK_URL}}`)
- **격리 네트워크 대역**: VMware `VMnet1` Host-Only (`192.168.213.0/24`, 외부 인터넷 완전 차단)
- **공식 참고 출처 (3중 출처 · 단일 보고서 원칙)**:
  1. **CVE / 벤더 권고**: [NVD CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) · [Apache Log4j2 Security Advisory](https://logging.apache.org/log4j/2.x/security.html)
  2. **공식 프레임워크 문서**: [Rapid7 Metasploit Framework Documentation](https://docs.metasploit.com/) · [Red Canary Atomic Red Team](https://atomicredteam.io/)
  3. **단일 침해사고 분석 보고서**: [CISA & FBI Joint CSA AA22-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-320a)

---

## 1. 라이브 격리 랩 토폴로지

| 노드 | 역할 | IP 주소 (`VMnet1`) | 대상 서비스 / 포트 | 기동 시점 |
| --- | --- | --- | --- | --- |
| `kali` | 검증 워크스테이션 (`{{KALI_USER}}`) | `{{KALI_IP}}` | Kali Linux GUI | Phase A (`start`) |
| `srv-edge01` | 경계 Windows Server 2022 Java 게이트웨이 | `{{TARGET_SRV_EDGE01_IP}}` | `CorpGatewayPortal` (`TCP {{TARGET_SRV_EDGE01_PORT}}`, Apache Log4j2 `2.14.1`) | Phase A (`start`) |
| `srv-int01` | 내부 Windows Server 2022 업무 서버 | `{{TARGET_SRV_INT01_IP}}` | 내부 RDP (`TCP 3389`), 파일·운영 공유 | Phase B (`finalize`, `kali` 정리 후 자동 기동) |

---

## 2. 경계 서비스 엔드포인트 및 로깅 대상 HTTP 헤더

`srv-edge01`에서 실행 중인 `CorpGatewayPortal`은 아래 엔드포인트와 HTTP 요청 헤더를 Apache Log4j2 `2.14.1` 로거로 `C:\CorpGateway\logs\gateway.log` 및 `C:\CorpGateway\logs\access.log`에 기록합니다.

- **상태 확인**: `http://{{TARGET_SRV_EDGE01_IP}}:{{TARGET_SRV_EDGE01_PORT}}/api/v1/health`
- **노드 상태 조회**: `http://{{TARGET_SRV_EDGE01_IP}}:{{TARGET_SRV_EDGE01_PORT}}/api/v1/status?node=srv-edge01`
- **게이트웨이 로그인 페이지**: `http://{{TARGET_SRV_EDGE01_IP}}:{{TARGET_SRV_EDGE01_PORT}}/portal/login`
- **Log4j2 로거에 기록되는 HTTP 헤더**: `X-Api-Version`, `User-Agent`, `X-Forwarded-For`, `If-Modified-Since`

---

## 3. 단계별 관측 대상 포렌식 아티팩트 매핑 (CISA `AA22-320A` 1:1 기준)

| 단계 | MITRE ATT&CK | 방어자가 이후 DFIR 분석에서 교차 검증할 원시 증거 |
| --- | --- | --- |
| **Phase A (사용자 직접 검증)** | `T1190` | `IR01_vmnet1_capture.pcap` HTTP 요청 페이로드·헤더, `IR01_srv-edge01_gateway.log`, `IR01_srv-edge01_access.log`, `srv-edge01` Sysmon `EventCode=1/3` |
| **Phase B Act 2 (경계 지속성)** | `T1053.005` / `T1059.001` | `srv-edge01` `C:\Windows\System32\Tasks\RuntimeBrokerService` XML, `Security 4698`, `Sysmon 1/11`, `PowerShell 4104` (승인 변경 작업 `CorpGatewayHealthCheck`와 구분) |
| **Phase B Act 3 (경계 정찰)** | `T1082`, `T1087.001`, `T1049`, `T1057` | `srv-edge01` `Sysmon EventCode=1`, `Security 4688`, `Prefetch(.pf)` |
| **Phase B Act 4 (RDP 측면 이동)** | `T1021.001` | `IR01_vmnet1_capture.pcap` (`TCP 3389`), `srv-edge01` `RDPClient 1024/1102`·`Sysmon 3`·레지스트리 `Terminal Server Client\Default`, `srv-int01` `Security 4624 (LogonType=10)`·`RemoteConnectionManager 1149`·`LocalSessionManager 21/24` |
| **Phase B Act 5~6 (내부 정찰·지속성·상주 워크로드)** | `T1082`, `T1087.001`, `T1053.005`, `T1090`, `T1496` | `srv-int01` RAM 덤프(`Volatility 3 pslist/cmdline`), `C:\ProgramData\RuntimeBroker\{edge-tunnel.yml, worker-pool.json}`, `Tasks\RuntimeBrokerWorker`, `@post-incident` 골든 VM |

---

## 4. Phase A 완료 후 자동 채증 전환 방법

Kali 워크스테이션에서 Phase A 실습 검증을 마쳤으면 호스트 대화창에 완료 의사를 알리거나 아래 명령으로 Phase B(`finalize`)를 실행합니다.

```powershell
python lab/orchestrator/purple_session.py finalize --case {{CASE_ID}}
```

Phase B가 시작되면 오케스트레이터가 `kali` VM을 먼저 종료·삭제해 RAM 4 GB와 SSD 용량을 회수한 뒤 `srv-int01`을 기동하고, CISA `AA22-320A` 후속 체인(실제 RDP 측면 이동 포함), 정상 업무 노이즈, 호스트별 순차 RFC 3227 채증(PCAP · 양쪽 RAM 덤프 · 양쪽 KAPE · 양쪽 `@post-incident` 골든 VM), Splunk `index={{SPLUNK_INDEX}}` 적재, Warm(`D:`) 아카이브 및 Google Drive 증분 백업까지 자동으로 마무리합니다.
