# {{CASE_ID}} Log4Shell (CVE-2021-44228) Purple Team 학습 워크북

- **시나리오**: {{TITLE}}
- **세션 시작 시각 (UTC)**: `{{STARTED_UTC}}`
- **격리 랩 주소 (`VMnet8 10.10.10.0/24`)**:
  - 평가자 VM (`kali`): `{{KALI_IP}}` (계정: `{{KALI_USER}}`)
  - 취약 타겟 VM (`solr01`): `http://{{TARGET_SOLR01_IP}}:{{TARGET_SOLR01_PORT}}` (Apache Solr 8.11.0 / Log4j2 2.14.1)
  - MITRE Caldera 콘솔 (선택): `{{CALDERA_URL}}`
  - Splunk 분석 콘솔: `{{SPLUNK_URL}}` (`index={{SPLUNK_INDEX}}`)

---

## 1. CVE-2021-44228 (Log4Shell) 핵심 동작 원리 — 면접 정리

1. **근본 원인 (Root Cause)**
   - Apache Log4j2(`2.0-beta9` ~ `2.14.1`)의 `MessagePatternConverter`가 로그 문자열을 기록할 때 메시지 본문에 포함된 동적 조회 표현식(Lookup, 특히 JNDI Lookup)을 자동으로 평가하는 기능이 기본 활성화되어 있었습니다.
   - HTTP 요청의 URI 파라미터, `User-Agent`, `X-Api-Version`, `X-Forwarded-For` 등 외부 입력값이 별도 필터링 없이 Log4j2 로거로 전달되면, 서버의 JVM이 해당 표현식을 해석해 외부 디렉터리 서비스(LDAP/RMI/DNS)로 아웃바운드 조회를 수행합니다.
2. **단계별 연쇄 메커니즘 (Chain)**
   - **1단계 (입력 주입)**: 외부 요청의 파라미터 또는 HTTP 헤더에 JNDI 조회 문자열이 포함되어 타겟 Java 서버(Apache Solr 8.11.0)로 전달됩니다.
   - **2단계 (로그 평가 및 아웃바운드 연결)**: Log4j2가 요청을 기록하는 과정에서 문자열을 해석해 타겟 서버가 외부 LDAP/DNS 서버로 직접 아웃바운드 네트워크 연결을 시도합니다.
   - **3단계 (원격 클래스/객체 로딩 또는 환경 변수 유출)**: 외부 디렉터리 응답에 따라 타겟 JVM이 원격 Java 클래스 참조를 로드하거나, DNS/LDAP 조회 경로에 민감 환경 변수(AWS 키, 시스템 속성 등)가 노출됩니다.
3. **공식 참고 자료**
   - Apache Log4j 보안 권고: `https://logging.apache.org/log4j/2.x/security.html`
   - NVD 상세 페이지: `https://nvd.nist.gov/vuln/detail/CVE-2021-44228`
   - 로컬 Vulhub 환경 설명서: `D:\DFIR-Platform\purple-team\vulhub\log4j\CVE-2021-44228\README.md`

---

## 2. 실습 및 관찰 체크포인트

### 단계 1 — 서비스 식별 (`T1046`)
Kali 터미널에서 타겟 서버 포트와 실행 중인 Apache Solr 버전을 확인합니다:
```bash
nmap -sV -p {{TARGET_SOLR01_PORT}} {{TARGET_SOLR01_IP}}
curl -I http://{{TARGET_SOLR01_IP}}:{{TARGET_SOLR01_PORT}}/solr/admin/cores
```
- **확인할 DFIR 흔적**: `IR01_vmnet8_capture.pcap`의 TCP `8983` 핸드셰이크, Solr HTTP 응답 헤더, 컨테이너 로그의 `/solr/admin/cores` 요청 기록.

### 단계 2 — 취약 동작 검증 및 네트워크 관찰 (`T1190`)
- 로컬 Vulhub 설명서(`D:\DFIR-Platform\purple-team\vulhub\log4j\CVE-2021-44228\README.md`)와 공식 보안 권고를 참고해, 격리된 `{{TARGET_SOLR01_IP}}:{{TARGET_SOLR01_PORT}}`와 본인 Kali 리스너(`{{KALI_IP}}`) 사이에서 Log4j2가 실제 아웃바운드 조회를 발생시키는지 확인합니다.
- **확인할 DFIR 흔적**:
  - **네트워크(PCAP)**: `{{KALI_IP}}` → `{{TARGET_SOLR01_IP}}:8983` 인바운드 HTTP 요청 직후, 역방향(`{{TARGET_SOLR01_IP}}` → `{{KALI_IP}}`)으로 발생하는 아웃바운드 TCP/DNS/LDAP 패킷 시퀀스
  - **애플리케이션 로그(`IR-01_ir01-solr01_vulhub.log`)**: Solr Jetty/Log4j 로그에 기록된 비정상 요청 파라미터·예외 스택 트레이스(`javax.naming`, `InitialContext`, `LdapCtx` 등)
  - **호스트 아티팩트(`auditd` / Linux 트리아지)**: `java` 프로세스 트리 및 후속 자식 프로세스 생성 흔적

### 단계 3 — 실습 종료 후 자동 후속 행위 · 노이즈 · 채증 (`finalize`)
실습을 마치면 호스트에서 아래 명령을 실행하거나 에이전트에게 완료를 알려 주세요:
```powershell
python lab/orchestrator/purple_session.py finalize --case {{CASE_ID}}
```
실행 시 자동으로:
1. Linux 호스트 침투 후 정찰 단계(`T1082`, `T1049`, `T1057`) + 사후 정상 업무 노이즈(`linux-web-ops`) 주입
2. `IR01_vmnet8_capture.pcap` 회수 및 Kali 임시 VM 정리
3. `ir01-solr01` Linux 트리아지 + Solr Docker 로그 수집 + `@post-incident` 골든 VM 동결
4. Splunk `index={{SPLUNK_INDEX}}` 적재, Tier-2 Warm 아카이브, Google Drive 백업, 이 학습 문서 하단 SHA-256 자동 기록이 순차 수행됩니다.

---

## 3. 방어 · 탐지 · 완화 조치 (면접 핵심 답변 정리)

- **탐지 포인트 (SIEM / 네트워크)**:
  - 웹/프록시 로그의 URI·User-Agent·Referer·커스텀 헤더 내 난독화 포함 JNDI lookup 패턴 탐지
  - 방화벽/PCAP에서 웹·애플리케이션 서버(`java` 프로세스)가 외부로 **아웃바운드 LDAP(389/636/1389)·RMI(1099)·비인가 DNS** 연결을 시도하는 행위 탐지 (난독화 우회에도 강함)
  - EDR/auditd에서 `java` 프로세스가 `/bin/sh`, `/bin/bash`, `curl`, `wget`, `python` 등 쉘/다운로더를 자식 프로세스로 생성하는 행위 탐지
- **완화 및 패치**:
  - Log4j `2.17.1+`(Java 8 기준) 업그레이드 (Message Lookups 완전 비활성화 및 JNDI 기본 차단)
  - 임시 완화(레거시): `JndiLookup.class` 클래스패스 제거, 아웃바운드 이그레스(Egress) 방화벽 화이트리스트 적용, WAF 룰 적용

---

## 4. 개인 실습 기록 (직접 작성)

- **실습 중 관찰한 요청·응답 및 아웃바운드 연결**:
  - (직접 기록)
- **Wireshark / Splunk(`index={{SPLUNK_INDEX}}`)에서 확인한 핵심 IOC 및 타임라인**:
  - (직접 기록)
- **면접 대비 한 줄 요약**:
  - (직접 기록)
