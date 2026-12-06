# Incident Ticket: [TEMPLATE-01]

- **접수 시각 (UTC)**: YYYY-MM-DD HH:MM:SSZ
- **제보자**: SOC 보안관제팀 / 사내 인프라팀
- **심각도**: High
- **대상 자산**: (예: `DMZ-WEB-01`, `FIN-PC-04`)

## 1. 사건 개요 (Initial Report)
> 실제 현업 티켓처럼 불완전하거나 일부 추측이 섞인 초기 제보 내용을 작성합니다.

## 2. 인계된 증거물 및 접근 환경 (Chain of Custody)
- 오프라인 증거물: `case_manifest.yaml` 내 해시값(MD5/SHA-256) 확인 후 분석 시작
- 라이브 환경:
  - Splunk Index: `index=case_template01`
  - Live VM Instance: (해당 시 Linked Clone / RDP / SSH 정보)

## 3. 분석 목표
1. 획득한 증거물의 무결성 검증
2. 최초 침투 경로(Initial Access) 및 근본 원인(Root Cause) 규명
3. 침투 이후 전체 행위 타임라인(UTC) 및 피해 범위(Scope) 파악
4. 공격자 지속성(Persistence) 및 IOC 추출
5. 격리·제거·재발 방지 조치(IR 보고서) 작성
