# IR-01 Hardened Baseline & Local Evidence Ingestion Workflow

이 디렉터리는 `CVE-2021-42013`에 대한 **방어적 Apache `2.4.51+` 보안 설정 기준선**과, 본인의 격리 랩에서 직접 채증한 원시 증거물을 `D:\DFIR-Platform\evidence-vault\IR-01` 및 `cases/IR-01/case_manifest.yaml`에 편입하는 표준 절차를 제공합니다.

## 1. 방어 설정 핵심 (`httpd-hardened.conf`)
- **패치 버전 고정**: `httpd:2.4.51-alpine` 이상 사용 (`CVE-2021-41773`·`CVE-2021-42013` 패치 포함)
- **기본 거부 정책**: `<Directory />`에 `Require all denied` 적용해 문서 루트 외부 파일 접근 차단
- **공격 표면 제거**: 불필요한 `mod_cgi` / `mod_cgid` 미로드, 컨테이너 `read_only: true` 및 `noexec` 마운트

## 2. 기준선 실행 (WSL2 Docker)
```bash
docker compose -f lab/scenarios/ir01-baseline/docker-compose.yml up -d
curl -i http://127.0.0.1:8085/
docker compose -f lab/scenarios/ir01-baseline/docker-compose.yml down
```

## 3. 직접 채증한 증거물 편입 절차
1. 격리 랩에서 수집한 원시 파일(`.E01`, `KAPE.zip`, `.dmp`, `.pcap`, 로그 아카이브)을 `C:\dfir-hot\staging\IR-01\`에 배치합니다.
2. 해시 계산 및 매니페스트 스니펫 생성:
   ```powershell
   .\.venv\Scripts\python.exe lab\orchestrator\acquire.py hash C:\dfir-hot\staging\IR-01 --format yaml
   ```
3. Warm Vault 아카이브 및 무결성 검증:
   ```powershell
   .\.venv\Scripts\python.exe scripts\storage_sync.py archive --case IR-01 --clean
   .\.venv\Scripts\python.exe scripts\storage_sync.py validate --case-dir cases\IR-01
   ```
4. `cases/IR-01/case_manifest.yaml`의 `status`를 `ready`로 전환하고, 본인 랩 실측값으로 `cases/IR-01/ground_truth.json`의 플레이스홀더를 채운 뒤 포털에서 분석을 진행합니다.
