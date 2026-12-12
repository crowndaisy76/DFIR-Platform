# MITRE Caldera v5 (`dfir-caldera`)

로컬 격리 랩 Stage 2 `caldera` 어댑터([`stage2_runners.py`](../orchestrator/stage2_runners.py))와 연동되는 **MITRE Caldera v5.2.0** (`ghcr.io/mitre/caldera:latest`, Magma UI + Sandcat + Stockpile + Atomic 플러그인 포함) 컨테이너 스택입니다.

## 초기 설정 및 기동

```powershell
# 1) 로컬 전용 API 키·계정 비밀번호 생성 (.gitignore로 보호됨)
.\.venv\Scripts\python.exe lab/caldera/init_local_config.py

# 2) WSL2 Docker에서 dfir-caldera 기동 (http://127.0.0.1:8888)
wsl -d Ubuntu -- bash -lc "cd /mnt/c/Users/gksgm/.gemini/antigravity/scratch/dfir-platform/lab/caldera && docker compose up -d"

# 3) 상태 및 stage2_runners.py 연동 확인
.\.venv\Scripts\python.exe lab/orchestrator/stage2_runners.py caldera-status
```

## 격리 VM(VMnet8)에서 Sandcat 에이전트를 연결할 때 (선택)

`dfir-caldera`는 보안을 위해 호스트 루프백(`127.0.0.1:8888`, `7010`, `7012`)에만 바인딩됩니다. 격리된 `VMnet8`(`10.10.10.0/24`) 게스트 VM에서 `http://10.10.10.1:8888`로 Sandcat 에이전트를 연결하려면 관리자 PowerShell에서 1회 실행합니다.

```powershell
powershell -ExecutionPolicy Bypass -File "lab\caldera\vmware-ingress-caldera.ps1"
```

## 웹 UI 접속 및 자격 증명
- 웹 UI (Magma v5): `http://127.0.0.1:8888`
- 계정(`red` / `blue`) 비밀번호와 `CALDERA_API_KEY`: 로컬 전용 [`lab/caldera/.env`](./.env) 참조 (Git 커밋 제외)
