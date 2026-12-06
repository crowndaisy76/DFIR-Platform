# Real-World DFIR & AI Security 개인 플랫폼 마스터 설계안 (v3.1)

> [!IMPORTANT]
> **리소스 배분 원칙 (1인 장기 프로젝트 최적화)**
> - **웹 플랫폼 UI/CRUD (비중 10%)**: AI 코딩으로 빠르게 최소 기능(사건 브리핑, 해시/증거 링크, 채점·리포트 저장, AI 콘솔)만 구축하고 웹 개발에 시간을 쓰지 않습니다.
> - **실전 보안 인프라 구축 & DFIR/디포전 분석 (비중 45%)**: Splunk, Suricata, Sysmon, AD 등 실제 보안 환경을 구축·공격·채증하고, 이미 설치된 포렌식 도구(`FTK Imager`, `Autopsy`, `KAPE`, `Volatility 3`, `HxD`, `NTFS Log Tracker` 등)로 끝까지 분석합니다.
> - **깊이 있는 AI 엔지니어링 학습 & 구현 (비중 45%)**: 단순 API 챗봇이 아닌 **Custom MCP + LangGraph 에이전트 -> Hybrid/GraphRAG -> Eval-Driven Development -> 20TB Google Drive + Colab GPU 기반 파인튜닝/ML**까지 단계적으로 직접 구현합니다.

---

## 1. 실제 환경 스캔 결과 & 하드웨어 맞춤 아키텍처

실제 노트북 및 Google Drive 점검 결과를 기반으로, **병목(C: 용량, 외장 HDD 속도, 외장 GPU 부재)을 피하고 강점(32GB RAM, 16코어, 기설치 포렌식 풀세트, 20TB Google Drive)을 극대화**하는 구조입니다.

### 현재 보유 자산 현황
- **CPU / RAM / OS**: Intel Core Ultra 7 255H (16코어) · **32GB RAM** · Windows 11 Pro
  - 호스트(8GB) + WSL2 Docker Splunk/웹(6GB) + VMware 피해 Windows VM(6GB) + 공격자/FW VM(4GB) = 총 ~24GB로 **기업형 미니 랩 동시 가동 가능**
- **GPU**: Intel Arc 140T 통합 GPU (NVIDIA 전용 GPU 없음)
  - 로컬: API 기반 Agent/RAG/Eval + 경량 임베딩/소형 양자화 모델(Ollama) 실행
  - 딥러닝/파인튜닝: **Google Drive(20TB) + Google Colab GPU** 연계
- **가상화 & 컨테이너 (이미 구축됨)**:
  - **VMware Workstation** (`vmrun.exe`, `vmrest.exe`, **`vmss2core.exe`** 보유 -> VM 제어·공격·채증·메모리 덤프 변환 자동화 가능!)
  - **WSL 2 (Ubuntu) + `/usr/bin/docker`** (무거운 Docker Desktop 없이 Splunk Enterprise 및 취약 웹앱 초경량 구동)
  - VirtualBox 7.2.12, QEMU
- **포렌식·리버싱 도구 (이미 95% 완비!)**:
  - 이미징/마운트: `FTK Imager`, `Arsenal Image Mounter`, `RawCopy`
  - 디스크/NTFS/아티팩트: `Autopsy 4.23.1`, `KAPE`, `HxD`, `NTFS Log Tracker`, `analyzeMFT`, `PECmd`, `RegistryExplorer`, `REGA`, `LinkParser`, `winprefetchview`, `usbdeview`, `DB Browser for SQLite`, 브라우저 뷰어군, `DCode`, `SysinternalsSuite`, `Sysmon64`
  - 메모리/리버싱: `Volatility 3`, `DIE`, `Ghidra 11.4.3 (+ GhidraMCP)`, `IDA 9.1`, `JADX`, `CyberChef`, `Burp Suite`
  - **추가 설치할 것 단 3개**: `Wireshark` (PCAP 분석), `Splunk Enterprise` (WSL2 Docker), `Velociraptor` / `pfSense+Suricata` (확장 단계)

### 3-Tier 스토리지 최적화 전략 (필수!)

> [!WARNING]
> **`C:`(NVMe SSD) 여유 공간이 71.8GB**이고, **`D:`(WD My Passport 5TB, 여유 3.2TB)는 USB 외장 HDD**입니다.
> - `C:`에 대용량 `.E01`/`.mem`/VM 이미지를 쌓으면 금방 꽉 찹니다.
> - `D:`(외장 HDD)에서 Windows VM을 직접 부팅하거나 Autopsy 인덱싱을 돌리면 랜덤 I/O 때문에 극심하게 느려집니다.

```mermaid
flowchart LR
    T1["Tier 1: Hot - C: NVMe SSD (할당 상한 25~30GB) | 활성 VM 차분 디스크, 활성 Splunk 인덱스, 현재 분석 중인 KAPE/Autopsy 임시 DB"]
    T2["Tier 2: Warm - D: 5TB USB HDD (3.2TB 여유) | VM 베이스 골든 이미지, 완료 케이스 원시 증거(.E01/.mem/.pcap/KAPE.zip), 로컬 Vault"]
    T3["Tier 3: Cold & Cloud - Google Drive (20.1TB 여유) | 전체 케이스 영구 아카이브, AI 학습용 데이터셋, Colab GPU 마운트, 향후 배포 스토리지"]

    T1 <-->|"작업 시작 시 스테이징 / 완료 시 이동"| T2
    T2 <-->|"gdrive CLI 자동 동기화"| T3
```

---

## 2. 전체 시스템 아키텍처 (3-Zone + AI Core)

```mermaid
flowchart TB
    subgraph Zone1["Zone 1. Enterprise Attack Lab (로컬 VMware + WSL2 Docker)"]
        direction LR
        SL["WSL2 Docker: Splunk Enterprise + 취약 웹앱(React2Shell/Log4j 등)"]
        VM["VMware Workstation (vmrun 자동화): Windows 10/AD + Sysmon + 가상 USB + pfSense/Suricata"]
        CAP["자동 채증 파이프라인: FTK Imager(.E01) + vmss2core(.mem) + KAPE + tcpdump(.pcap) + Splunk Export"]
        SL <-->|"공격 이동 & 로그 전송(UF)"| VM
        VM --> CAP
        SL --> CAP
    end

    subgraph Zone2["Zone 2. Minimal Local Portal (FastAPI + 경량 Web UI, 노력 10%)"]
        direction LR
        UI["사건 티켓 · Chain of Custody(해시) · 원시 증거 경로/다운로드 · Splunk 링크 · 채점/리포트 저장"]
        VAULT["Evidence Vault (D:\DFIR-Platform <-> Google Drive 20TB)"]
    end

    subgraph Zone3["Zone 3. Real Analyst Workstation (현재 노트북 C:\Tools, 노력 45%)"]
        direction LR
        TOOLS["FTK Imager · Autopsy · KAPE · NTFS Log Tracker · REGA · Volatility 3 · HxD · Wireshark · Splunk SPL"]
    end

    subgraph Zone4["Zone 4. AI Engineering Lab (직접 구현 & 학습 메인 축, 노력 45%)"]
        direction LR
        AI1["L1: Custom MCP (Splunk/KAPE/Vol3) + LangGraph 자율 DFIR 에이전트"]
        AI2["L2: Hybrid RAG + Forensic GraphRAG + 소크라테스 멘토"]
        AI3["L3: Multi-Agent 노이즈/시나리오 생성기 + DFIR Eval 하네스"]
        AI4["L4: Google Drive 20TB + Colab GPU 파인튜닝(sLM LoRA) & ML 트리아지"]
    end

    CAP --> VAULT
    VAULT --> UI
    VAULT -->|"원시 증거 분석"| TOOLS
    SL -->|"SPL 직접 쿼리"| TOOLS
    TOOLS -->|"조사 결과 · SPL · IR 보고서 제출"| UI
    Zone4 <--> UI
    AI1 <-->|"Splunk API / 도구 호출 (Human vs AI 대결)"| SL
    AI3 -.->|"vmrun으로 정상 문서/노이즈/공격 주입"| VM
```

---

## 2-1. 드림핵 / HTB형 "라이브 VM 인스턴스 생성 · 접속" 아키텍처

단순히 미리 채증해둔 아티팩트 파일만 제공하는 것에서 한 단계 더 나아가, **사용자가 버튼을 눌러 침해된 VM 인스턴스를 직접 생성·접속해 라이브 대응(Live IR)과 직접 채증(FTK Imager/KAPE/WinPmem/Velociraptor)을 수행하는 구조**를 처음부터 설계에 통합합니다.

### 핵심 원리: Post-Incident Golden Snapshot + Copy-on-Write (CoW)
매번 사용자가 접속할 때마다 공격을 다시 실행하는 것이 아니라, **공격과 노이즈 주입이 완료된 직후의 상태(Compromised State)**를 읽기 전용 **골든 이미지**로 동결(`golden-images/`)해 두고, 인스턴스 요청 시 **수 MB짜리 차분 디스크(CoW 오버레이)**만 씌워 수 초 만에 격리된 인스턴스를 띄웁니다.

```mermaid
flowchart LR
    G["Golden Image (침해 직후 동결, 읽기 전용 20GB)"] -->|"Copy-on-Write (수 초 생성, 수 MB)"| U1["Instance #1 (사용자 A: 라이브 대응 · KAPE 직접 채증)"]
    G -->|"Copy-on-Write (수 초 생성, 수 MB)"| U2["Instance #2 (사용자 B: 초기화/재시도 시 오버레이만 삭제)"]
    U1 <-->|"RDP / SSH / Browser"| A1["접속 채널 (로컬: VMware/RDP | 배포: Guacamole / WireGuard VPN)"]
```

| 단계 | 하이퍼바이저 / 인스턴스 생성 방식 | 접속 방식 | 장점 & 실무 경험 가치 |
| :--- | :--- | :--- | :--- |
| **현재 (로컬 노트북)** | **VMware Workstation Linked Clone** (`vmrun.exe clone ... linked`) + WSL2 Docker | 로컬 RDP / SSH / VMware 콘솔 + `localhost:8000` Splunk | `C:\dfir-hot\active-vms`에 수 MB 차분 디스크만 생성 -> 5초 기동, 망가져도 1클릭 리셋, SSD 공간 최소화 |
| **장기 (드림핵/HTB형 서버 배포)** | **Proxmox / KVM-QEMU** (`qemu-img create -b golden.qcow2 -F qcow2`) + Docker/K8s | **Apache Guacamole** (웹 브라우저 내 RDP/SSH) 또는 **WireGuard VPN** | 실제 Cyber Range 아키텍처와 동일. TTL(1~2시간 유휴 자동 종료)로 자원 회수, Windows VM 운영 시 저비용 베어메탈/홈서버(Proxmox 64GB+ RAM)에서 현실적 운영 가능 |

> [!TIP]
> **두 모드의 시너지 (Offline + Live Hybrid)**
> 모든 케이스는 `case_manifest.yaml`에서 `offline_evidence`와 `live_vm_instance`를 동시에 선언할 수 있습니다.
> - **디포전 2급 실기형(Offline)**: 이미징·해시 검증된 `.E01` / `.mem` / `KAPE.zip`으로 정밀 사후 포렌식
> - **실전 침해대응형(Live VM)**: 살아있는 침해 서버(심지어 지속성/비커닝이 현재진행형인 상태!)에 직접 들어가 `netstat`/`Process Explorer`/Event Viewer/Splunk로 라이브 대응 후 직접 증거를 채증

---

## 3. 채용 JD & 디포전 2급 실기 2-Track 케이스 설계

취약점(Log4j, React2Shell 등)은 전체 사건의 **1막(초기 침투)**일 뿐이며, **다중 아티팩트 교차 분석 + 결손 증거 + 95% 이상의 정상 노이즈**를 원칙으로 합니다.

### Track A: 기업 침해사고 대응 (CERT / DFIR / SOC JD 중심)
- **IR-01 (웹 RCE -> 내부 Windows 침투 & 유출)**: WSL2 Docker 취약 웹앱(React2Shell/Log4j) 침투 -> 내부 자격 증명 탈취 -> VMware Windows 서버 이동 -> 기밀 파일 압축·유출 -> 웹 로그 일부 삭제.
  - 활용 도구: **Splunk(SPL)** + **Wireshark(PCAP)** + **KAPE / PECmd / RegistryExplorer**
- **IR-02 (피싱 -> 파일리스 PowerShell -> 메모리/AD 침해)**: 악성 LNK/문서 실행 -> 난독화 PowerShell 인메모리 실행 -> Scheduled Task 지속성 -> 자격 증명 덤프.
  - 활용 도구: **Splunk(Sysmon)** + **Volatility 3**(`vmss2core` 덤프) + **DIE / CyberChef / Ghidra**
- **IR-03 (취약점 없는 계정 탈취 & 내부자/원격 악용)**: 정상 계정으로 로그인해 관리 도구로 내부 파일 탐색·유출 (취약점 스캔이 아닌 **정상 vs 비정상 행위 패턴** 분석).
  - 활용 도구: **Splunk(위협 헌팅 SPL)** + **Autopsy / NTFS Log Tracker**
- **IR-04 (랜섬웨어 이중 갈취 초동 대응)**: 암호화 직전 데이터 유출 여부와 최초 유입 경로, 암호화 타임라인 규명.
  - 활용 도구: **FTK Imager** + **KAPE(`$MFT`, `$UsnJrnl`)** + **Splunk / Wireshark**

### Track B: 디지털포렌식전문가 2급 실기 & 디스크/아티팩트 심화
- **DF-01 (퇴사 예정자 기밀 문서 USB 유출)**: 가상 USB(`.vhd`) 마운트 -> 기밀 문서 복사 -> 원본 삭제 및 휴지통 비우기.
  - 훈련: 쓰기 방지 확인 -> **FTK Imager** `.E01` 이미징 및 MD5/SHA-256 무결성 검증 -> **Arsenal Image Mounter** -> **Autopsy / KAPE / REGA / usbdeview / LinkParser / NTFS Log Tracker**
- **DF-02 (고의 파손된 외장 매체 VBR/파티션 복구 & 파일 카빙)**: 파티션/VBR 손상 + 확장자 변조 은닉.
  - 훈련: **HxD** 수동 VBR 복구, 파일 시그니처 카빙, **Autopsy** 비할당/슬랙 영역 분석.
- **DF-03 (웹·브라우저·실행 흔적 분 단위 타임라인 복원)**: 내부 공모 후 브라우저 기록 삭제.
  - 훈련: **DB Browser for SQLite**, `chromehistoryview` / `browsinghistoryview`, `PECmd`, `DCode`, 타임라인 교차 검증.

---

## 4. 핵심 학습 축: AI 엔지니어링 4단계 심화 커리큘럼

웹 UI 개발 대신, 이 플랫폼을 **최신 AI 엔지니어링을 바닥부터 깊이 익히는 실험실**로 만듭니다. 기존에 `GhidraMCP`를 다뤄보신 경험을 확장해 **MCP -> LangGraph Agent -> Hybrid/GraphRAG -> Eval-Driven Dev -> Fine-tuning/ML** 순서로 실력을 쌓습니다.

| 단계 | 프로젝트 모듈 (실제 플랫폼 기능) | 핵심 AI 학습 주제 | 실행 환경 |
| :--- | :--- | :--- | :--- |
| **AI Level 1: Agent & MCP** | **`splunk-dfir-mcp` + `forensic-tools-mcp`** 서버 제작 & **LangGraph 자율 DFIR 분석 에이전트** | MCP 프로토콜 설계, Tool Calling, StateGraph 오케스트레이션, 대용량 로그 컨텍스트 압축, **Human vs AI 분석 벤치마크** | 로컬 노트북 + LLM API |
| **AI Level 2: RAG & GraphRAG** | **소크라테스식 DFIR 멘토** + **Forensic Attack Graph 추론 엔진** | BM25+Dense **Hybrid Search**, Cross-Encoder **Reranking**, 엔티티-관계 지식 그래프(**GraphRAG**) 멀티-홉 추론, 스포일러/환각 방지 가드레일 | 로컬 (Chroma/Qdrant + NetworkX) |
| **AI Level 3: Multi-Agent & Eval** | **AI 시나리오/정상 노이즈 생성 공장**(`vmrun` 연동) + **DFIR Eval Suite (LLM-as-a-Judge)** | Multi-Agent 협업(기획/문서 생성/공격 스크립트/출제), **Eval-Driven Development** (정답지 대비 에이전트 IOC F1·타임라인 정확도·환각률 정량 실험) | 로컬 노트북 + VMware `vmrun` |
| **AI Level 4: Fine-tuning & ML** | **오프라인 DFIR 전용 소형 모델(sLM)** + **악성 명령줄/트리아지 분류기** | 20TB Google Drive에 누적된 자체 데이터셋으로 **SFT/DPO + QLoRA 파인튜닝**, GGUF 양자화 후 로컬 Ollama 서빙, XGBoost/CodeBERT/GNN 이상탐지 | **Google Drive(20TB) + Colab GPU** -> 로컬 추론 |

---

## 5. 단계별 실행 로드맵 (현실적 착수 순서)

### Phase 0: 미니 Enterprise Lab & 3-Tier 기반 세팅
1. 프로젝트 저장소 구조 생성 및 스토리지 규칙 확정 (`C:` Hot / `D:\DFIR-Platform` Warm / Google Drive `DFIR-Platform` Cold) — **완료**
2. **Wireshark** 설치 및 **WSL2 Docker로 Splunk Enterprise** 구동 확인 (`http://localhost:8000`)
3. VMware Workstation에 경량 Windows 10 피해 PC(스냅샷 기반) + **Sysmon64 + Splunk Universal Forwarder** 연동 및 `vmrun.exe` Linked Clone 자동화 스크립트 구현

### Phase 1: 첫 2개 케이스 완주 & 표준 포맷 확정 (실전 감각 확보)
1. **케이스 1 (`IR-01` 또는 `DF-01` 선택)**을 실제 랩에서 수동/반자동 실행 -> `FTK Imager`, `vmss2core`, `KAPE`, `Splunk Export`, 골든 이미지 동결(`post-incident-frozen`)
2. 본인이 직접 `C:\Tools` 도구와 Splunk SPL로 끝까지 분석하며 표준 **`case_manifest.yaml` & `ground_truth.json`** 확정
3. 완성된 원시 증거 번들과 골든 이미지를 `D:\DFIR-Platform`와 **Google Drive(20TB)**에 동기화 후 `C:\dfir-hot\` 정리

### Phase 2: 경량 로컬 웹 포털(빠른 구축) + AI Level 1 (Splunk/KAPE MCP & 자율 에이전트)
1. AI 코딩으로 **최소 기능 로컬 웹 포털**(FastAPI + Next.js, 사건 목록/티켓/해시/증거 링크/채점·리포트 저장)을 빠르게 띄움
2. 본격적인 AI 학습 시작: **`splunk-dfir-mcp` + `forensic-tools-mcp`** 직접 구현 -> **LangGraph 자율 DFIR 에이전트**가 `IR-01`을 스스로 분석하게 돌려보고 내 분석과 첫 벤치마크 비교!

### Phase 3: AI Level 2~3 (Hybrid/GraphRAG + Eval + Multi-Agent 노이즈 공장) & 보안 인프라 확장
1. **Multi-Agent 노이즈/시나리오 생성기 + `vmrun.exe` 자동화** 구축 -> 케이스(`IR-02~04`, `DF-02~03`)를 빠르고 현실적으로 양산
2. **pfSense + Suricata(IDS)** 및 **Windows AD**로 랩 확장
3. **Hybrid/GraphRAG 멘토** 및 **DFIR Eval Suite(LLM-as-a-Judge + 에이전트 성능 자동 채점)** 완성

### Phase 4: AI Level 4 (Colab 파인튜닝) & 드림핵형 공개 서버 전환 (장기)
1. Google Drive 20TB에 누적된 자체 DFIR 케이스 데이터셋으로 **Colab GPU에서 QLoRA 파인튜닝 / 트리아지 ML 실험**
2. 검증된 케이스 번들(Google Drive/Object Storage) + KVM/Proxmox QCOW2 라이브 VM(Guacamole/WireGuard) + 읽기 전용 Splunk 컨테이너를 외부 서버로 배포
