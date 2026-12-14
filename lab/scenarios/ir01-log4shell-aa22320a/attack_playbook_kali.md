# {{CASE_ID}} - Edge Java Gateway (CVE-2021-44228) & CISA AA22-320A Lab Workbook

- Network: VMware VMnet1 Host-Only (192.168.213.0/24, air-gapped / no internet)
- Kali IP: {{KALI_IP}} (user: {{KALI_USER}})
- Target Edge Server (srv-edge01): {{TARGET_SRV_EDGE01_IP}} (Windows Server 2022)
- Target Service Port: TCP {{TARGET_SRV_EDGE01_PORT}} (CorpGatewayPortal, Apache Log4j2 2.14.1, JDK 8)
- Deferred Internal Target (srv-int01): {{TARGET_SRV_INT01_IP}}

## Endpoints & Logged HTTP Headers (srv-edge01:{{TARGET_SRV_EDGE01_PORT}})
- Health: http://{{TARGET_SRV_EDGE01_IP}}:{{TARGET_SRV_EDGE01_PORT}}/api/v1/health
- Status: http://{{TARGET_SRV_EDGE01_IP}}:{{TARGET_SRV_EDGE01_PORT}}/api/v1/status?node=srv-edge01
- Login:  http://{{TARGET_SRV_EDGE01_IP}}:{{TARGET_SRV_EDGE01_PORT}}/portal/login
- Logged Headers: X-Api-Version, User-Agent, X-Forwarded-For, If-Modified-Since

## Quick Connectivity Check (run in Kali Terminal)
  curl -i http://{{TARGET_SRV_EDGE01_IP}}:{{TARGET_SRV_EDGE01_PORT}}/api/v1/health
  curl -i http://{{TARGET_SRV_EDGE01_IP}}:{{TARGET_SRV_EDGE01_PORT}}/portal/login
  curl -i -H "X-Api-Version: 2.14.1-check" -H "User-Agent: AuditClient/1.0" \
    "http://{{TARGET_SRV_EDGE01_IP}}:{{TARGET_SRV_EDGE01_PORT}}/api/v1/status?node=srv-edge01"

## Official References
- NVD: https://nvd.nist.gov/vuln/detail/CVE-2021-44228
- Apache Advisory: https://logging.apache.org/log4j/2.x/security.html
- CISA & FBI Joint CSA AA22-320A: https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-320a
- Rapid7 Docs: https://docs.metasploit.com/

## When Finished
Do NOT power off the VMs manually. Return to the host chat and notify completion
so Phase B (finalize) executes CISA AA22-320A follow-up telemetry (including
RDP lateral movement to srv-int01), captures PCAP/RAM/KAPE/Golden VMs, and ingests Splunk.
