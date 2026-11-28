# MITRE Engage Deception Activity Mapping

This document maps each Chakravyuha lab module to its corresponding ATT&CK technique and MITRE Engage deception activity. The mapping is based on [MITRE Engage](https://engage.mitre.org/) activity definitions and is used to justify the deception infrastructure deployed in the lab.

## Mapping Table

> **Disclaimer:** Module 01's deception asset (`svc.sqlreport`) is deployed and verified, though not before Module 1 ran — see decisions.md. The deception assets listed for Modules 02-09 below are planned design intent and have not been built yet.

| Module | ATT&CK Technique | Technique Name | Engage Activity ID | Engage Activity Name | Deception Asset Deployed | Operational Goal |
|--------|------------------|----------------|--------------------|----------------------|--------------------------|------------------|
| 01 | T1558.003 | Kerberoasting | EAC0002 | **Credential** | `svc.sqlreport` with honey SPN `MSSQLsSvc/SQLPROD01.corp.chakravyuh.local:1433` | Lure attacker into requesting ticket for fake SQL service; detect via Rule 100102 |
| 02 | T1558.004 | AS-REP Roasting | EAC0002 | **Credential** | `svc.asrep` (no pre-auth required) | Detect AS-REQ for accounts without pre-auth |
| 03 | T1550.002 | Pass-the-Hash | EAC0004 | **Session** | Honey share `\\SRV-01\IT_Backups` with planted NTLM hash artifact | Trigger PtH attempt; alert on anomalous Logon Type 3 from Kali IP |
| 04 | T1558.002 | Silver Ticket | EAC0004 | **Session** | Exported ticket for `svc.sqlreport` planted on WS-01 desktop | Detect ticket reuse from unauthorized host |
| 05 | T1558.001 | Golden Ticket | EAC0003 | **Identity** | Fake `krbtgt` hash planted in `IT_credentials_backup.pdf` | Detect forged tickets with abnormal lifetime/end-time |
| 06 | T1003.006 | DCSync | EAC0001 | **Data** | Deception OU with fake privileged accounts | Detect Directory Replication requests from non-DC |
| 07 | T1078.002 | BloodHound ACL Abuse | EAC0005 | **Privilege** | Over-permissive ACLs on `CN=Deception_Admins,OU=IT` | Detect ACL enumeration and abuse chains |
| 08 | T1555 | LAPS Bypass | EAC0006 | **Local Account** | Fake LAPS password in `C:\IT$\Scripts\laps-backup.ps1` | Detect unauthorized LAPS reads |
| 09 | T1649 | AD CS ESC1 | EAC0007 | **Certificate** | Vulnerable template `Chakravyuha_User` with `Enrollee Supplies Subject` | Detect certificate request abuse |

## Engage Activity Definitions (from engage.mitre.org)

### EAC0001 - Data
> **Objective:** Expose adversary to synthetic or modified data.
> **Application:** Plant false credentials, documents, or configuration files that lead adversaries toward monitored systems.

### EAC0002 - Credential
> **Objective:** Expose adversary to synthetic or modified credentials.
> **Application:** Create honey accounts, service accounts with SPNs, or planted credentials that trigger alerts when used.

### EAC0003 - Identity
> **Objective:** Expose adversary to synthetic or modified identities.
> **Application:** Create fake user/service accounts with attractive privileges or group memberships.

### EAC0004 - Session
> **Objective:** Expose adversary to synthetic or modified sessions.
> **Application:** Plant session artifacts (tickets, tokens, hashes) that can be reused and monitored.

### EAC0005 - Privilege
> **Objective:** Expose adversary to synthetic or modified privileges.
> **Application:** Create over-privileged accounts or misconfigured ACLs that attract privilege escalation attempts.

### EAC0006 - Local Account
> **Objective:** Expose adversary to synthetic or modified local accounts.
> **Application:** Plant local administrator credentials or LAPS-managed passwords in accessible locations.

### EAC0007 - Certificate
> **Objective:** Expose adversary to synthetic or modified certificates.
> **Application:** Configure vulnerable certificate templates or plant PFX files for certificate abuse detection.

## Deception Architecture in Chakravyuha

### Network Placement
- **SIEM (192.168.10.50):** Central log collection, Wazuh rule evaluation
- **DC-01 (192.168.10.10):** AD DS, KDC, SPN registration for honey accounts
- **SRV-01 (192.168.10.20):** File server hosting honey shares and planted documents
- **WS-01 (192.168.10.30):** Endpoint with planted artifacts (desktop, C:\IT$)
- **WS-02 (192.168.10.31):** Clean endpoint for baseline comparison
- **Kali (192.168.10.100):** Attacker perspective; source of all adversarial telemetry

### Deception Credential Inventory

| Account | Type | Password/Secret | Location Planted | Engage Activity |
|---------|------|-----------------|------------------|-----------------|
| `svc.sqlsvc` | Service (vulnerable) | `<redacted>` | SPN registered on DC | — (Target for remediation) |
| `gmsa.sqlsvc` | gMSA (remediated) | Auto-rotated 120-char | SPN migrated from svc.sqlsvc | — (Defense) |
| `svc.sqlreport` | Service (honey) | `<redacted>` | Honey SPN on DC (created 2026-10-23) | EAC0002 - Credential |
| `svc.asrep` | User (honey) | No pre-auth required | AD Users & Computers | EAC0002 - Credential |
| `krbtgt_fake` | Identity (fake) | N/A | `IT_credentials_backup.pdf` on WS-01 (2026-07-01) | EAC0003 - Identity |
| `employees.csv` | Filler/bait | Canary token (CSV) | `C:\Users\Administrator\employees.csv` on DC-01 (2026-06-28) | EAC0001 - Data |

### Detection-to-Deception Traceability

Each Wazuh rule maps to a specific deception asset:

| Wazuh Rule | Deception Asset | Engage Activity | Alert Meaning |
|------------|-----------------|-----------------|---------------|
| 100102 | `svc.sqlreport` SPN | EAC0002 | Attacker requested RC4 ticket for honey SPN from Kali |
| (Module 02) | `svc.asrep` | EAC0002 | AS-REQ without pre-auth for honey account |
| (Module 03) | Planted NTLM hash artifact | EAC0004 | PtH attempt using planted hash |
| (Module 04) | Exported `svc.sqlreport` ticket | EAC0004 | Ticket reuse from unauthorized host |
| (Module 05) | Fake `krbtgt` hash | EAC0003 | Golden ticket forged with planted material |
| (Module 06) | Deception OU accounts | EAC0001 | DCSync targeting fake privileged accounts |
| (Module 07) | `CN=Deception_Admins` ACLs | EAC0005 | ACL enumeration/abuse on honey privileged group |
| (Module 08) | Fake LAPS password | EAC0006 | Unauthorized LAPS read from planted location |
| (Module 09) | Vulnerable template | EAC0007 | Certificate request with `Enrollee Supplies Subject` |

## Operational Notes

1. **No Alert Fatigue:** Each deception asset triggers exactly one high-fidelity rule (Level 13-14). No low-level noise.
2. **Attribution:** Source IP `::ffff:192.168.10.100` (Kali) in Event ID 4769 `IpAddress` field provides unambiguous attacker attribution.
3. **Isolation:** Deception assets are not accessible from WS-01/WS-02 during normal operations — only reachable via adversary lateral movement.
4. **Legal/Safety:** All deception occurs within isolated lab subnet (192.168.10.0/24). No production systems or real credentials involved.

## References

- MITRE Engage: https://engage.mitre.org/
- Engage Activity Matrix: https://engage.mitre.org/matrix/
- Chakravyuha Lab Architecture: `docs/architecture.md`
- Detection Catalog: `detections/README.md`
- Module 1 Purple Team Guide: `modules/01-kerberoasting/README.md`