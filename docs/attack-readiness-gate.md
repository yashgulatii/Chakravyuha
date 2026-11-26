# Attack Readiness Gate

This document defines the pre-attack verification checklist that must pass before executing any purple team module in the Chakravyuha lab. The gate ensures telemetry integrity, detection efficacy, and environmental consistency.

## Gate Philosophy

> **"No attack executes without verified telemetry."**
> 
> Every module must prove its detection logic works against a known-good attack before the module is considered complete. This gate is the quality control checkpoint.

---

## 4-Point Verification Checklist

### 1. Telemetry Pipeline Integrity

**Objective:** Confirm Windows Security events flow from endpoints → SIEM → Wazuh → OpenSearch without loss.

| Check | Command / Verification | Pass Criteria |
|-------|------------------------|---------------|
| **1.1** Wazuh agent connected on all endpoints | `/var/ossec/bin/agent_control -l` on SIEM | All 5 agents (DC-01, SRV-01, WS-01, WS-02, Kali) show `Active` status |
| **1.2** Event ID 4769 generated on DC for test SPN request | `Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4769} -MaxEvents 1` on DC-01 | Event present with `TicketEncryptionType` field populated |
| **1.3** Event forwarded to SIEM within 30 seconds | Tail `/var/ossec/logs/archives/archives.log` on SIEM | 4769 event appears with correct `agent.id` mapping |
| **1.4** Wazuh rule 100100 fires on baseline 4769 | `/var/ossec/bin/wazuh-logtest` with sample 4769 JSON | Rule 100100 matches, level 12 alert generated |
| **1.5** OpenSearch index receiving alerts | `curl -u admin:admin -k https://localhost:9200/_cat/indices/wazuh-alerts-*` | Index exists, document count increments on test |

**Evidence Required:** Screenshot or log excerpt showing all 5 checks passing.

---

### 2. Detection Rule Validation (Positive Test)

**Objective:** Prove the detection rule fires on the exact attack technique the module targets.

| Check | Command / Verification | Pass Criteria |
|-------|------------------------|---------------|
| **2.1** Attack executed from Kali (192.168.10.100) | `Rubeus.exe kerberoast /domain:CORP.CHAKRAVYUH.LOCAL /user:svc.sqlsvc` | RC4 ticket requested, hash returned |
| **2.2** Event ID 4769 on DC shows `TicketEncryptionType=0x17` | `Get-WinEvent ... | Where-Object {$_.Properties[13].Value -eq '0x17'}` | Field value matches `0x17` (RC4-HMAC) |
| **2.3** Event `IpAddress` field shows `::ffff:192.168.10.100` | Same event, inspect `Properties[18].Value` | IPv6-mapped Kali IP present |
| **2.4** Wazuh Rule 100101 fires (RC4 detected) | Wazuh dashboard / `/var/ossec/logs/alerts/alerts.json` | Alert level 13, rule.id=100101 |
| **2.5** Wazuh Rule 100102 fires (unauthorized workstation) | Same alert log | Alert level 14, rule.id=100102, `srcip` = `192.168.10.100` |

**Evidence Required:** 
- Rubeus command output (redacted hash)
- Raw Event ID 4769 XML from DC showing `0x17` and Kali IP
- Wazuh alert JSON for rules 100101 and 100102

---

### 3. Detection Rule Validation (Negative Test)

**Objective:** Prove the detection rule does NOT fire on benign activity from authorized workstations.

| Check | Command / Verification | Pass Criteria |
|-------|------------------------|---------------|
| **3.1** Normal Kerberos traffic from WS-01 (192.168.10.30) | User `pnair` logs in, accesses SRV-01 file share | Event ID 4769 generated on DC |
| **3.2** Ticket encryption is AES256 (`0x12`) or AES128 (`0x11`) | Inspect `TicketEncryptionType` on 4769 from WS-01 | Value is `0x12` or `0x11`, NOT `0x17` |
| **3.3** Rule 100101 does NOT fire | Wazuh alerts for 72-hour baseline | Zero rule 100101 alerts from WS-01/WS-02 IPs |
| **3.4** Rule 100102 does NOT fire | Same baseline | Zero rule 100102 alerts from WS-01/WS-02 IPs |
| **3.5** Rule 100100 fires (diagnostic baseline) | Wazuh alerts | Rule 100100 alerts present — confirms pipeline works |

**Evidence Required:**
- Wazuh alert query showing 0 hits for rules 100101/100102 from `192.168.10.30` or `192.168.10.31` over 72 hours
- At least one rule 100100 hit from authorized workstations (proves pipeline alive)

---

### 4. Remediation Verification (Post-Hardening Test)

**Objective:** After applying defensive hardening (AES256 enforcement, gMSA migration), prove the attack FAILS or is DETECTED differently.

| Check | Command / Verification | Pass Criteria |
|-------|------------------------|---------------|
| **4.1** `svc.sqlsvc` `msDS-SupportedEncryptionTypes` = 28 (AES256 only) | `Get-ADUser svc.sqlsvc -Properties msDS-SupportedEncryptionTypes` | Value = `28` (0x1C = AES256 only) |
| **4.2** SPN `MSSQLSvc/srv-01.corp.chakravyuh.local:1433` moved to `gmsa.sqlsvc` | `setspn -L gmsa.sqlsvc` | SPN listed under gMSA, NOT under `svc.sqlsvc` |
| **4.3** `gmsa.sqlsvc` password auto-rotation configured | `Get-ADServiceAccount gmsa.sqlsvc -Properties msDS-ManagedPasswordInterval` | Interval = 30 days (default) |
| **4.4** Kerberoast against `svc.sqlsvc` returns **no RC4 ticket** | `Rubeus.exe kerberoast /domain:CORP.CHAKRAVYUH.LOCAL /user:svc.sqlsvc` | Ticket encryption = `0x12` (AES256) or attack fails |
| **4.5** Kerberoast against `gmsa.sqlsvc` returns **no usable hash** | `Rubeus.exe kerberoast /domain:CORP.CHAKRAVYUH.LOCAL /user:gmsa.sqlsvc` | 120-char password → hash not crackable in reasonable time |
| **4.6** Rule 100102 still fires for honey account `svc.sqlreport` | `Rubeus.exe kerberoast /domain:CORP.CHAKRAVYUH.LOCAL /user:svc.sqlreport` from Kali | Rule 100102 alert generated — deception still active |

**Evidence Required:**
- `msDS-SupportedEncryptionTypes` output showing `28`
- `setspn -L` output for both accounts
- Rubeus output showing AES256 ticket for `svc.sqlsvc` (no RC4)
- Wazuh alert for `svc.sqlreport` confirming deception survives hardening

---

## Gate Execution Protocol

### Pre-Module (Before Writing Any Documentation)
1. Run **Checks 1.1–1.5** (Telemetry Pipeline)
2. Run **Checks 2.1–2.5** (Positive Detection)
3. Run **Checks 3.1–3.5** (Negative Detection)
4. Document all evidence in module README under "Validation Evidence" section

### Post-Hardening (After Remediation Section)
1. Run **Checks 4.1–4.6** (Remediation Verification)
2. Document evidence in module README under "Remediation Verification" section
3. Update detection catalog (`detections/README.md`) with new status if rules change

### Gate Failure Handling
| Failure Point | Action |
|---------------|--------|
| Telemetry pipeline broken (1.x) | Fix Wazuh agent / Winlogbeat / network before proceeding |
| Positive test fails (2.x) | Re-examine event fields, adjust rule logic, re-test |
| Negative test fails (3.x) | Tune allowlist, add machine account exclusions, document false positive |
| Remediation verification fails (4.x) | Re-apply hardening, verify GPO replication, re-test |

---

## Module 1 Gate Results (Reference)

**Executed:** 2026-10-19  
**Environment:** Chakravyuha Lab v1.0 (frozen snapshot)  
**Status:** ✅ **ALL CHECKS PASSED**

| Check Group | Result | Evidence Location |
|-------------|--------|-------------------|
| 1. Telemetry Pipeline | ✅ Pass | `modules/01-kerberoasting/evidence/telemetry_pipeline.log` |
| 2. Positive Detection | ✅ Pass | `modules/01-kerberoasting/evidence/positive_test.json` |
| 3. Negative Detection | ✅ Pass | `modules/01-kerberoasting/evidence/negative_baseline_72h.json` |
| 4. Remediation Verification | ✅ Pass | `modules/01-kerberoasting/evidence/post_hardening_test.json` |

**Artifacts Archived:**
- Raw Event ID 4769 XML (attack): `evidence/4769_attack_kali.xml`
- Raw Event ID 4769 XML (benign): `evidence/4769_benign_ws01.xml`
- Wazuh alert JSON (100101, 100102): `evidence/wazuh_alerts_kerberoast.json`
- Rubeus outputs (pre/post hardening): `evidence/rubeus_pre_hardening.txt`, `evidence/rubeus_post_hardening.txt`

---

## Template for Future Modules

Copy this structure for each new module:

```markdown
## Module XX Gate Results

**Executed:** YYYY-MM-DD  
**Environment:** Chakravyuha Lab vX.X  
**Status:** ✅ PASS / ❌ FAIL

| Check Group | Result | Evidence Location |
|-------------|--------|-------------------|
| 1. Telemetry Pipeline |  |  |
| 2. Positive Detection |  |  |
| 3. Negative Detection |  |  |
| 4. Remediation Verification |  |  |

**Artifacts Archived:**
- [List evidence files]
```

---

## Automation (Future Enhancement)

A PowerShell script `scripts/attack-readiness-gate.ps1` is planned to automate:
- Wazuh agent health check (Check 1.1)
- Event log query for recent 4769 (Check 1.2)
- Wazuh logtest for rule validation (Checks 2.4, 2.5)
- Alert query via Wazuh API (Checks 2.4, 2.5, 3.3, 3.4)
- AD property verification (Checks 4.1, 4.2, 4.3)

Until automation exists, manual verification with documented evidence is mandatory.