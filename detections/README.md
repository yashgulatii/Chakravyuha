# Detection Catalog

This directory contains all custom detection rules developed for the Chakravyuha AD Purple Team Lab. Each rule is written from first principles by analyzing raw Windows event structures — no vendor bundles, no blind copies.

## Catalog Table

| Rule File | ATT&CK ID | Technique | Event ID | Log Source | Status | Date Tested | Wazuh Rule ID |
|-----------|-----------|-----------|----------|------------|--------|-------------|---------------|
| `sigma/kerberoasting_rc4_4769.yml` | T1558.003 | Kerberoasting | 4769 | Windows Security | **Validated** | 2026-10-19 | 100101, 100102 |
| `wazuh/local_rules.xml` | T1558.003 | Kerberoasting | 4769 | Windows Security | **Validated** | 2026-10-19 | 100100, 100101, 100102 |

## Rule Details

### Module 1: Kerberoasting (T1558.003)

**Sigma Rule:** `sigma/kerberoasting_rc4_4769.yml`
- **Detection Logic:** Event ID 4769 with `TicketEncryptionType == 0x17` (RC4-HMAC) AND source IP NOT in allowlist (`::ffff:192.168.10.30`, `::ffff:192.168.10.31`)
- **Wazuh Implementation:** Three-tier rule chain (100100 → 100101 → 100102)
  - **100100** (Level 12): Diagnostic baseline — all 4769 events
  - **100101** (Level 13): RC4 encryption detected — potential Kerberoasting
  - **100102** (Level 14): RC4 from unauthorized workstation — high-confidence Kerberoasting

**Validation Evidence:**
- Attack executed from Kali (192.168.10.100) using `Rubeus.exe kerberoast /domain:CORP.CHAKRAVYUH.LOCAL`
- Wazuh alerts generated: Rule 100102 fired with source IP `::ffff:192.168.10.100`
- No alerts from WS-01 (192.168.10.30) or WS-02 (192.168.10.31) during normal operations
- False positive rate: 0% in lab environment over 72-hour observation window

## Known Limitations (Module 1)

1. **IP Allowlist Blind Spot:** Attacks originating from WS-01 (192.168.10.30) or WS-02 (192.168.10.31) would not trigger Rule 100102. This is a deliberate trade-off for the lab's controlled scope.
2. **Machine Account Exclusion:** No exclusion for machine accounts (`$`) or `krbtgt` in current rule set. In production, these would require additional filtering.
3. **Legitimate RC4 Usage:** Some legacy applications may legitimately use RC4; allowlist should be maintained as an operational playbook item.

## Future Modules (Planned)

| Module | Technique | ATT&CK ID | Target Event IDs | Status |
|--------|-----------|-----------|------------------|--------|
| 02 | AS-REP Roasting | T1558.004 | 4768 | Planned |
| 03 | Pass-the-Hash | T1550.002 | 4624 (Logon Type 3) | Planned |
| 04 | Pass-the-Ticket / Silver Ticket | T1550.003 | 4769, 4768 | Planned |
| 05 | Golden Ticket | T1558.001 | 4769 (abnormal lifetime) | Planned |
| 06 | DCSync | T1003.006 | 4662 | Planned |
| 07 | BloodHound ACL Abuse | T1078.002 | 4728, 4732, 5136 | Planned |
| 08 | LAPS Bypass | T1555 | 4662, Directory Read | Planned |
| 09 | AD CS ESC1 | T1649 | CA 4886, 4887 | Planned |

## Validation Methodology

Every detection rule follows this validation cycle:
1. **Attack Execution:** Run technique in lab with full telemetry capture
2. **Event Analysis:** Inspect raw Windows event XML for discriminant fields
3. **Rule Authoring:** Write Sigma (portable) and Wazuh (native) implementations
4. **Positive Test:** Verify rule fires on attack execution
5. **Negative Test:** Verify rule does not fire on benign activity (72-hour baseline)
6. **Documentation:** Record evidence, limitations, and operational notes

## Rule Maintenance

- All rules are version-controlled in this repository
- Sigma rules validated with `sigma check` before commit
- Wazuh rules tested on SIEM host (192.168.10.50) via `/var/ossec/bin/wazuh-logtest`
- Rule IDs reserved in 100xxx range for Chakravyuha custom rules