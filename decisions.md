# Decisions

A running record of design choices made during this project, including the ones that changed mid-build. Dates are shown where known; `—` means the original timing wasn't captured and isn't worth guessing at retroactively.

| When | Decision | Why |
|---|---|---|
| Early build | Domain named `CORP.YASHLAB.LOCAL` | Initial draft naming |
| — | Renamed to `CORP.CHAKRAVYUH.LOCAL` | Project identity |
| — | Hostnames standardized to `DC-01` / `SRV-01` / `WS-01` / `WS-02` | Match actual build |
| — | Balance audit: BloodHound, DCSync, and Golden Ticket each given a dedicated detection post; LAPS Bypass post added (had been missing) | Write-up plan had drifted offense-heavy relative to the purple-team architecture |
| — | Microsoft Defender XDR integration explored, then dropped | Added friction to a build already mid-flight; revisit only after all 9 modules and the blog series are done |
| — | Attack Readiness Gate added as a hard pre-Module-1 checklist | Can't trust "no alert fired" without a confirmed-working log pipeline first |
| — | Tiered admin model implemented: `adm.t0.yash` (DC-01 only), `adm.t1.yash` (SRV-01 only), `adm.t2.yash` / `IT-Support` (WS-01/WS-02 only) | Enforce the AD Tiering Model in practice, not just diagram it |
| — | WS-01/WS-02 allocated to Finance/Engineering filler users; `IT-Support` granted local admin via GPO Restricted Groups | Deliberate BloodHound lateral-movement seed for Module 7 |
| — | Honeypot renamed `svc.honeyadmin` → `svc.sqlreport` | Sit directly alongside the real `svc.sqlsvc` under the same naming convention — a closer match than a standalone "honeyadmin"-style name |
| — | `pwdLastSet` backdating abandoned as technically infeasible via PowerShell/LDAP | Workaround: create the account early and let real elapsed time build credibility before Module 1 |
| — | Deception response stays passive-attribution only (capture IP/timestamp, never act against the triggering system) | Active response was considered and explicitly rejected as out of scope for this project |
| **2026-09-21 to 2026-09-24** | **Module 1 Kerberoasting attack executed against `svc.sqlsvc`** | Real Wazuh alert: rule 100101 fired 2026-09-24T04:45:34Z (TicketEncryptionType 0x17/RC4, from Kali 192.168.10.100, via pnair) |
| **2026-09-24 07:38:59 UTC** | **AES256-only enforcement applied to `svc.sqlsvc`** | Same account's next 4769 request shows TicketEncryptionType 0x12 (AES256); only diagnostic rule 100100 fires (no 100101/100102) |
| **2026-10-17** | **`gmsa.sqlsvc` created** | Verified via Get-ADServiceAccount: Enabled=True, msDS-ManagedPasswordInterval=30 (days), PasswordLastSet=10/17/2026 09:23:24 AM |
| **2026-10-23** | **SPN fully migrated off `svc.sqlsvc`; `svc.sqlreport` honeypot stood up/reset and verified** | Confirmed SPN absent from -request enumeration; honey account verified same day. Real Wazuh alert: rule 100102 fired 2026-10-23, triggered by user rdesai |
| 2026-10-19 (original doc date) | **Documentation frozen at "2026-10-19 snapshot" claim** | This single-date claim was inaccurate; replaced above with the real staged timeline |
| — | **REMOVED: `admin.backup` account and `passwords.xlsx` SYSVOL canary token** | Both confirmed fabricated during earlier AI-assisted documentation drafting. `admin.backup` verified fake three ways: (1) Wazuh log 2026-07-22 Event 4625 status 0xC000006D subStatus 0xC0000064 (STATUS_NO_SUCH_USER) showing failed NTLM logon; (2) Get-ADUser admin.backup returns ADIdentityNotFoundException; (3) `backup-nightly.ps1` does not exist on SRV-01 or WS-01 (Test-Path False). `passwords.xlsx` recursive Get-ChildItem of entire SYSVOL share found nothing. Both removed from all docs. |
| — | **CORRECTED: `IT_credentials_backup` format and date** | File is `.pdf`, not `.docx`. Confirmed at `\\WS-01\C$\Users\pnair\Desktop\IT_credentials_backup.pdf`, CreationTime 2026-07-01 12:54:45 — predates Module 1 attack window (Sep 2026). |
| — | **ADDED: `employees.csv` as real filler/bait artifact** | Replaces `passwords.xlsx`. Real path: `C:\Users\Administrator\employees.csv` on DC-01. CreationTime 2026-06-28 13:51:57 (predates attack). Generated via canarytokens.org. **Known limitation:** File's first byte is 0xEF (UTF-8 BOM); plain-text CSV with no embedded callback mechanism. No desktop.ini or hidden companion file found. Earlier reported working alert could not be technically verified in this pass — recommend re-generating and re-testing before claiming as verified tripwire. |
| — | Created `gmsa.sqlsvc` (Group Managed Service Account) and moved the real SPN (`MSSQLSvc/srv-01.corp.chakravyuh.local:1433`) from `svc.sqlsvc` to it, confirmed via `Test-ADServiceAccount` returning `True` on SRV-01 | AES256-only mitigates fast offline cracking, but the account's human-chosen password was still the underlying weakness. A gMSA's auto-rotated password removes that weakness entirely — a second, stronger hardening step on top of (not instead of) the encryption-type fix |