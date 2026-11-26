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
| — | Module 1 (Kerberoasting) executed: attack run, Sigma rule for event 4769 written and confirmed firing in Wazuh *before* hardening, then `svc.sqlsvc` hardened to AES256-only | Full Attack → Detect → Harden cycle completed and verified, in the correct order, with screenshots |
| — | Created `gmsa.sqlsvc` (Group Managed Service Account) and moved the real SPN (`MSSQLSvc/srv-01.corp.chakravyuh.local:1433`) from `svc.sqlsvc` to it, confirmed via `Test-ADServiceAccount` returning `True` on SRV-01 | AES256-only mitigates fast offline cracking, but the account's human-chosen password was still the underlying weakness. A gMSA's auto-rotated password removes that weakness entirely — a second, stronger hardening step on top of (not instead of) the encryption-type fix |