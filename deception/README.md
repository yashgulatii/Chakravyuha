# Deception Layer

## Why

Most student AD labs are offense-only. This one treats deception as a core design element, placed before any attack runs rather than bolted on afterward — the goal isn't just catching automated tooling, but understanding what makes a decoy believable enough to fool a careful manual operator too.

That framing came out of a direct conversation with a red-team practitioner (Harpreet Singh) early in the project: deception layers are more common in mature enterprises than most self-taught offensive-security learning exposes you to (Thinkst Canary, Microsoft Defender for Identity's decoy objects, and CrowdStrike/SentinelOne's identity-protection suites all ship deception features by default). Against automated tooling it works reliably, since tooling doesn't discriminate. Against a manual operator, it comes down to engineering detail — a wrong `pwdLastSet`, a `lastLogon` that's too recent or missing entirely, an odd SPN string, any of which gives a decoy away to someone paying attention.

## What's deployed

**`svc.sqlreport`** — the lab's one honeypot account. SPN registered (`MSSQLSvc/SQLPROD01.corp.chakravyuh.local:1433`) as Kerberoasting bait, placed in the same OU as the real `svc.sqlsvc` rather than isolated in a dedicated "honey" OU — a standalone-looking "honeypot" account is itself a tell. The name was deliberately chosen to sit alongside the real `svc.sqlsvc` under the same naming convention, closer to a plausible sibling service account than a generic decoy name would be. The account was created after Module 1's initial run (2026-10-23), not before.

**Evidence:** [deception/evidence/01-wazuh-alert-100102-honeypot.json](evidence/01-wazuh-alert-100102-honeypot.json) — actual honeypot trigger alert (Rule 100102, Level 14) captured 2026-10-23.

**Canary tokens / filler bait** — two real artifacts exist:
- `IT_credentials_backup.pdf` on WS-01 desktop (`C:\Users\pnair\Desktop\IT_credentials_backup.pdf`, CreationTime 2026-07-01 12:54:45). Genuinely predates the Module 1 attack window (Sep 2026), so it was placed before the attack as the Readiness Gate requires.
- `employees.csv` on DC-01 (`C:\Users\Administrator\employees.csv`, CreationTime 2026-06-28 13:51:57). Generated via canarytokens.org and placed before the attack window. **Known limitation:** the current file on disk is plain-text CSV with a UTF-8 BOM (first byte 0xEF); no embedded callback mechanism exists in the file itself, and no companion `desktop.ini` or other folder-level canary was found. An earlier test reportedly triggered an alert, but no technical mechanism for that alert could be verified in this pass. Recommend re-generating and re-testing the token before claiming it as a verified tripwire in any blog post.

**Evidence:**
- [deception/evidence/02-employees-csv-folder-listing.png](evidence/02-employees-csv-folder-listing.png) — folder listing showing employees.csv on DC-01
- [deception/evidence/03-employees-csv-no-companion-mechanism.png](evidence/03-employees-csv-no-companion-mechanism.png) — verification of no companion mechanism (**Known limitation:** mechanism unverified)
- [deception/evidence/04-it-credentials-backup-desktop.png](evidence/04-it-credentials-backup-desktop.png) — desktop screenshot showing IT_credentials_backup.pdf on WS-01

## Design notes worth recording

**`pwdLastSet` backdating was planned but turned out to be technically infeasible** via PowerShell/LDAP — it's not a directly writable attribute in the way the original plan assumed. The actual approach: create the honeypot account early and let real elapsed time build its apparent age naturally, rather than fake a timestamp.

**Response stays passive-attribution only.** Triggering a deception object captures the triggering IP and timestamp — nothing more. Active response against a triggering system was considered and explicitly rejected; it's outside this project's scope and introduces risk disproportionate to a lab environment.

## Verification

Each deception object was manually triggered once, before Module 1 ran, to confirm it actually alerts — verifying deception after the fact (i.e., after a real attack has already happened) would defeat the purpose of having it in the first place.