# Deception Layer

## Why

Most student AD labs are offense-only. This one treats deception as a core design element, placed before any attack runs rather than bolted on afterward — the goal isn't just catching automated tooling, but understanding what makes a decoy believable enough to fool a careful manual operator too.

That framing came out of a direct conversation with a red-team practitioner (Harpreet Singh) early in the project: deception layers are more common in mature enterprises than most self-taught offensive-security learning exposes you to (Thinkst Canary, Microsoft Defender for Identity's decoy objects, and CrowdStrike/SentinelOne's identity-protection suites all ship deception features by default). Against automated tooling it works reliably, since tooling doesn't discriminate. Against a manual operator, it comes down to engineering detail — a wrong `pwdLastSet`, a `lastLogon` that's too recent or missing entirely, an odd SPN string, any of which gives a decoy away to someone paying attention.

## What's deployed

**`svc.sqlreport`** — the lab's one honeypot account. SPN registered (`MSSQLSvc/SQLPROD01.corp.chakravyuh.local:1433`) as Kerberoasting bait, placed in the same OU as the real `svc.sqlsvc` rather than isolated in a dedicated "honey" OU — a standalone-looking "honeypot" account is itself a tell. The name was deliberately chosen to sit alongside the real `svc.sqlsvc` under the same naming convention, closer to a plausible sibling service account than a generic decoy name would be.

**`admin.backup`** — a seeded-credential bait account, placed in the Tier 1 admin OU alongside genuinely privileged accounts rather than isolated. The credential is seeded in a script file (`backup-nightly.ps1` on SRV-01) rather than a plain text file — a script is a more believable place to find a "forgotten" credential than an obvious notes file.

**Canary tokens** — two placed: one in SYSVOL (`passwords.xlsx`), one on WS-01's desktop (`IT_credentials_backup.docx`). Filenames chosen to read as plausible real loot, not as labeled bait.

## Design notes worth recording

**`pwdLastSet` backdating was planned but turned out to be technically infeasible** via PowerShell/LDAP — it's not a directly writable attribute in the way the original plan assumed. The actual approach: create the honeypot account early and let real elapsed time build its apparent age naturally, rather than fake a timestamp.

**Response stays passive-attribution only.** Triggering a deception object captures the triggering IP and timestamp — nothing more. Active response against a triggering system was considered and explicitly rejected; it's outside this project's scope and introduces risk disproportionate to a lab environment.

## Verification

Each deception object was manually triggered once, before Module 1 ran, to confirm it actually alerts — verifying deception after the fact (i.e., after a real attack has already happened) would defeat the purpose of having it in the first place.