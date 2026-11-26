# Hardening Philosophy

Each module in this project ends with a hardening step, but not every fix that closes an attack is actually a *fix* — some are mitigations that raise the cost of exploitation without removing the underlying weakness. This project tries to be explicit about which is which, rather than stopping at whichever fix happens to work first.

## Mitigation vs. fix — Module 1 as the worked example

Module 1 (Kerberoasting) hardened `svc.sqlsvc` in two distinct stages, applied in order:

**Stage 1 — Mitigation.** `msDS-SupportedEncryptionTypes` set to `16` (AES256-only). This closes the fast, trivial version of the attack: RC4's key derivation is cheap to attack offline, AES256's is dramatically more expensive per guess. But the account's password was still human-chosen (`Welcome2023!` in this lab) and still guessable — AES256 makes that password slower to crack, not any less weak in principle. A well-resourced attacker with time and a decent wordlist can still get there, just more slowly.

**Stage 2 — Fix.** Migrated the real SPN to a Group Managed Service Account (`gmsa.sqlsvc`). A gMSA's password is 120 random characters, generated and auto-rotated by Active Directory itself — no human ever knows or sets it. This doesn't slow the attack down; it removes the thing the attack depends on. There's no password to guess, because no person chose one.

The distinction matters beyond this one module: a mitigation is worth applying — it's real, measurable risk reduction — but documenting it as "the fix" overstates what was actually done. Future modules in this project follow the same standard: state plainly whether a hardening step reduces risk or eliminates it, and don't claim more than what was verified.

## What "hardened" means in this project

A hardening step isn't counted as done on the strength of applying a configuration change alone. Where practical, it's followed by re-testing the original attack path to confirm the fix actually holds — for Module 1, that meant confirming `gmsa.sqlsvc`'s SPN is the only route to that service ticket now, and that `svc.sqlsvc` itself holds no SPN to target at all.

See each module's own `README.md` for its specific hardening section and verification.