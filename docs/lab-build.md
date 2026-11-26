# Lab Build

## Sequence

1. **VMware Workstation Pro** installed; two virtual networks created — NAT (internet) and Host-Only (`192.168.10.0/24`, isolated lab traffic).
2. **DC-01** built first (Windows Server 2022): static IP `192.168.10.10`, promoted to Domain Controller, domain `CORP.CHAKRAVYUH.LOCAL` created.
3. **SRV-01** built (Windows Server 2019): joined the domain, static IP `.20`, File Server role installed, SPN registered on `svc.sqlsvc`.
4. **WS-01** and **WS-02** built (Windows 10 Enterprise): joined the domain, static IPs `.30`/`.31`, placed in separate Tier 2 sub-OUs (Finance / Engineering).
5. **SIEM** built (Ubuntu 22.04): Wazuh installed, agents deployed to all four Windows hosts.
6. **KALI** built and networked: Host-Only for lab traffic, NAT for tool updates only.
7. **Realism pass:** full OU hierarchy built around the AD Tiering Model (not flat), filler/employee accounts added with varied placement, GPO baseline configured (Default Domain Policy + `Workstation-Baseline-Restrictions`), Sysmon deployed to all Windows hosts.

## Real issues hit during the build

The build wasn't frictionless, and the friction turned out to be informative rather than just annoying.

**DNS / networking conflict.** With both NAT and Host-Only adapters active, DC-01 ended up reachable over whichever network actually answered — querying its intended static IP (`192.168.10.10`) from another device returned nothing, while the NAT adapter's IP, which changed on every reboot, was the one actually responding. Nothing about Kerberos or AD DS was broken; the domain simply wasn't reachable at the address everything expected. The fix was applied at the **VMware network console level** — setting each machine's static IP as the default directly in VMware's network settings — rather than fighting adapter priority inside the guest OS.

**GPO scope learned the hard way.** A `Workstation-Baseline-Restrictions` GPO was set up restricting logon to specific workstations, linked to the Tier 2 OU. Testing it by RDPing into a WS-02 shortly after resulted in being locked out of that machine — a direct, first-hand lesson that linking a GPO to an OU applies exactly what's configured, precisely, not loosely.

**Tiered admin model — confusion before it clicked.** Setting up separate Tier 0/1/2 admin identities, each scoped to its own tier, was conceptually unclear at first — not a single failure, but genuine uncertainty about why three separate admin accounts mattered more than one admin account used everywhere. The reasoning clicked once it was clear a Tier 0 credential typed on a Tier 2 machine is only as safe as that machine's own security.

**Power cuts and snapshot discipline.** Local power cuts corrupted VM state more than once during the build. Snapshotting before any risky change went from "best practice read about" to a habit actually relied on.

## Pre-lab study

Six stages of self-directed study ran in parallel with the build: Windows Fundamentals, Active Directory Deep Understanding, Windows Authentication & Credential Storage, SPNs Deep Dive, Detection & SIEM Foundations, and Virtualization & Lab Networking. Two external resources were genuinely useful for the Kerberos/AD conceptual pieces specifically and are credited in Blog Post #2.