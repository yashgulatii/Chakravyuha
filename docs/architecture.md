# Lab Architecture

![img](../docs/images/architecture.png)

## Network

```
CORP.CHAKRAVYUH.LOCAL — 192.168.10.0/24 (Host-Only)

DC-01 (.10, Srv2022, DC+DNS+KDC) ── SRV-01 (.20, Srv2019, File+IIS,
  svc.sqlsvc [SPN retired] + gmsa.sqlsvc [real SPN, gMSA] + svc.sqlreport, SPNs)
       │                                    │
  WS-01 (.30, Win10, Tier2\Finance,    WS-02 (.31, Win10, Tier2\Engineering,
  pnair, admin via IT-Support)          rdesai, admin via IT-Support)
       │                                    │
       └──────────────┬─────────────────────┘
                  Virtual Switch
                       │
              SIEM (.50, Ubuntu, Wazuh)

KALI (.100, Host-Only + NAT) — attack platform, controlled internet egress only
```

Two VMware virtual networks are in play: **Host-Only** (`192.168.10.0/24`), which carries all lab/domain traffic, and **NAT**, used only by Kali for tool updates. Every domain-joined machine's IP is pinned at the VMware network console level — not just inside the guest OS — specifically because having both adapters active on a VM led to it answering on whichever network it felt like at boot, which briefly broke DNS resolution for the domain during the build (see `lab-build.md`).

## Hosts

| Host | IP | OS | Role |
|---|---|---|---|
| DC-01 | `.10` | Windows Server 2022 | Domain Controller — AD DS, DNS, KDC |
| SRV-01 | `.20` | Windows Server 2019 | File Server + IIS, hosts the SPN-bearing service accounts |
| WS-01 | `.30` | Windows 10 Enterprise | Tier 2 / Finance workstation, daily user `pnair` |
| WS-02 | `.31` | Windows 10 Enterprise | Tier 2 / Engineering workstation, daily user `rdesai` |
| SIEM | `.50` | Ubuntu 22.04 | Wazuh manager — log aggregation and detection |
| KALI | `.100` | Kali Linux | Attack platform — Host-Only for lab traffic, NAT for tool updates only |

## Tiered Administrative Model

The lab enforces Microsoft's AD Tiering Model as actual access control, not just a diagram:

| Tier | Account | Scope | Group |
|---|---|---|---|
| 0 | `adm.t0.yash` | DC-01 only, ever | Domain Admins |
| 1 | `adm.t1.yash` | SRV-01 only, ever | `Tier1-Server-Admins` (local admin grant on SRV-01) |
| 2 | `adm.t2.yash` | WS-01/WS-02 only | `IT-Support` (local admin via GPO Restricted Groups on the Tier 2 OU) |

The rule that's never broken: no tiered admin credential is ever used outside its own tier. A Tier 0 credential typed into a Tier 2 workstation is only as safe as that workstation's security — the whole point of the tiering model is to stop a single compromised machine from cascading into full domain compromise.

One deliberate exception sits inside this design: `IT-Support` has local admin on both WS-01 and WS-02, while the daily-use accounts (`pnair`, `rdesai`) do not. That gap — "I'm not local admin, but a group I'm not a member of is" — is a planted BloodHound lateral-movement path, left alone until Module 7 (BloodHound ACL Abuse).

## Logging

Each of DC-01, SRV-01, WS-01, and WS-02 runs its own native Wazuh agent (no centralized WEF/WEC collector in this lab). See `log-pipeline.md` for the pipeline's actual verification history, including a real failure found during setup.