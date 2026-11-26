# Log Pipeline

## Setup

Each of DC-01, SRV-01, WS-01, and WS-02 runs its own native Wazuh agent, reporting to a single Wazuh manager on the SIEM host (`192.168.10.50`, Ubuntu 22.04). There's no centralized Windows Event Forwarding/WEC collector in this design — each host ships its own logs directly. Sysmon is deployed on all four Windows hosts to extend native Windows logging with process, network, and registry telemetry, which is what makes writing meaningful Sigma rules possible in the first place.

## Verification, not assumption

A pipeline that's "configured" and a pipeline that's "confirmed working" are different claims, and this lab treats the difference as load-bearing: no attack module runs until the logging pipeline is verified end-to-end, not just installed (see the Attack Readiness Gate in the project's working notes).

That verification caught a real problem early on. Test events (deliberate failed logons, generated per host) weren't reaching Wazuh's Discover view — not because the agents weren't sending them, but because the SIEM manager's root disk had filled up with old `wazuh-archives-*` indices. That pushed OpenSearch into a `create_index` block, which silently broke Filebeat's ability to publish new archives. Events were reaching the manager fine; they just weren't landing anywhere visible. Clearing the old indices and confirming test events reappeared in Discover closed the gap.

This is exactly the kind of failure a real SOC pipeline can hit — a log source that looks fine at a glance but is quietly failing downstream — and it's part of why "detection confirmed firing" means something concrete in this project's module write-ups: each module's Sigma rule is verified against a pipeline that's been independently checked, not assumed to be working.

## Baseline

Before any attack module ran, the lab was left running for a period to observe what "normal" log volume and logon activity actually looks like — without that baseline, attack-generated noise is hard to distinguish from ordinary domain activity.