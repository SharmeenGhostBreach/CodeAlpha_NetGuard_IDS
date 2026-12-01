# NetGuard IDS — Architecture

## Overview
NetGuard IDS is a network intrusion detection and incident monitoring lab built with Suricata and Python.

## Architecture

1. Network traffic enters the Kali Linux network interface (`eth0`).
2. Suricata inspects packets using Emerging Threats Open rules and custom local rules.
3. Detection events are written to `/var/log/suricata/eve.json`.
4. The Python alert monitor reads EVE JSON events.
5. Alert details are converted into structured incident records.
6. Incidents are appended to `logs/incidents.jsonl` for analyst review.

## Components

- **Suricata:** Network traffic inspection and rule-based detection.
- **Emerging Threats Open:** Community-maintained detection signatures.
- **Custom rule:** Detects the controlled DNS test domain.
- **EVE JSON:** Structured security event output.
- **Python monitor:** Parses alerts, assigns priority, and records incidents.

## Response Model
The current project operates in IDS mode. It records alerts for analyst review and does not automatically block network traffic.
