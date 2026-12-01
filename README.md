# NetGuard IDS
### Network Intrusion Detection & Incident Response Lab

NetGuard IDS is a network security monitoring project built with
Suricata and Python. It captures network traffic, evaluates packets
against detection signatures, generates alerts, and records security
incidents for analyst review.

| Field | Details |
|---|---|
| Project type | Network-Based Intrusion Detection System (NIDS) |
| Engine | Suricata 8.0.8 |
| Ruleset | Emerging Threats Open |
| Custom detection | DNS test indicator |
| Incident processing | Python 3 |
| Platform | Kali Linux |
**Platform:** Kali Linux

---

## 1. Project Objectives

- Monitor network traffic using Suricata.
- Detect suspicious activity using community and custom rules.
- Generate structured security alerts.
- Record incident details for investigation.
- Continuously monitor new alerts through a Python utility.
- Preserve evidence for security analysis and reporting.

## 2. Architecture

```text
         Network Traffic
                |
                v
       Suricata NIDS (eth0)
                |
        +-------+-------+
        |               |
        v               v
    ET Open Rules   Custom Rules
        |               |
        +-------+-------+
                |
                v
          Detection Engine
                |
                v
          EVE JSON Logging
                |
                v
       Python Incident Monitor
                |
                v
       Incident Records (JSONL)
                |
                v
        Analyst Investigation
