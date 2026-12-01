# NetGuard IDS — Testing and Validation

## Environment
- Platform: Kali Linux in Oracle VirtualBox
- Interface: eth0
- IDS: Suricata 8.0.8
- Rule sources: Emerging Threats Open and custom local rules

## Validation Performed

| Test | Result |
|---|---|
| Suricata configuration validation | Passed |
| Suricata service startup | Passed |
| Custom DNS rule loading | Passed |
| Controlled DNS test detection | Passed |
| EVE JSON alert generation | Passed |
| Python script syntax validation | Passed |
| Existing alert processing | Passed |
| Live monitoring startup and shutdown | Passed |

## Controlled Detection Test
A DNS query for `netguard-lab-test.example` was generated to validate the custom rule.

The resulting alert used signature ID `1000001` and was recorded in EVE JSON.

The DNS request timed out at the resolver. This does not invalidate the detection test: Suricata observed the outbound DNS query and generated the configured alert.

## Additional Observations
Emerging Threats rules generated informational alerts associated with outbound APT/Kali update traffic. These are observations requiring analyst review, not confirmed malicious activity.

## Limitations
- The lab uses VirtualBox NAT and monitors the guest interface, not the entire physical LAN.
- Detection depends on the configured signatures and visible traffic.
- The Python monitor records incidents; it does not automatically block traffic.
- This validation does not establish detection of every attack type.
