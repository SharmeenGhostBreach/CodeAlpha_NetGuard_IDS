#!/usr/bin/env python3

import argparse
import json
import time
from pathlib import Path
from datetime import datetime, timezone


def create_incident(event):
    alert = event.get("alert", {})
    severity = alert.get("severity", 4)

    priority = {
        1: "CRITICAL",
        2: "HIGH",
        3: "MEDIUM"
    }.get(severity, "LOW")

    dns = event.get("dns", {})
    queries = dns.get("queries", [])

    return {
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "event_timestamp": event.get("timestamp"),
        "signature_id": alert.get("signature_id"),
        "alert": alert.get("signature"),
        "severity": severity,
        "priority": priority,
        "source_ip": event.get("src_ip"),
        "destination_ip": event.get("dest_ip"),
        "source_port": event.get("src_port"),
        "destination_port": event.get("dest_port"),
        "protocol": event.get("proto"),
        "application": event.get("app_proto"),
        "dns_queries": [
            q.get("rrname") for q in queries if q.get("rrname")
        ],
        "action": alert.get("action"),
        "response_status": "RECORDED_FOR_ANALYST_REVIEW"
    }


def record_event(event, destination):
    if event.get("event_type") != "alert":
        return

    incident = create_incident(event)

    with destination.open("a", encoding="utf-8") as output:
        output.write(json.dumps(incident) + "\n")

    print(
        f"[{incident['priority']}] "
        f"{incident['alert']} | "
        f"{incident['source_ip']} -> "
        f"{incident['destination_ip']}",
        flush=True
    )


def process_existing(source, destination):
    count = 0

    with source.open("r", encoding="utf-8") as eve:
        for line in eve:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") == "alert":
                record_event(event, destination)
                count += 1

    print(f"\nExisting alerts processed: {count}")


def follow_log(source, destination, from_start=False):
    print(f"Monitoring: {source}")
    print("Waiting for new Suricata alerts. Press Ctrl+C to stop.\n")

    with source.open("r", encoding="utf-8") as eve:
        if not from_start:
            eve.seek(0, 2)

        try:
            while True:
                line = eve.readline()

                if not line:
                    time.sleep(0.5)
                    continue

                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue

                record_event(event, destination)

        except KeyboardInterrupt:
            print("\nMonitoring stopped.")


def main():
    parser = argparse.ArgumentParser(
        description="NetGuard IDS Incident Monitor"
    )

    parser.add_argument(
        "--input",
        default="/var/log/suricata/eve.json"
    )
    parser.add_argument(
        "--output",
        default="logs/incidents.jsonl"
    )
    parser.add_argument(
        "--follow",
        action="store_true",
        help="Continuously monitor new events"
    )
    parser.add_argument(
        "--from-start",
        action="store_true",
        help="Process existing events before following"
    )

    args = parser.parse_args()

    source = Path(args.input)
    destination = Path(args.output)
    destination.parent.mkdir(parents=True, exist_ok=True)

    if not source.is_file():
        raise SystemExit(f"EVE log not found: {source}")

    if args.follow:
        follow_log(source, destination, args.from_start)
    else:
        process_existing(source, destination)


if __name__ == "__main__":
    main()
