"""
Index generated ICS security events in the local Elasticsearch demo.
Run after: docker compose up -d && python log_generator/log_generator.py
"""

import json
from datetime import datetime
from pathlib import Path

import requests

ELASTICSEARCH_URL = "http://localhost:9200"
EVENTS_FILE = Path(__file__).resolve().parents[1] / "logs" / "ics_security_events.jsonl"
BATCH_SIZE = 500


def index_events():
    if not EVENTS_FILE.exists():
        raise FileNotFoundError(
            f"{EVENTS_FILE} not found. Run python log_generator/log_generator.py first."
        )

    actions = []
    count = 0
    with EVENTS_FILE.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            event = json.loads(line)
            timestamp = datetime.fromisoformat(
                event["timestamp"].replace("Z", "+00:00")
            )
            event["@timestamp"] = timestamp.isoformat()
            index = f"nserc-ics-threats-{timestamp:%Y.%m.%d}"
            actions.append(json.dumps({"index": {"_index": index}}))
            actions.append(json.dumps(event))
            if len(actions) >= BATCH_SIZE * 2:
                count += send_batch(actions, line_number)
                actions = []

    if actions:
        count += send_batch(actions, line_number if "line_number" in locals() else 0)

    print(f"Indexed {count:,} simulated security events into Elasticsearch.")
    return count


def send_batch(actions, line_number):
    response = requests.post(
        f"{ELASTICSEARCH_URL}/_bulk",
        data="\n".join(actions) + "\n",
        headers={"Content-Type": "application/x-ndjson"},
        timeout=30,
    )
    response.raise_for_status()
    result = response.json()
    if result.get("errors"):
        failures = [
            item.get("index", {}).get("error")
            for item in result.get("items", [])
            if item.get("index", {}).get("error")
        ]
        raise RuntimeError(
            f"Elasticsearch rejected part of a batch near input line {line_number}: "
            f"{failures[:3]}"
        )
    return len(actions) // 2


if __name__ == "__main__":
    index_events()
