#!/usr/bin/env python
"""Check pending tickets in queue."""
import json
import pathlib

queue_path = pathlib.Path("tasks/queue.json")
with open(queue_path, "r") as f:
    data = json.load(f)

tickets = data["tickets"]
pending = [t for t in tickets if t["status"] == "pending"]
passed = [t for t in tickets if t["status"] == "passed"]
failed = [t for t in tickets if t["status"] == "failed"]
escalated = [t for t in tickets if t["status"] == "escalated"]

print(f"Total tickets: {len(tickets)}")
print(f"Pending: {len(pending)}")
print(f"Passed: {len(passed)}")
print(f"Failed: {len(failed)}")
print(f"Escalated: {len(escalated)}")
print()
print("Pending tickets:")
for t in pending:
    print(f"  {t['id']}: {t['title'][:70]}")
    print(f"    Tier: {t['tier']}")
    print(f"    Target: {t['target_files'][0] if t['target_files'] else 'N/A'}")
