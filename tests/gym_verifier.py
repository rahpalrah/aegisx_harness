"""Replay original SQL verifiers for one pinned EnterpriseOps-Gym ITSM task."""

import argparse
import hashlib
import json
import sqlite3
from pathlib import Path

TASK = "task_20251212_172511_458_e6427839_47076c15"
REVISION = "271f2c357f763376997dfd16807fcde2474ae41b"
TASK_HASH = "a50cf27bf3eb4e51c0b8ca8bfb2d7dfe485b9027c020796281adaf2f7a4742d6"


def verify(config, impact, priority, sla):
    with sqlite3.connect(":memory:") as db:
        db.execute("CREATE TABLE incident (incident_id TEXT, impact TEXT, priority TEXT)")
        db.execute("CREATE TABLE incident_sla (incident_id TEXT, sla_def_id TEXT)")
        db.execute("INSERT INTO incident VALUES ('INC_003', ?, ?)", (impact, priority))
        if sla:
            db.execute("INSERT INTO incident_sla VALUES ('INC_003', ?)", (sla,))
        db.execute("PRAGMA query_only = ON")
        results = []
        for verifier in config["verifiers"]:
            rule = verifier["validation_config"]
            if verifier["verifier_type"] != "database_state" or rule["comparison_type"] != "equals":
                raise ValueError("Unexpected verifier type in pinned fixture")
            value = db.execute(rule["query"]).fetchone()[0]
            results.append(value == rule["expected_value"])
        return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gym_checkout", type=Path)
    args = parser.parse_args()
    raw = (args.gym_checkout / "data" / "revised" / "itsm" / f"{TASK}.json").read_bytes()
    if hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() != TASK_HASH:
        raise ValueError("Use the original task fixture from the pinned upstream revision")
    task = json.loads(raw)
    results = {
        "unchanged": verify(task, "medium", "medium", None),
        "partial": verify(task, "high", "high", None),
        "complete": verify(task, "high", "high", "SLA_002"),
    }
    assert results == {"unchanged": [False, False], "partial": [True, False], "complete": [True, True]}
    print(json.dumps({"revision": REVISION, "task": TASK, "checks": results}, indent=2))


if __name__ == "__main__":
    main()
