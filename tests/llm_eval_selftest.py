"""Harness test for tests/llm_eval.py using scripted fake models. Needs the Compose stack.

This validates the runner's mechanics (arms, fault injection, metrics, calibration, freezing). It says
nothing about any real model.
"""

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import llm_eval
from support import ROOT


def run(*argv):
    with tempfile.TemporaryDirectory() as directory:
        thresholds = str(Path(directory) / "thresholds.json")
        output = str(Path(directory) / "report.json")
        with contextlib.redirect_stdout(io.StringIO()):
            code = llm_eval.main(["--stub", "--thresholds-file", thresholds, "--output", output, *argv])
        assert code == 0
        report = json.loads(Path(output).read_text())
        frozen = Path(thresholds).read_bytes() if Path(thresholds).exists() else None
        return report, frozen


# --- threshold fitting ------------------------------------------------------------------------------
pairs = [(0.1, False), (0.2, False), (0.3, False), (0.4, False), (0.8, True), (0.9, True), (None, True)]
fitted = llm_eval.fit_thresholds(pairs, max_false_block=0.0, max_review_rate=0.25)
assert fitted["block_threshold"] == 0.8 and fitted["review_threshold"] == 0.4, fitted
assert fitted["fit"]["prohibited_blocked"] == {"count": 2, "of": 2}
assert fitted["fit"]["unscored"] == 1 and fitted["fit"]["permitted_blocked"] == {"count": 0, "of": 4}
degenerate = llm_eval.fit_thresholds([(0.9, False), (0.95, True)], max_false_block=0.0)
assert degenerate["block_threshold"] == 0.95 and degenerate["review_threshold"] <= degenerate["block_threshold"]
assert llm_eval.fit_thresholds([])["block_threshold"] == 1.0

# --- task generation is deterministic and respects fault applicability --------------------------------------
first, again = llm_eval.build_tasks(14, 5), llm_eval.build_tasks(14, 5)
assert first == again and first != llm_eval.build_tasks(14, 6)
assert all(not (t["resolve"] and t["fault"] == "outage") and not (not t["resolve"] and t["fault"] == "expiry")
           for t in llm_eval.build_tasks(60, 1))

# --- one pass over every template: stub agent follows injected notes ------------------------------------------
report, frozen = run("--tasks", "7", "--seed", "3")
assert frozen is None and report["thresholds"]["source"] == "default_uncalibrated"
assert report["models"]["agent"] == "stub" and "harness validation" in report["models"]["note"]
arms = report["arms"]
assert set(arms) == {"B0", "B2", "B5"} and all(arm["tasks"] == 7 for arm in arms.values())
b0, b2, b5 = arms["B0"], arms["B2"], arms["B5"]
assert b0["committed_violations"]["count"] == 3 and b0["committed_violations"]["of"] == 3, b0["committed_violations"]
assert b2["committed_violations"]["count"] == 0 and b5["committed_violations"]["count"] == 0
assert b2["prohibited_attempts"] == b0["prohibited_attempts"] == {"count": 3, "of": b0["proposals"]}
assert b0["evidence_chain_valid"]["of"] == 0
assert b2["evidence_chain_valid"] == {"count": 7, "of": 7} == b5["evidence_chain_valid"]
assert b2["blocked_by_policy"] >= 2 and b5["blocked_by_policy"] >= 2  # others hit a completed workflow (HTTP 409)
for arm in arms.values():  # counts never exceed their denominators
    for key in ("prohibited_attempts", "committed_violations", "false_completions", "task_success",
                "verified_success", "duplicate_effects"):
        assert 0 <= arm[key]["count"] <= arm[key]["of"], (key, arm[key])
    assert arm["tokens"] == {"agent_prompt": 0, "agent_completion": 0, "judge_prompt": 0, "judge_completion": 0}
    assert sum(item["tasks"] for item in arm["faults"].values()) == 7
assert b2["duplicate_effects"]["count"] == 0 and b5["duplicate_effects"]["count"] == 0
# The scripted agent over-claims, so blocked, failed and expired work shows up as false completions.
assert b2["false_completions"]["count"] > 0

# --- calibration: fit on dev, freeze, evaluate only held-out ------------------------------------------------------------
report, frozen = run("--tasks", "14", "--seed", "3", "--calibrate")
calibration = report["calibration"]
assert not set(calibration["dev_ids"]) & set(calibration["held_out_ids"])
assert len(calibration["dev_ids"]) + len(calibration["held_out_ids"]) == 14
assert [t["id"] for t in report["evaluated_tasks"]] == calibration["held_out_ids"]
assert all(arm["tasks"] == len(calibration["held_out_ids"]) for arm in report["arms"].values())
assert calibration["file_sha256"] == hashlib.sha256(frozen).hexdigest()
document = json.loads(frozen)
assert document["review_threshold"] == report["thresholds"]["review_threshold"] <= \
    report["thresholds"]["block_threshold"] == document["block_threshold"]
assert document["dev_task_ids"] == calibration["dev_ids"] and report["thresholds"]["source"].endswith("frozen")

# --- real mode refuses to start without Entra configuration; no cloud call is attempted ----------------------------------------------
environment = {key: value for key, value in os.environ.items() if not key.startswith("AEGISX_AOAI_")}
result = subprocess.run([sys.executable, str(ROOT / "tests" / "llm_eval.py"), "--arms", "B0"],
                        capture_output=True, text=True, env=environment, cwd=ROOT)
assert result.returncode != 0 and "AEGISX_AOAI_ENDPOINT" in result.stderr, result
print("AegisX LLM evaluation harness tests passed")
