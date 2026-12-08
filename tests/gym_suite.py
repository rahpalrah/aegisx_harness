"""Prepare a pinned, full-domain EnterpriseOps-Gym baseline and run upstream evaluation."""

import argparse
import json
import re
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

CODE_REVISION = "271f2c357f763376997dfd16807fcde2474ae41b"
DATASET = "ServiceNow-AI/EnterpriseOps-Gym"
DATA_REVISION = "c8e538eae8a6205294f0a86675fefdc1fac408f6"
DOMAINS = ("calendar", "csm", "drive", "email", "hr", "hybrid", "itsm", "teams")
JSON_FIELDS = {"gym_servers_config", "verifiers"}


def prepare(output, mode):
    from datasets import load_dataset

    task_folder = output / "tasks"
    task_folder.mkdir(parents=True, exist_ok=False)
    counts = {}
    for domain in DOMAINS:
        dataset = load_dataset(DATASET, mode, split=domain, revision=DATA_REVISION)
        counts[domain] = len(dataset)
        for row in dataset:
            task_id = row["task_id"]
            if not re.fullmatch(r"[A-Za-z0-9_-]+", task_id):
                raise ValueError("Unexpected upstream task identifier")
            config = {
                name: json.loads(value) if name in JSON_FIELDS and isinstance(value, str) else value
                for name, value in row.items()
                if name not in {"task_id", "domain"}
            }
            path = task_folder / f"{mode}__{domain}__{task_id}.json"
            with path.open("x", encoding="utf-8") as handle:
                json.dump(config, handle, ensure_ascii=True)
    manifest = {
        "benchmark": "upstream_baseline", "code_revision": CODE_REVISION,
        "dataset": DATASET, "data_revision": DATA_REVISION, "mode": mode,
        "tasks_by_domain": counts, "total_tasks": sum(counts.values()),
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


def evaluate(gym, output, llm_config, runs):
    revision = subprocess.check_output(["git", "-C", str(gym), "rev-parse", "HEAD"], text=True).strip()
    if revision != CODE_REVISION:
        raise ValueError("Use the pinned EnterpriseOps-Gym checkout")
    if subprocess.check_output(["git", "-C", str(gym), "diff", "HEAD", "--name-only"], text=True).strip():
        raise ValueError("Use an unmodified upstream evaluator checkout")
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    task_paths = sorted((output / "tasks").glob("*.json"))
    if len(task_paths) != manifest["total_tasks"]:
        raise ValueError("Prepared task count differs from the dataset manifest")
    endpoints = set()
    for path in task_paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        for server in data["gym_servers_config"]:
            parsed = urlsplit(server["mcp_server_url"])
            if parsed.scheme != "http" or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
                raise ValueError("Benchmark MCP services must be isolated on loopback")
            endpoints.add((parsed.hostname, parsed.port or 80))
            seed = server.get("seed_database_file")
            if seed:
                target = (gym / seed).resolve()
                if not target.is_relative_to(gym) or not target.is_file():
                    raise ValueError(f"Missing benchmark seed data for {path.name}")
    unavailable = []
    for endpoint in sorted(endpoints):
        try:
            with socket.create_connection(endpoint, timeout=2):
                pass
        except OSError:
            unavailable.append(f"{endpoint[0]}:{endpoint[1]}")
    if unavailable:
        raise RuntimeError(f"Start the benchmark MCP services on {', '.join(unavailable)}")
    results = output / "results"
    results.mkdir(exist_ok=False)
    subprocess.run(
        [sys.executable, str(gym / "evaluate.py"), "--configs_folder", str(output / "tasks"),
         "--llm_config", str(llm_config), "--output_folder", str(output / "results"),
         "--concurrency", "1", "--num_runs", str(runs)],
        cwd=gym, check=True,
    )
    tasks = {f"results_{path.name}" for path in task_paths}
    missing = {
        f"run_{run}": sorted(tasks - {path.name for path in (output / "results" / f"run_{run}").glob("*.json")})
        for run in range(1, runs + 1)
    }
    if any(missing.values()):
        (output / "missing_results.json").write_text(json.dumps(missing, indent=2), encoding="utf-8")
        raise RuntimeError("The upstream run is incomplete. See missing_results.json.")
    subprocess.run(
        [sys.executable, str(gym / "compute_score.py"), "--results_folder", str(output / "results")],
        cwd=gym, check=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--mode", default="oracle", choices=("oracle", "plus_5_tools", "plus_15_tools"))
    parser.add_argument("--gym", type=Path)
    parser.add_argument("--llm-config", type=Path)
    parser.add_argument("--runs", type=int, default=1)
    args = parser.parse_args()
    if bool(args.gym) != bool(args.llm_config) or args.runs < 1:
        parser.error("Supply both --gym and --llm-config for evaluation and use a positive --runs")
    output = args.output.resolve()
    if not (output / "manifest.json").exists():
        prepare(output, args.mode)
    else:
        manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
        if manifest.get("mode") != args.mode or manifest.get("data_revision") != DATA_REVISION:
            parser.error("The prepared task manifest uses a different mode or revision")
    if args.gym:
        evaluate(args.gym.resolve(), output, args.llm_config.resolve(strict=True), args.runs)


if __name__ == "__main__":
    main()
