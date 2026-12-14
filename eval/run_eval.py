"""Frozen eval runner: Enterprise SSO and Agent Delegation Broker.

Runs the 100 frozen cases (70 dev / 30 holdout) from eval/cases.py,
each against a fresh in-memory Broker, and writes the results JSON
under eval/runs/. Exit code 0 only when every case passes.

Usage:
    python3 eval/run_eval.py [--out results.json] [--only D1 D2 ...]
"""
import argparse
import json
import os
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cases  # noqa: E402
from broker import pg  # noqa: E402

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNS_DIR = os.path.join(PROJECT_ROOT, "eval", "runs")


def run_set(label, case_list, only=None):
    results = []
    passed = 0
    for case_id, name, fn in case_list:
        if only is not None and case_id not in only:
            continue
        started = time.time()
        try:
            fn()
            results.append({"id": case_id, "name": name, "pass": True,
                            "ms": round((time.time() - started) * 1000, 1)})
            passed += 1
            print("PASS %s %s" % (case_id, name), flush=True)
        except Exception as exc:  # noqa: BLE001 - record and continue
            results.append({"id": case_id, "name": name, "pass": False,
                            "error": "%s: %s" % (type(exc).__name__, exc),
                            "traceback": traceback.format_exc(),
                            "ms": round((time.time() - started) * 1000, 1)})
            print("FAIL %s %s: %s" % (case_id, name, exc), flush=True)
    total = len(results)
    print("%s: %d/%d passed" % (label, passed, total), flush=True)
    return results, passed, total


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=None,
                        help="results JSON path (default eval/runs/results-<ts>.json)")
    parser.add_argument("--only", nargs="*", default=None,
                        help="run only these case ids")
    args = parser.parse_args()

    # Postgres leg is a hard requirement on this box, not a skip:
    # fail fast with a clear error instead of silently passing.
    if not pg.docker_available():
        print("FAIL: docker is not available, Postgres leg cannot run",
              flush=True)
        return 2
    if not pg.ensure_container():
        print("FAIL: Postgres container did not start", flush=True)
        return 2

    dev_results, dev_pass, dev_total = run_set(
        "dev", cases.DEV_CASES, args.only)
    hold_results, hold_pass, hold_total = run_set(
        "holdout", cases.HOLDOUT_CASES, args.only)

    stamp = time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime())
    out_path = args.out or os.path.join(
        RUNS_DIR, "results-%s.json" % stamp)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    payload = {
        "version": "v2",
        "run_at": stamp,
        "dev": {"passed": dev_pass, "total": dev_total,
                "cases": dev_results},
        "holdout": {"passed": hold_pass, "total": hold_total,
                    "cases": hold_results},
        "total_passed": dev_pass + hold_pass,
        "total": dev_total + hold_total,
    }
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    print("results: %s" % out_path, flush=True)
    print("TOTAL: %d/%d passed (dev %d/%d, holdout %d/%d)"
          % (dev_pass + hold_pass, dev_total + hold_total,
             dev_pass, dev_total, hold_pass, hold_total), flush=True)
    return 0 if (dev_pass == dev_total and hold_pass == hold_total) else 1


if __name__ == "__main__":
    sys.exit(main())
