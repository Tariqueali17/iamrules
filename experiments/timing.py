"""Measure speed and memory (paper RQ2).

Usage:  python experiments/timing.py <folder-of-policies> [--runs 5]

Parsing and analysis are timed together per file; reports median and 95th-percentile time per
policy file, throughput, and peak memory. Run from the project root.
"""
from __future__ import annotations

import argparse
import statistics
import sys
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from iamrules.adapters import ADAPTERS, detect  # noqa: E402
from iamrules.engine import analyze, default_context  # noqa: E402
from iamrules.scanner import collect_files, load_document  # noqa: E402


def percentile(values, q):
    s = sorted(values)
    return s[min(len(s) - 1, int(round(q * (len(s) - 1))))]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--runs", type=int, default=5)
    args = ap.parse_args()

    files = collect_files(args.dir)
    if not files:
        sys.exit("no policy files found")
    ctx = default_context()
    run_medians, run_totals = [], []
    per_file_ms: list[float] = []

    tracemalloc.start()
    for _ in range(args.runs):
        times = []
        t_run = time.perf_counter()
        for f in files:
            t0 = time.perf_counter()
            try:
                doc = load_document(f)
                analyze(ADAPTERS[detect(doc)](doc, f.name), ctx)
            except Exception:
                pass
            times.append((time.perf_counter() - t0) * 1000)
        run_totals.append(time.perf_counter() - t_run)
        run_medians.append(statistics.median(times))
        per_file_ms.extend(times)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    total = statistics.median(run_totals)
    print(f"files: {len(files)}   runs: {args.runs}")
    print(f"median time per file: {statistics.median(per_file_ms):.3f} ms")
    print(f"p95 time per file:    {percentile(per_file_ms, 0.95):.3f} ms")
    print(f"throughput:           {len(files) / total:.0f} files/s (median run)")
    print(f"peak Python memory:   {peak / 1024 / 1024:.2f} MiB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
