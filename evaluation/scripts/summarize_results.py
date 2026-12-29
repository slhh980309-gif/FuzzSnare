#!/usr/bin/env python3
"""Reproduce headline summary metrics directly from FuzzSnare evaluation/data/."""
import csv
import json
from collections import defaultdict
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def mean(vals):
    return sum(vals) / len(vals) if vals else float("nan")


def main():
    with open(DATA_DIR / "paired_results_all.csv", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    print("=== 1. LLVM 12 Primary 3-Round Summary ===")
    by_cfg = defaultdict(list)
    for r in rows:
        if r["campaign"] == "LLVM12_Main":
            by_cfg[r["configuration"]].append(r)

    order = [
        "FuzzSnare (Full)",
        "FuzzSnare w/o Score",
        "FuzzSnare w/o Gate",
        "FuzzSnare w/o Stage",
        "FuzzSnare w/o TriCrab",
        "CatchFuzz",
        "FUZZIFICATION (SpeedBump + BranchTrap)",
        "BranchTrap",
        "AntiFuzz",
    ]
    for cfg in order:
        rs = by_cfg.get(cfg, [])
        cov = [float(r["cov_red_pct"]) for r in rs if r["cov_red_pct"] != "" and "cov_full" in r["included_sets"]]
        cr = [float(r["crash_red_pct"]) for r in rs if r["crash_red_pct"] != "" and "crash_full" in r["included_sets"]]
        st = [float(r["stack_red_pct"]) for r in rs if r["stack_red_pct"] != "" and "crash_full" in r["included_sets"]]
        print(
            f"  {cfg:40s} | Cov ({len(cov):2d}p): {mean(cov):+7.2f}% "
            f"| Crash ({len(cr):2d}p): {mean(cr):+8.2f}% | Stack: {mean(st):+7.2f}%"
        )

    print("\n=== 2. Common-8 LOTO Summary ===")
    with open(DATA_DIR / "common8_loto_sensitivity.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["subset"] == "All_common_8":
                print(
                    f"  {r['configuration']:40s} | Cov: {float(r['mean_cov_red_pct']):+6.2f}% "
                    f"| Crash: {float(r['mean_crash_red_pct']):+8.2f}% | Stack: {float(r['mean_stack_red_pct']):+6.2f}%"
                )

    print("\n=== 3. AFL++ 4.00c Summary (Unsaturated Cov + wav2swf Crashes) ===")
    afl = [r for r in rows if r["campaign"] == "AFLpp_4.00c"]
    for cfg in ["FuzzSnare (Full)", "CatchFuzz", "AntiFuzz", "FUZZIFICATION (SpeedBump + BranchTrap)", "BranchTrap"]:
        sub = [r for r in afl if r["configuration"] == cfg]
        cov = [float(r["cov_red_pct"]) for r in sub if r["cov_red_pct"] != "" and r["target"] != "wav2swf"]
        w2 = [r for r in sub if r["target"] == "wav2swf"]
        w2_str = (
            f"Crash {float(w2[0]['crash_red_pct']):+8.2f}%, Stack {float(w2[0]['stack_red_pct']):+6.2f}%"
            if w2 and w2[0]["crash_red_pct"] != ""
            else "N/A"
        )
        cov_str = f"{mean(cov):+6.2f}% ({len(cov)}t)" if cov else "Aborted"
        print(f"  {cfg:40s} | Cov: {cov_str:15s} | wav2swf: {w2_str}")

    print("\n=== 4. 600,000-Call Long-Horizon Benign Summary ===")
    with open(DATA_DIR / "benign_longrun_25k_summary.json", encoding="utf-8") as f:
        bj = json.load(f)
    for mode, mdata in bj.items():
        if isinstance(mdata, dict):
            print(f"  {mode}: keys={list(mdata.keys())[:6]}")


if __name__ == "__main__":
    main()
