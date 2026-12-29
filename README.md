# FuzzSnare

**Right Place, Right Time: Selective Anti-Fuzzing via Layered Instrumentation and Bidirectional Trajectory Gating**

FuzzSnare is an LLVM compiler-and-runtime anti-fuzzing framework designed to impede coverage-guided grey-box fuzzing across path exploration and crash triage while preserving low overhead and uninterrupted ordinary execution.

> **Responsible Use Notice:** Execution traces describe runtime behavior rather than legal authorization. This repository is released strictly for academic research, reproducibility, and defensive software protection. Maintainers should retain unmodified builds for internal continuous integration and authorized security assessments. FuzzSnare provides an explicit audit switch (`FS_NOINTERFERE=1`, also accepting `FB_NOINTERFERE=1` for backward compatibility with paper scripts) that disables all runtime interference hooks during authorized testing.

---

## Core Implementation

The core FuzzSnare implementation consists of two self-contained C/C++ source files:

1. **Compile-Time Layered Instrumentation Pass — [`pass/fuzzsnare_pass.cc`](pass/fuzzsnare_pass.cc) (LLVM 12):**
   Ranks candidate branch basic blocks $B$ (blocks whose terminator has $\ge 2$ successors) by normalized shortest-path CFG depth and in-degree, $\mathrm{Score}(v_i) = \mathrm{norm}(D_i^* \cdot I_i^*)$. Every candidate block receives a lightweight $O(1)$ visit counter, while heavy perturbation hooks are confined to the top-$K$ ($K=10\%$) convergent junctions $C \subseteq B$.
2. **Runtime Trajectory Gate & TriCrab Deception Engine — [`runtime/fuzzsnare_rt.c`](runtime/fuzzsnare_rt.c):**
   - **Bidirectional Trajectory Gating:** Maintains a 300-execution circular sliding window in an anonymous `MAP_SHARED` region inherited across Forkserver children. After a warm-up deferral buffer ($\mathrm{ARM\_N} = 20{,}000$), it computes six cross-execution statistics ($\mathrm{SD}$, $\mathrm{Slope}$, and $\mathrm{Range}$ of path concentration $Y$ and dispersion $\mathrm{Std}$) every 20 runs and applies per-target bidirectional majority voting ($A \ge 4$, $\mathrm{DIR}_j \in \{+1, -1\}$).
   - **TriCrab Three-Stage Escalation ($T_1=3, T_2=10$):** Escalates from Stage 1 (junction-localized dynamic coverage noise on $C$) to Stage 2 (score-proportional budgeted delays capped at $20\,\mathrm{ms}$/run) and Stage 3 (hit-accumulated stochastic `SIGBUS` decoys, 1% pass-through signal camouflage with randomized exit codes, and `TracerPid` debugger-aware behavior), resetting immediately to silent Stage 0 on any negative vote.

---

## Repository Structure

```text
FuzzSnare/
├── pass/
│   └── fuzzsnare_pass.cc           # Core LLVM 12 CFG ranking & layered instrumentation pass
├── runtime/
│   └── fuzzsnare_rt.c              # Core shared-memory trajectory gate & TriCrab runtime
├── config/
│   ├── thresholds.txt              # Default threshold template
│   └── thresholds-<target>.txt     # Per-target calibrated bidirectional gate profiles
├── scripts/
│   ├── build_components.sh         # Compile fuzzsnare_pass.so and fuzzsnare_rt.o
│   ├── build_fuzzsnare.py          # Build protected & ablated target binaries (LLVM 12)
│   ├── fs_calibrate.py             # Offline session-level bidirectional threshold calibration
│   ├── fs_replay_session.py        # Held-out session replay & gating validation
│   ├── fs_option_test.py           # Short sanity comparison driver
│   ├── inspect_features.py         # Sliding-window feature inspection helper
│   ├── rebuild_all.sh              # Batch rebuild helper
│   ├── register_fuzzsnare.py       # 105-input functional consistency checker
│   └── sensitivity/
│       ├── build_k.py              # Build K-ratio sensitivity variants (5%, 10%, 20%)
│       ├── run_sensitivity.py      # Hyperparameter sweep driver (K, T1, T2)
│       ├── run_benign_stress.py    # Short-batch & warm-up ablation stress tests
│       ├── run_benign_longrun_25k.py
│       └── run_benign_longrun_25k_8c.py  # 24-trial (600k-call) post-arming benign benchmark
└── evaluation/
    ├── data/
    │   ├── paired_results_all.csv          # Per-pair 3-round evaluation records (172 rows)
    │   ├── common8_loto_sensitivity.csv    # Leave-one-target-out sensitivity on common 8 pairs
    │   └── benign_longrun_25k_summary.json # 600,000-call cyclic & random benign trial results
    └── scripts/
        └── summarize_results.py            # Standalone verification script for headline metrics
```

---

## Building the Pass and Runtime (LLVM 12 / Ubuntu 22.04)

### Prerequisites
- Linux (tested on Ubuntu 22.04 LTS)
- LLVM/Clang 12 (`clang-12`, `clang++-12`, `llvm-config-12`)
- Python 3.8+

### 1. Build `fuzzsnare_pass.so` and `fuzzsnare_rt.o`

```bash
export FUZZSNARE_HOME=$(pwd)
bash scripts/build_components.sh
```

### 2. Instrument a Target Binary

Pass `-Xclang -load -Xclang build/fuzzsnare_pass.so` at compile time and link `build/fuzzsnare_rt.o -lm`:

```bash
# Default Full build (K=10%, ablation=0)
clang-12 -O2 -Xclang -load -Xclang build/fuzzsnare_pass.so target.c build/fuzzsnare_rt.o -lm -o target_protected

# Select ablation mode via FS_ABLATION (or FB_ABLATION):
#   0 = Full (default)
#   1 = w/o Score (random 10% placement, uniform weights)
#   2 = w/o Gate  (always-on interference)
#   3 = w/o Stage (immediate Stage 3 activation)
#   4 = w/o TriCrab (block-level TriCrab hooks disabled)
FS_ABLATION=1 clang-12 -O2 -Xclang -load -Xclang build/fuzzsnare_pass.so target.c build/fuzzsnare_rt.o -lm -o target_wo_score
```

### 3. Runtime Environment Variables

| Variable (Alias) | Description |
|---|---|
| `FS_CONFIG` (`FB_CONFIG`) | Path to per-target threshold configuration (`config/thresholds-<target>.txt`, including `TAU1..TAU6`, `DIR1..DIR6`, `ARM_N`, `T1`, `T2`, `ALPHA_US`, `DMAX_US`) |
| `FS_NOINTERFERE=1` (`FB_NOINTERFERE=1`) | Authorized audit / calibration switch: disables all runtime interference hooks |
| `FS_DUMP` (`FB_DUMP`) | Writes per-run $(Y, \mathrm{Std})$ traces and 20-run update decisions for calibration and validation |

---

## Verifying Aggregated Evaluation Results

Run the standalone verification script directly from the repository root to reproduce the headline coverage, crash, stack-cluster, LOTO, and AFL++ 4.00c metrics reported in the paper:

```bash
python3 evaluation/scripts/summarize_results.py
```

---

## License

This project is released under the MIT License. See [LICENSE](LICENSE) for details.
