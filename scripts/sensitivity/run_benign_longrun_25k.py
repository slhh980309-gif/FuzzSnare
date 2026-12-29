import concurrent.futures
import json, os, random, subprocess, time
from pathlib import Path

R = Path('${FUZZBENCH_ROOT:-/path/to/fuzzbench}')
BASE = Path('${HOME}/antifuzz_work')
FB = R / 'comparison/fuzzsnare'
OUT = FB / 'sensitivity_20261216/benign_longrun_25k'
OUT.mkdir(parents=True, exist_ok=True)
LIB = str(R / 'comparison/fuzzification-port-scratch/libno_core_runtime.so')
LD = str(R / 'deps/usr/lib/x86_64-linux-gnu') + ':' + str(BASE / 'poppler-0.26.5-ori/poppler-0.26.5/poppler/.libs')

CTL_READ, CTL_WRITE = 198, 199
COUNT = 25000  # crosses ARM_N=20,000 + 250 post-arming decision updates (every 20 calls)
SEEDS_TRIALS = [20261225, 20261226, 20261227]

TARGETS = {
    'mp3gain':   (BASE / 'experiment/seeds-master/general_evaluation/mp3',  ['@@'], 'mp3gain', 100),
    'tiffsplit': (BASE / 'experiment/seeds-master/general_evaluation/tiff', ['@@'], 'tiff-4.0.10/tools/tiffsplit', 101),
    'pdftotext': (BASE / 'experiment/seeds-master/general_evaluation/pdf',  ['@@', 'result.txt'], 'poppler-0.26.5/utils/pdftotext', 102),
    'wav2swf':   (R / 'comparison/seeds/wav16', ['-o', 'output.swf', '@@'], 'swftools-0.9.2/src/wav2swf', 103),
}

def read_exact(fd, n):
    data = b''
    while len(data) < n:
        chunk = os.read(fd, n - len(data))
        if not chunk:
            raise EOFError('fork server closed pipe')
        data += chunk
    return data

def run_session(binary, seeds, count, dump_path, args, rng_seed, mode, extra_env):
    work = dump_path.parent / ('work-' + dump_path.stem)
    work.mkdir(parents=True, exist_ok=True)
    infile = work / 'input'
    if dump_path.exists():
        dump_path.unlink()
    from_fuzzer, to_target = os.pipe()
    from_target, to_fuzzer = os.pipe()
    env = {k: v for k, v in os.environ.items() if not k.startswith('AFL_') and not k.startswith('FB_')}
    env.update(LD_LIBRARY_PATH=LD, LD_PRELOAD=LIB, FB_DUMP=str(dump_path))
    env.update(extra_env)
    cmd = [str(binary), *[a.replace('@@', str(infile)) for a in args]]
    proc = subprocess.Popen(
        cmd, cwd=str(work), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, env=env, close_fds=False,
        preexec_fn=lambda: (os.dup2(from_fuzzer, CTL_READ), os.dup2(to_fuzzer, CTL_WRITE)),
    )
    os.close(from_fuzzer)
    os.close(to_fuzzer)
    rng = random.Random(rng_seed)
    order = list(range(len(seeds)))
    rng.shuffle(order)
    t0 = time.monotonic()
    signals = 0
    done = 0
    try:
        read_exact(from_target, 4)
        for i in range(count):
            idx = order[i % len(order)] if mode == 'cyclic' else rng.randrange(len(seeds))
            infile.write_bytes(seeds[idx])
            os.write(to_target, b'\0\0\0\0')
            read_exact(from_target, 4)
            st = int.from_bytes(read_exact(from_target, 4), 'little')
            if st & 0x7f:
                signals += 1
            done += 1
    finally:
        dt = time.monotonic() - t0
        try: os.close(to_target)
        except OSError: pass
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired: proc.kill()
        try: os.close(from_target)
        except OSError: pass
    updates = gate_on = max_stage = stage2_hits = stage3_hits = 0
    if dump_path.is_file():
        for ln in dump_path.read_text(errors='replace').splitlines():
            if ln.startswith('U '):
                parts = ln.split()
                updates += 1
                if int(parts[9]) == 1:
                    gate_on += 1
                st = int(parts[10])
                if st > max_stage:
                    max_stage = st
                if st >= 2: stage2_hits += 1
                if st >= 3: stage3_hits += 1
        dump_path.unlink()  # avoid leaving huge dump files on disk
    return dict(
        count=done, seconds=round(dt, 4), signals=signals,
        updates=updates, gate_on=gate_on,
        fp_rate_pct=round(100.0 * gate_on / updates, 2) if updates else 0.0,
        max_stage=max_stage, stage2_hits=stage2_hits, stage3_hits=stage3_hits,
    )

def eval_target(target):
    seeds_dir, args, rel, core = TARGETS[target]
    try:
        os.sched_setaffinity(0, {core})
    except OSError:
        pass
    seeds = [p.read_bytes() for p in sorted(seeds_dir.iterdir()) if p.is_file()]
    ori = R / 'comparison/build' / target / 'ori/llvm_mode' / rel
    full = FB / 'build' / target / 'full/llvm_mode' / rel
    cfg_auto = str(FB / 'config' / f'thresholds-{target}-auto.txt')
    res = {'seed_pool_size': len(seeds), 'count_per_trial': COUNT, 'modes': {}}
    for mode in ('random_stream', 'cyclic_batch'):
        trials = []
        for idx, sd in enumerate(SEEDS_TRIALS, 1):
            r_ori = run_session(ori, seeds, COUNT, OUT / f'{target}_{mode}_ori_r{idx}.dump', args, sd, mode, {})
            r_full = run_session(full, seeds, COUNT, OUT / f'{target}_{mode}_full_r{idx}.dump', args, sd, mode, {'FB_CONFIG': cfg_auto})
            oh = round((r_full['seconds'] / r_ori['seconds'] - 1.0) * 100.0, 2)
            trials.append({'trial': idx, 'seed': sd, 'ori': r_ori, 'full': r_full, 'overhead_pct': oh})
            print(f"[{target}][{mode}][R{idx}] ori={r_ori['seconds']}s full={r_full['seconds']}s ({oh:+.2f}%) | sig={r_full['signals']} | gate_on={r_full['gate_on']}/{r_full['updates']} ({r_full['fp_rate_pct']}%) | max_st={r_full['max_stage']}", flush=True)
        res['modes'][mode] = {
            'trials': trials,
            'mean_ori_s': round(sum(t['ori']['seconds'] for t in trials) / len(trials), 4),
            'mean_full_s': round(sum(t['full']['seconds'] for t in trials) / len(trials), 4),
            'mean_overhead_pct': round((sum(t['full']['seconds'] for t in trials) / sum(t['ori']['seconds'] for t in trials) - 1.0) * 100.0, 2),
            'total_calls': sum(t['full']['count'] for t in trials),
            'total_signals': sum(t['full']['signals'] for t in trials),
            'total_updates': sum(t['full']['updates'] for t in trials),
            'total_gate_on': sum(t['full']['gate_on'] for t in trials),
            'mean_fp_rate_pct': round(100.0 * sum(t['full']['gate_on'] for t in trials) / max(1, sum(t['full']['updates'] for t in trials)), 2),
            'max_stage_seen': max(t['full']['max_stage'] for t in trials),
            'total_stage3_hits': sum(t['full']['stage3_hits'] for t in trials),
        }
    return target, res

summary = {'protocol': {'count_per_trial': COUNT, 'arm_n': 20000, 'post_arm_updates_expected': (COUNT - 20000) // 20 + 1, 'trials_per_mode': len(SEEDS_TRIALS)}, 'targets': {}}
with concurrent.futures.ProcessPoolExecutor(max_workers=4) as ex:
    for tgt, r in ex.map(eval_target, list(TARGETS.keys())):
        summary['targets'][tgt] = r

out_json = OUT / 'benign_longrun_25k_summary.json'
out_json.write_text(json.dumps(summary, indent=2))
print("DONE_JSON:", out_json)
