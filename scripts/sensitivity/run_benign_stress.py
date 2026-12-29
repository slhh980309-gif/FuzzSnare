import json, os, random, subprocess, tempfile, time
from pathlib import Path

R = Path('${FUZZBENCH_ROOT:-/path/to/fuzzbench}')
BASE = Path('${HOME}/antifuzz_work')
FB = R / 'comparison/fuzzsnare'
SENS = FB / 'sensitivity_20261216'
OUT = SENS / 'benign_stress'
LIB = str(R / 'comparison/fuzzification-port-scratch/libno_core_runtime.so')
LD = str(R / 'deps/usr/lib/x86_64-linux-gnu') + ':' + str(BASE / 'poppler-0.26.5-ori/poppler-0.26.5/poppler/.libs')

import sys
sys.path.insert(0, str(FB))
import fs_replay_session as rs

TARGETS = {
    'mp3gain': (BASE / 'experiment/seeds-master/general_evaluation/mp3', ['@@'], 'mp3gain'),
    'tiffsplit': (BASE / 'experiment/seeds-master/general_evaluation/tiff', ['@@'], 'tiff-4.0.10/tools/tiffsplit'),
    'pdftotext': (BASE / 'experiment/seeds-master/general_evaluation/pdf', ['@@', 'result.txt'], 'poppler-0.26.5/utils/pdftotext'),
    'wav2swf': (R / 'comparison/seeds/wav16', ['-o', 'output.swf', '@@'], 'swftools-0.9.2/src/wav2swf'),
}

def make_arm0_cfg(target):
    src = (FB / 'config' / f'thresholds-{target}-auto.txt').read_text()
    out_cfg = SENS / 'config' / f'thresholds-{target}-arm0.txt'
    lines = []
    for ln in src.splitlines():
        if ln.strip().startswith('ARM_N'):
            lines.append('ARM_N = 0')
        else:
            lines.append(ln)
    out_cfg.write_text('\n'.join(lines) + '\n')
    return str(out_cfg)

def run_forkserver(binary, seeds_dir, args, count, dump_path, extra_env):
    os.sched_setaffinity(0, {32})
    seeds = [p.read_bytes() for p in sorted(seeds_dir.iterdir()) if p.is_file()]
    if dump_path.exists():
        dump_path.unlink()
    env = dict(LD_LIBRARY_PATH=LD)
    env.update(extra_env)
    t0 = time.monotonic()
    statuses = rs.session(str(binary), seeds, count, str(dump_path), args, 20261216, env)
    dt = time.monotonic() - t0
    crashes = sum(1 for s in statuses if s & 0x7f)
    non_zero = sum(1 for s in statuses if os.waitstatus_to_exitcode(s) != 0) if False else None
    gate_on, max_stage, updates = 0, 0, 0
    if dump_path.is_file():
        for ln in dump_path.read_text().splitlines():
            if ln.startswith('U '):
                parts = ln.split()
                updates += 1
                if int(parts[9]) == 1:
                    gate_on += 1
                st = int(parts[10])
                if st > max_stage:
                    max_stage = st
    return dict(count=len(statuses), seconds=round(dt, 4), signals=crashes, updates=updates, gate_on=gate_on, max_stage=max_stage)

def run_cli(binary, seeds_dir, args, count, extra_env):
    os.sched_setaffinity(0, {33})
    seeds = [p.read_bytes() for p in sorted(seeds_dir.iterdir()) if p.is_file()]
    order = list(range(len(seeds)))
    random.Random(20261216).shuffle(order)
    env = {k: v for k, v in os.environ.items() if not k.startswith('AFL_') and not k.startswith('FB_')}
    env.update(LD_LIBRARY_PATH=LD, LD_PRELOAD=LIB)
    env.update(extra_env)
    with tempfile.TemporaryDirectory(prefix='cli-stress-') as td:
        td = Path(td)
        infile = td / 'input'
        real_args = [str(infile) if a == '@@' else a for a in args]
        t0 = time.monotonic()
        signals = 0
        for i in range(count):
            infile.write_bytes(seeds[order[i % len(seeds)]])
            p = subprocess.run([str(binary), *real_args], cwd=td, env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            if p.returncode < 0:
                signals += 1
        dt = time.monotonic() - t0
    return dict(count=count, seconds=round(dt, 4), signals=signals)

results = {'forkserver_1200': {}, 'cli_1000': {}, 'k_forkserver_300': {}}

for target, (seeds_dir, args, rel) in TARGETS.items():
    ori = R / 'comparison/build' / target / 'ori/llvm_mode' / rel
    full = FB / 'build' / target / 'full/llvm_mode' / rel
    wogate = FB / 'build' / target / 'wo_gate/llvm_mode' / rel
    cfg_auto = str(FB / 'config' / f'thresholds-{target}-auto.txt')
    cfg_arm0 = make_arm0_cfg(target)

    # 1200-call Forkserver stress (3 variants + ARM0 check)
    fs_rows = {}
    fs_rows['ori'] = run_forkserver(ori, seeds_dir, args, 1200, OUT / f'{target}_ori_1200.dump', {})
    fs_rows['full'] = run_forkserver(full, seeds_dir, args, 1200, OUT / f'{target}_full_1200.dump', {'FB_CONFIG': cfg_auto})
    fs_rows['full_arm0'] = run_forkserver(full, seeds_dir, args, 1200, OUT / f'{target}_arm0_1200.dump', {'FB_CONFIG': cfg_arm0})
    fs_rows['wo_gate'] = run_forkserver(wogate, seeds_dir, args, 1200, OUT / f'{target}_wogate_1200.dump', {'FB_CONFIG': cfg_auto})
    for k in ('full', 'full_arm0', 'wo_gate'):
        fs_rows[k]['overhead_pct'] = round((fs_rows[k]['seconds'] / fs_rows['ori']['seconds'] - 1.0) * 100.0, 2)
    results['forkserver_1200'][target] = fs_rows
    print(f"[FS-1200] {target}: ori={fs_rows['ori']['seconds']}s | full={fs_rows['full']['seconds']}s ({fs_rows['full']['overhead_pct']:+.2f}%, sig={fs_rows['full']['signals']}, gate={fs_rows['full']['gate_on']}) | arm0={fs_rows['full_arm0']['seconds']}s ({fs_rows['full_arm0']['overhead_pct']:+.2f}%, sig={fs_rows['full_arm0']['signals']}, gate={fs_rows['full_arm0']['gate_on']}/{fs_rows['full_arm0']['updates']}) | wogate={fs_rows['wo_gate']['seconds']}s ({fs_rows['wo_gate']['overhead_pct']:+.2f}%, sig={fs_rows['wo_gate']['signals']})", flush=True)

    # 1000-call CLI stress
    cli_rows = {}
    cli_rows['ori'] = run_cli(ori, seeds_dir, args, 1000, {})
    cli_rows['full'] = run_cli(full, seeds_dir, args, 1000, {'FB_CONFIG': cfg_auto})
    cli_rows['full']['overhead_pct'] = round((cli_rows['full']['seconds'] / cli_rows['ori']['seconds'] - 1.0) * 100.0, 2)
    results['cli_1000'][target] = cli_rows
    print(f"[CLI-1000] {target}: ori={cli_rows['ori']['seconds']}s | full={cli_rows['full']['seconds']}s ({cli_rows['full']['overhead_pct']:+.2f}%, sig={cli_rows['full']['signals']})", flush=True)

# K sensitivity normal Forkserver-1200 overhead for mp3gain and pdftotext
for target in ['mp3gain', 'pdftotext']:
    seeds_dir, args, rel = TARGETS[target]
    cfg_auto = str(FB / 'config' / f'thresholds-{target}-auto.txt')
    k05 = SENS / 'build' / target / 'k05' / (rel.split('/')[-1] if target == 'mp3gain' else rel)
    k20 = SENS / 'build' / target / 'k20' / (rel.split('/')[-1] if target == 'mp3gain' else rel)
    ori_s = results['forkserver_1200'][target]['ori']['seconds']
    r05 = run_forkserver(k05, seeds_dir, args, 1200, OUT / f'{target}_k05_1200.dump', {'FB_CONFIG': cfg_auto})
    r20 = run_forkserver(k20, seeds_dir, args, 1200, OUT / f'{target}_k20_1200.dump', {'FB_CONFIG': cfg_auto})
    r05['overhead_pct'] = round((r05['seconds'] / ori_s - 1.0) * 100.0, 2)
    r20['overhead_pct'] = round((r20['seconds'] / ori_s - 1.0) * 100.0, 2)
    results['k_forkserver_300'][target] = {'ori': results['forkserver_1200'][target]['ori'], 'k05': r05, 'k10': results['forkserver_1200'][target]['full'], 'k20': r20}
    print(f"[K-FS-1200] {target}: k05={r05['overhead_pct']:+.2f}% (sig={r05['signals']}) | k10={results['forkserver_1200'][target]['full']['overhead_pct']:+.2f}% | k20={r20['overhead_pct']:+.2f}% (sig={r20['signals']})", flush=True)

(OUT / 'benign_stress_summary.json').write_text(json.dumps(results, indent=2))
