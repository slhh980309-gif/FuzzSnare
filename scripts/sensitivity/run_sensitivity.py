import csv, hashlib, json, os, shutil, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, '${FUZZBENCH_ROOT:-/path/to/fuzzbench}')
import run_comparison_pilot as pilot
import cluster_clean_crash_stacks as ccs

R = Path('${FUZZBENCH_ROOT:-/path/to/fuzzbench}')
BASE = Path('${HOME}/antifuzz_work')
FB = R / 'comparison/fuzzsnare'
SENS = FB / 'sensitivity_20261216'
RUNS = SENS / 'runs'
ANALYSIS = SENS / 'analysis'
SECONDS = 21600  # 6 hours -> finishes around 23:30 tonight, ~16h before wave-4!

CLEAN = {
    'mp3gain': R / 'src/mp3gain-1.6.2/mp3gain',
    'pdftotext': BASE / 'bin_ori/pdftotext_ori',
}
ARGS = {
    'mp3gain': ['@@'],
    'pdftotext': ['@@', 'result.txt'],
}
SEEDS = {
    'mp3gain': BASE / 'experiment/seeds-master/general_evaluation/mp3',
    'pdftotext': BASE / 'experiment/seeds-master/general_evaluation/pdf',
}
ORI_BIN = {
    'mp3gain': R / 'comparison/build/mp3gain/ori/llvm_mode/mp3gain',
    'pdftotext': R / 'comparison/build/pdftotext/ori/llvm_mode/poppler-0.26.5/utils/pdftotext',
}
FULL_BIN = {
    'mp3gain': FB / 'build/mp3gain/full/llvm_mode/mp3gain',
    'pdftotext': FB / 'build/pdftotext/full/llvm_mode/poppler-0.26.5/utils/pdftotext',
}
K05_BIN = {
    'mp3gain': SENS / 'build/mp3gain/k05/mp3gain',
    'pdftotext': SENS / 'build/pdftotext/k05/poppler-0.26.5/utils/pdftotext',
}
K20_BIN = {
    'mp3gain': SENS / 'build/mp3gain/k20/mp3gain',
    'pdftotext': SENS / 'build/pdftotext/k20/poppler-0.26.5/utils/pdftotext',
}

CONFIGS = [
    ('ori', None, None),
    ('k05_t3_10', 'k05', 'auto'),
    ('k10_t3_10', 'full', 'auto'),
    ('k20_t3_10', 'k20', 'auto'),
    ('k10_t1_5', 'full', 't1_5'),
    ('k10_t6_20', 'full', 't6_20'),
]

def get_bin_and_cfg(target, kind, cfg_tag):
    if kind is None:
        return ORI_BIN[target], None
    b = {'full': FULL_BIN, 'k05': K05_BIN, 'k20': K20_BIN}[kind][target]
    c = (FB / 'config' / f'thresholds-{target}-auto.txt') if cfg_tag == 'auto' else (SENS / 'config' / f'thresholds-{target}-{cfg_tag}.txt')
    return b, c

def run_one(job):
    target, fuzzer, variant, kind, cfg_tag, cpu = job
    folder = RUNS / f'{target}-{fuzzer}-{variant}'
    if folder.exists():
        shutil.rmtree(folder)
    seeds = folder / 'seeds'
    out_dir = folder / 'out'
    seeds.mkdir(parents=True)
    out_dir.mkdir(parents=True)
    for p in sorted(SEEDS[target].iterdir()):
        if p.is_file():
            shutil.copyfile(p, seeds / p.name)
    binary, cfg = get_bin_and_cfg(target, kind, cfg_tag)
    exe, extra = pilot.FUZZERS[fuzzer]
    env = {k: v for k, v in os.environ.items() if not k.startswith('AFL_') and not k.startswith('FB_')}
    env.update(
        AFL_SKIP_CPUFREQ='1', AFL_NO_AFFINITY='1', AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES='1',
        LD_LIBRARY_PATH=str(R / 'deps/usr/lib/x86_64-linux-gnu') + ':' + str(BASE / 'poppler-0.26.5-ori/poppler-0.26.5/poppler/.libs'),
        LD_PRELOAD=str(R / 'comparison/fuzzification-port-scratch/libno_core_runtime.so'),
    )
    if cfg is not None:
        env['FB_CONFIG'] = str(cfg)
    cmd = ['timeout', '--signal=SIGINT', str(SECONDS), 'taskset', '-c', str(cpu),
           str(exe), *extra, '-m', 'none', '-t', '1000', '-i', str(seeds), '-o', str(out_dir),
           '--', str(binary), *ARGS[target]]
    with (folder / 'fuzzer.log').open('wb') as lf:
        proc = subprocess.run(cmd, env=env, stdout=lf, stderr=subprocess.STDOUT)
    stats_p = out_dir / 'fuzzer_stats'
    stats = {}
    if stats_p.is_file():
        for ln in stats_p.read_text(errors='replace').splitlines():
            if ':' in ln:
                k, v = ln.split(':', 1)
                stats[k.strip()] = v.strip()
    return dict(target=target, fuzzer=fuzzer, variant=variant, cpu=cpu, exit_code=proc.returncode,
                execs_done=int(stats.get('execs_done', 0)),
                saved_crashes=int(stats.get('saved_crashes', stats.get('unique_crashes', 0))),
                saved_hangs=int(stats.get('saved_hangs', stats.get('unique_hangs', 0))),
                folder=str(folder))

def postprocess_one(rec):
    target, cpu = rec['target'], rec['cpu']
    os.sched_setaffinity(0, {cpu})
    out_dir = Path(rec['folder']) / 'out'
    showmap = BASE / 'fuzzers/MOpt-AFL-master/MOpt/afl-showmap'
    ld_env = dict(os.environ, LD_LIBRARY_PATH=str(R / 'deps/usr/lib/x86_64-linux-gnu') + ':' + str(BASE / 'poppler-0.26.5-ori/poppler-0.26.5/poppler/.libs'))
    edges = set()
    qdir = out_dir / 'queue'
    inputs = sorted(p for p in qdir.iterdir() if p.is_file() and p.name != '.state') if qdir.is_dir() else []
    with tempfile.TemporaryDirectory(prefix='sens-map-') as td:
        td = Path(td)
        for cand in inputs:
            mfile = td / 'map'
            if mfile.exists(): mfile.unlink()
            cmd = [str(showmap), '-q', '-e', '-m', 'none', '-t', '1000', '-o', str(mfile), '--',
                   str(CLEAN[target]), *[str(cand) if a == '@@' else a for a in ARGS[target]]]
            subprocess.run(cmd, cwd=td, env=ld_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            if mfile.is_file():
                for ln in mfile.read_text(errors='replace').splitlines():
                    if ':' in ln:
                        edges.add(int(ln.split(':', 1)[0]))
    cdir = out_dir / 'crashes'
    crashes = sorted(p for p in cdir.iterdir() if p.is_file() and p.name != 'README.txt') if cdir.is_dir() else []
    repro_shas, stacks = set(), set()
    with tempfile.TemporaryDirectory(prefix='sens-crash-') as td:
        td = Path(td)
        for cand in crashes:
            sha = hashlib.sha256(cand.read_bytes()).hexdigest()
            cmd = [str(CLEAN[target]), *[str(cand) if a == '@@' else a for a in ARGS[target]]]
            try:
                pr = subprocess.run(cmd, cwd=td, env=ld_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
                if pr.returncode < 0:
                    repro_shas.add(sha)
                    fp = ccs.fingerprint(CLEAN[target], cand, ARGS[target], td, ld_env)
                    if fp and fp.get('signature_sha256'):
                        stacks.add(fp['signature_sha256'])
            except subprocess.TimeoutExpired:
                pass
    rec['queue_inputs'] = len(inputs)
    rec['clean_map_items'] = len(edges)
    rec['raw_saved_crashes'] = len(crashes)
    rec['reproduced_crash_inputs'] = len(repro_shas)
    rec['application_stack_clusters'] = len(stacks)
    return rec

def main():
    jobs = []
    cpu_base = 32
    for target in ('mp3gain', 'pdftotext'):
        for fuzzer in ('MOPT', 'AFLFast'):
            for variant, kind, cfg_tag in CONFIGS:
                jobs.append((target, fuzzer, variant, kind, cfg_tag, cpu_base))
                cpu_base += 1
    assert cpu_base == 56, f"Expected 24 jobs on 32..55, got end {cpu_base}"
    print(f"LAUNCHING {len(jobs)} 6h sensitivity jobs on physical CPUs 32..55", flush=True)
    with ThreadPoolExecutor(max_workers=24) as pool:
        recs = list(pool.map(run_one, jobs))
    print("FUZZING DONE; starting postprocess...", flush=True)
    with ThreadPoolExecutor(max_workers=24) as pool:
        recs = list(pool.map(postprocess_one, recs))
    ori_map = {(r['target'], r['fuzzer']): r for r in recs if r['variant'] == 'ori'}
    for r in recs:
        o = ori_map[(r['target'], r['fuzzer'])]
        r['clean_map_red_pct'] = round((1.0 - r['clean_map_items'] / o['clean_map_items']) * 100.0, 2) if o['clean_map_items'] else None
        r['repro_crash_red_pct'] = round((1.0 - r['reproduced_crash_inputs'] / o['reproduced_crash_inputs']) * 100.0, 2) if o['reproduced_crash_inputs'] else None
        r['stack_red_pct'] = round((1.0 - r['application_stack_clusters'] / o['application_stack_clusters']) * 100.0, 2) if o['application_stack_clusters'] else None
    (ANALYSIS / 'sensitivity_summary.json').write_text(json.dumps(recs, indent=2))
    fields = ['target', 'fuzzer', 'variant', 'execs_done', 'clean_map_items', 'clean_map_red_pct',
              'raw_saved_crashes', 'reproduced_crash_inputs', 'repro_crash_red_pct',
              'application_stack_clusters', 'stack_red_pct']
    with (ANALYSIS / 'sensitivity_summary.csv').open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
        w.writeheader()
        w.writerows(recs)
    print("ALL SENSITIVITY ANALYSIS DONE!", flush=True)

if __name__ == '__main__':
    main()
