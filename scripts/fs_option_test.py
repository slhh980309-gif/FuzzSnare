"""Short ori-vs-FuzzSnare comparison on free cores (no interference flags, real config).

usage: python3 fs_option_test.py <seconds> <fuzzer> <target> <config-or-'ori'> [<fuzzer> <target> <config> ...]
Each job writes comparison/fuzzsnare/option-test/<name>/ (fuzzer_stats, plot_data) and prints one line.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, './')
import fs_calibrate as c  # noqa: E402

OUT = c.FB / 'option-test'


def job(fuzzer, target, config, seconds, core):
    conf = c.TARGETS[target]
    tag = config if config == 'ori' else Path(config).stem.replace('thresholds-' + target, 'fb') or 'fb'
    folder = OUT / f'{target}-{fuzzer}-{tag}'
    if folder.exists():
        subprocess.run(['rm', '-rf', str(folder)], check=True)
    seeds = folder / 'seeds'
    seeds.mkdir(parents=True)
    for name in sorted(p.name for p in c.SEED_DIRS[conf['seed']].iterdir()):
        shutil.copyfile(c.SEED_DIRS[conf['seed']] / name, seeds / name)
    binary = c.full_binary(target) if config != 'ori' else \
        c.ROOT / 'comparison/build' / target / 'ori/llvm_mode' / conf['slime']
    executable, extra = c.pilot.FUZZERS[fuzzer]
    env = {k: v for k, v in os.environ.items() if not k.startswith('AFL_') and not k.startswith('FB_')}
    env.update(AFL_SKIP_CPUFREQ='1', AFL_NO_AFFINITY='1', AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES='1',
               LD_LIBRARY_PATH=str(c.ROOT / 'deps/usr/lib/x86_64-linux-gnu') + ':' +
               str(c.pilot.BASE / 'poppler-0.26.5-ori/poppler-0.26.5/poppler/.libs'),
               LD_PRELOAD=str(c.ROOT / 'comparison/fuzzification-port-scratch/libno_core_runtime.so'))
    flags = list(extra)
    if fuzzer == 'SLIME':
        shared = c.ROOT / 'comparison/build' / target / 'ori' if config == 'ori' \
            else c.FB / 'build' / target / 'full'
        flags += ['-H', str(binary) + '.bb', '-A', str(shared / 'llvm_mode_crash' / conf['slime'])]
        env['AFL_LLVM_DOCUMENT_IDS'] = str(shared / 'edge-size.txt')
    if config != 'ori':
        env['FB_CONFIG'] = config
        env['FB_DUMP'] = str(folder / 'dump.txt')
    command = ['timeout', str(seconds), 'taskset', '-c', str(core), str(executable), *flags,
               '-m', 'none', '-t', '1000', '-i', str(seeds), '-o', str(folder), '--',
               str(binary), *conf['args']]
    with open(folder / 'fuzzer.log', 'wb') as log:
        subprocess.run(command, env=env, stdout=log, stderr=subprocess.STDOUT)
    stats = folder / 'fuzzer_stats'
    if not stats.is_file():
        tail = (folder / 'fuzzer.log').read_text(errors='replace').strip().splitlines()[-3:]
        print(f'{target:9s} {fuzzer:8s} {tag:22s} NO STATS; log tail: {tail}', flush=True)
        return
    values = dict(line.split(':', 1) for line in stats.read_text().splitlines() if ':' in line)
    dump = folder / 'dump.txt'
    stages = ''
    if dump.is_file():
        rows = [l.split() for l in dump.read_text().splitlines() if l.startswith('U ')]
        if rows:
            on = sum(1 for r in rows if r[9] == '1')
            s3 = sum(1 for r in rows if r[10] == '3')
            stages = f' updates={len(rows)} gate_on={on} stage3={s3}'
    print(f"{target:9s} {fuzzer:8s} {tag:22s} edges={values.get('edges_found', '?').strip():>6s} "
          f"execs={values.get('execs_done', '?').strip():>8s} exec/s={values.get('execs_per_sec', '?').strip():>7s} "
          f"crashes={values.get('saved_crashes', '?').strip():>3s} hangs={values.get('saved_hangs', '?').strip():>3s}"
          f"{stages}", flush=True)


if __name__ == '__main__':
    if sys.argv[1] == '--child':  # one job: --child <seconds> <fuzzer> <target> <config> <core>
        job(sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[2]), int(sys.argv[6]))
        sys.exit(0)
    seconds = int(sys.argv[1])
    triples = sys.argv[2:]
    OUT.mkdir(exist_ok=True)
    procs = []
    for index in range(0, len(triples), 3):
        procs.append(subprocess.Popen([sys.executable, __file__, '--child', str(seconds), *triples[index:index + 3],
                                       str(56 + index // 3)]))
    for p in procs:
        p.wait()
