"""Gate calibration for FuzzSnare (reimplementation).

collect : normal sessions   = a corpus of legitimate seeds replayed through the fork
                             server (one long-lived process, 300 executions each)
           fuzzing sessions = fuzzers on the protected binary with FB_NOINTERFERE=1
                             (features logged, no interference applied), 300 s each
analyse : calibrate tau1..tau6 on a session-grouped calibration split using the rule of
          the paper (F_j > tau_j, vote A >= 4), evaluate on held-out sessions, write
          config/thresholds.txt and calib/calibration-report.{json,md}

Usage: python3 fs_calibrate.py collect | analyse
"""
import json
import os
import random
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path('${FUZZBENCH_ROOT:-/path/to/fuzzbench}')
FB = ROOT / 'comparison/fuzzsnare'
sys.path.insert(0, str(ROOT))
import run_comparison_pilot as pilot  # noqa: E402

CALIB = FB / 'calib'
NORMAL_SESSIONS = 20
FUZZ_SESSIONS = 2
FUZZ_SECONDS = 300
EXECUTIONS = 300
CORES = list(range(56, 64))
TARGETS = {
    'mp3gain': dict(seed='mp3', binary='mp3gain', args=['@@'], slime='mp3gain'),
    'tiffsplit': dict(seed='tiff', binary='tiff-4.0.10/tools/tiffsplit', args=['@@'],
                      slime='tiff-4.0.10/tools/tiffsplit'),
    'pdftotext': dict(seed='pdf', binary='poppler-0.26.5/utils/pdftotext',
                      args=['@@', 'result.txt'], slime='poppler-0.26.5/utils/pdftotext'),
    'wav2swf': dict(seed='wav16', binary='swftools-0.9.2/src/wav2swf', args=['@@'],
                    slime='swftools-0.9.2/src/wav2swf'),
}
SEED_DIRS = {
    'mp3': pilot.BASE / 'experiment/seeds-master/general_evaluation/mp3',
    'tiff': pilot.BASE / 'experiment/seeds-master/general_evaluation/tiff',
    'pdf': pilot.BASE / 'experiment/seeds-master/general_evaluation/pdf',
    'wav16': ROOT / 'comparison/seeds/wav16',
}
FEATURES = ['SD(Y)', 'Slope(Y)', 'Range(Y)', 'SD(Std)', 'Slope(Std)', 'Range(Std)']



def calib_config():
    cfg = CALIB / 'arm0.cfg'
    cfg.parent.mkdir(parents=True, exist_ok=True)
    if not cfg.exists():
        cfg.write_text('ARM_N = 0\nMIN_N = 20\n')
    return str(cfg)

def full_binary(target, mode='llvm_mode'):
    return FB / 'build' / target / 'full' / mode / TARGETS[target]['binary']


def run_normal(target, session, core):
    dump = CALIB / 'normal' / f'{target}-n{session}.txt'
    dump.parent.mkdir(parents=True, exist_ok=True)
    if dump.exists() and sum(1 for l in dump.open() if l.startswith('R')) == EXECUTIONS:
        return
    subprocess.run(['taskset', '-c', str(core), sys.executable, str(FB / 'fs_replay_session.py'),
                    '--binary', str(full_binary(target)), '--seeds', str(SEED_DIRS[TARGETS[target]['seed']]),
                    '--count', str(EXECUTIONS), '--dump', str(dump), '--seed', str(session), '--env', 'FB_NOINTERFERE=1', '--env', f'FB_CONFIG={calib_config()}',
                    '--', *TARGETS[target]['args']], check=True, stdout=subprocess.DEVNULL)


def run_fuzz(target, fuzzer, session, core):
    conf = TARGETS[target]
    shared = FB / 'build' / target / 'full'
    binary = full_binary(target)
    executable, extra = pilot.FUZZERS[fuzzer]
    folder = CALIB / 'fuzz' / f'{target}-{fuzzer}-f{session}'
    dump = folder.with_suffix('.txt')
    if (folder / 'fuzzer_stats').is_file() and dump.is_file():
        return
    subprocess.run(['rm', '-rf', str(folder)], check=True)
    seeds = folder / 'seeds'
    seeds.mkdir(parents=True)
    for name in sorted(p.name for p in SEED_DIRS[conf['seed']].iterdir()):
        shutil.copyfile(SEED_DIRS[conf['seed']] / name, seeds / name)  # AFL accepts regular files only and does not follow symlinks
    flags = list(extra)
    poppler = pilot.BASE / 'poppler-0.26.5-ori/poppler-0.26.5'
    env = {k: v for k, v in os.environ.items() if not k.startswith('AFL_') and not k.startswith('FB_')}
    env.update(AFL_SKIP_CPUFREQ='1', AFL_NO_AFFINITY='1', AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES='1',
               LD_LIBRARY_PATH=str(ROOT / 'deps/usr/lib/x86_64-linux-gnu') + ':' + str(poppler / 'poppler/.libs'),
               LD_PRELOAD=str(ROOT / 'comparison/fuzzification-port-scratch/libno_core_runtime.so'),
               FB_NOINTERFERE='1', FB_CONFIG=calib_config(), FB_DUMP=str(dump))
    if fuzzer == 'SLIME':
        flags += ['-H', str(binary) + '.bb', '-A', str(shared / 'llvm_mode_crash' / conf['slime'])]
        env['AFL_LLVM_DOCUMENT_IDS'] = str(shared / 'edge-size.txt')
    command = ['timeout', str(FUZZ_SECONDS), 'taskset', '-c', str(core), str(executable), *flags,
               '-m', 'none', '-t', '1000', '-i', str(seeds), '-o', str(folder), '--',
               str(binary), *conf['args']]
    subprocess.run(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def collect():
    jobs = []
    for target in TARGETS:
        for session in range(NORMAL_SESSIONS):
            jobs.append((run_normal, target, session))
        for fuzzer in sorted(pilot.FUZZERS):
            for session in range(FUZZ_SESSIONS):
                jobs.append((run_fuzz, target, fuzzer, session))
    random.Random(20261214).shuffle(jobs)
    pending = list(jobs)
    running = []
    while pending or running:
        while pending and len(running) < len(CORES):
            job = pending.pop()
            core = CORES[len(running)]
            running.append(subprocess.Popen([sys.executable, __file__, 'one',
                                             job[0].__name__.replace('run_', ''),
                                             *map(str, job[1:]), str(core)]))
        running = [p for p in running if p.poll() is None]
        time.sleep(3)


def load_steps(path):
    import math
    steps, r_lines = [], []
    for line in open(path):
        if line.startswith('U '):
            parts = line.split()
            steps.append((int(parts[1]), [float(x) for x in parts[2:8]]))
        elif line.startswith('R '):
            r_lines.append(line)
    if steps:
        return steps
    hy, hs = [0.0] * 300, [0.0] * 300
    n = 0
    for line in r_lines:
        _, _, y, s = line.split()
        slot = n % 300
        hy[slot] = float(y)
        hs[slot] = float(s)
        n += 1
        if n % 20 == 0 and n >= 20:
            m = min(n, 300)
            F = [0.0] * 6
            for half, h in enumerate((hy, hs)):
                mean = sum(h[:m]) / m
                var = sum((h[i] - mean) ** 2 for i in range(m))
                snum = sum((i - (m - 1) / 2.0) * (h[i] - mean) for i in range(m))
                sden = sum((i - (m - 1) / 2.0) ** 2 for i in range(m))
                mn, mx = min(h[:m]), max(h[:m])
                F[half * 3] = math.sqrt(var / m)
                F[half * 3 + 1] = snum / sden if sden > 0 else 0.0
                F[half * 3 + 2] = mx - mn
            steps.append((n, F))
    return steps


def percentile(values, q):
    values = sorted(values)
    if not values:
        return float('nan')
    position = (len(values) - 1) * q
    low = int(position)
    high = min(low + 1, len(values) - 1)
    return values[low] + (values[high] - values[low]) * (position - low)


def calibrate(normal, fuzz, direction='auto'):
    """Thresholds from calibration steps [(target, F[6])].

    direction='high' keeps the rule of the paper (a feature votes when it rises
    above tau); 'auto' lets the data decide on the side (a feature that falls under
    fuzzing votes when it drops below tau). tau = midpoint of a clean separation,
    otherwise the normal 1st/99th percentile (about 1 % false votes on normal steps)."""
    tau, entry = [], {}
    for j, name in enumerate(FEATURES):
        nv, fv = [f[j] for _, f in normal], [f[j] for _, f in fuzz]
        e = dict(normal_median=statistics.median(nv), fuzz_median=statistics.median(fv),
                 normal_p1=percentile(nv, 0.01), normal_p99=percentile(nv, 0.99),
                 fuzz_p5=percentile(fv, 0.05), fuzz_p95=percentile(fv, 0.95))
        e['direction'] = 'low' if direction == 'auto' and e['fuzz_median'] < e['normal_median'] \
            else 'high'
        if e['direction'] == 'high':
            e['tau'] = (e['normal_p99'] + e['fuzz_p5']) / 2 if e['fuzz_p5'] > e['normal_p99'] \
                else e['normal_p99']
            e['fuzz_steps_passing'] = sum(v > e['tau'] for v in fv) / len(fv)
        else:
            e['tau'] = (e['normal_p1'] + e['fuzz_p95']) / 2 if e['fuzz_p95'] < e['normal_p1'] \
                else e['normal_p1']
            e['fuzz_steps_passing'] = sum(v < e['tau'] for v in fv) / len(fv)
        entry[name] = e
        tau.append((e['direction'], e['tau']))
    return tau, entry


def votes(step, tau):
    total = 0
    for j, (direction, threshold) in enumerate(tau):
        if direction == 'high' and step[1][j] > threshold:
            total += 1
        if direction == 'low' and step[1][j] < threshold:
            total += 1
    return total


def confusion_of(items, tau_of):
    """Step-level and session-level confusion; tau_of(target) gives the thresholds."""
    counts = dict(normal_steps=0, normal_triggered=0, fuzz_steps=0, fuzz_detected=0,
                  normal_sessions=0, normal_sessions_triggered=0,
                  fuzz_sessions=0, fuzz_sessions_detected=0)
    for s in items:
        steps = [st for st in s['steps'] if st[0] >= 200]
        triggered = [votes(st, tau_of(s['target'])) >= 4 for st in steps]
        key = s['kind']
        counts[key + '_steps'] += len(steps)
        counts[key + ('_triggered' if key == 'normal' else '_detected')] += sum(triggered)
        counts[key + '_sessions'] += 1
        if any(triggered):
            counts[key + '_sessions_triggered' if key == 'normal' else key + '_sessions_detected'] += 1
    return counts


def config_lines(tau):
    lines = ['# FuzzSnare gate thresholds, calibrated by fs_calibrate.py (session-grouped split)',
             '# DIRj = high: the feature votes when it rises above TAUj; low: when it falls below TAUj']
    for j, name in enumerate(FEATURES):
        direction, threshold = tau[j]
        lines.append(f'TAU{j + 1} = {threshold if threshold is not None else 1e9}   # {name}')
        lines.append(f'DIR{j + 1} = {direction or "none"}')
    lines += ['ALPHA_US = 100', 'T1 = 3', 'T2 = 10', 'T1C = 1000', 'T2C = 5000', 'MIN_N = 20',
              'ARM_N = 20000', 'DMAX_US = 20000']
    return lines


def analyse(calibration_split=0.5):
    sessions = []
    for path in sorted((CALIB / 'normal').glob('*-n*.txt')):
        target = path.name.rsplit('-n', 1)[0]
        sessions.append(dict(kind='normal', target=target, id=path.stem, steps=load_steps(path)))
    for path in sorted((CALIB / 'fuzz').glob('*-f*.txt')):
        target, fuzzer = path.stem.rsplit('-f', 1)[0].split('-', 1)
        sessions.append(dict(kind='fuzz', target=target, fuzzer=fuzzer, id=path.stem, steps=load_steps(path)))
    rng = random.Random(1)
    calibration, evaluation = [], []
    for kind in ('normal', 'fuzz'):
        group = [s for s in sessions if s['kind'] == kind]
        rng.shuffle(group)
        half = len(group) // 2
        calibration += group[:half]
        evaluation += group[half:]

    def steps_of(items):
        return [(s['target'], step[1]) for s in items for step in s['steps'] if step[0] >= 200]

    normal = steps_of([s for s in calibration if s['kind'] == 'normal'])
    fuzz = steps_of([s for s in calibration if s['kind'] == 'fuzz'])
    targets = sorted({t for t, _ in normal + fuzz})
    pooled_tau, pooled_features = calibrate(normal, fuzz)
    per_target, per_target_features = {}, {}
    high_tau, high_features = {}, {}  # the one-sided rule of the paper
    for target in targets:
        per_target[target], per_target_features[target] = calibrate(
            [x for x in normal if x[0] == target], [x for x in fuzz if x[0] == target])
        high_tau[target], high_features[target] = calibrate(
            [x for x in normal if x[0] == target], [x for x in fuzz if x[0] == target], 'high')
    report = dict(sessions=dict(normal=sum(s['kind'] == 'normal' for s in sessions),
                                fuzz=sum(s['kind'] == 'fuzz' for s in sessions),
                                calibration=len(calibration), evaluation=len(evaluation)),
                  steps=dict(normal_calibration=len(normal), fuzz_calibration=len(fuzz)),
                  features_pooled=pooled_features, features_per_target=per_target_features,
                  features_per_target_high_rule=high_features,
                  confusion_high_rule={name: confusion_of(items, lambda t: high_tau[t])
                                       for name, items in (('calibration', calibration), ('evaluation', evaluation))},
                  confusion=dict(
                      pooled_thresholds={name: confusion_of(items, lambda t: pooled_tau)
                                         for name, items in (('calibration', calibration), ('evaluation', evaluation))},
                      per_target_thresholds={name: confusion_of(items, lambda t: per_target[t])
                                             for name, items in (('calibration', calibration), ('evaluation', evaluation))}),
                  confusion_per_target_evaluation={
                      t: confusion_of([s for s in evaluation if s['target'] == t], lambda _: per_target[t])
                      for t in targets},
                  vote_histogram={})
    for label, tau_of in (('pooled', lambda t: pooled_tau), ('per_target', lambda t: per_target[t])):
        for kind in ('normal', 'fuzz'):
            histogram = [0] * 7
            for s in evaluation:
                if s['kind'] != kind:
                    continue
                for st in s['steps']:
                    if st[0] >= 200:
                        histogram[votes(st, tau_of(s['target']))] += 1
            report['vote_histogram'][label + '_' + kind] = histogram

    config = FB / 'config'
    config.mkdir(exist_ok=True)
    (config / 'thresholds.txt').write_text('\n'.join(config_lines(pooled_tau)) + '\n')
    for target in targets:
        # thresholds-<target>-auto.txt lets the data choose the comparison side
        # (selected by the user on 2026-12-15: the runner reads this file);
        # thresholds-<target>.txt keeps the rule of the paper draft.
        (config / f'thresholds-{target}.txt').write_text('\n'.join(config_lines(high_tau[target])) + '\n')
        (config / f'thresholds-{target}-auto.txt').write_text('\n'.join(config_lines(per_target[target])) + '\n')
    CALIB.mkdir(exist_ok=True)
    (CALIB / 'calibration-report.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=1))


if __name__ == '__main__':
    mode = sys.argv[1]
    if mode == 'one':
        globals()['run_' + sys.argv[2]](*sys.argv[3:-1], int(sys.argv[-1]))
    elif mode == 'collect':
        collect()
    elif mode == 'analyse':
        analyse()
