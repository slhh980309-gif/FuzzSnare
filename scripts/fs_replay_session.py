"""Replay a corpus through the fork server of an AFL-instrumented binary.

This emulates a normal batch-processing session: one long-lived fork-server process
executes many legitimate inputs (the fuzzing session does the same with mutated
inputs), so the per-execution records of FuzzSnare accumulate in one session.

Protocol (AFL 2.5x): the target reads commands on fd 198 and writes on fd 199.
  start-up: target writes 4 bytes; each run: write 4 bytes (0) to 198,
  read 4-byte child pid from 199, read 4-byte wait status from 199.

Usage: fs_replay_session.py --binary B --seeds DIR --count N --dump FILE [--args ...]
"""
import argparse
import os
import random
import subprocess
import sys
import time
from pathlib import Path

CTL_READ, CTL_WRITE = 198, 199  # target-side: reads on 198, writes on 199
LIBRARY = '${FUZZBENCH_ROOT:-/path/to/fuzzbench}/comparison/fuzzification-port-scratch/libno_core_runtime.so'


def read_exact(fd, n):
    data = b''
    while len(data) < n:
        chunk = os.read(fd, n - len(data))
        if not chunk:
            raise EOFError('fork server closed the pipe')
        data += chunk
    return data


def session(binary, seeds, count, dump, args, seed, extra_env):
    work = Path(dump).parent / ('replay-' + Path(dump).stem)
    work.mkdir(parents=True, exist_ok=True)
    infile = work / 'input'
    # os.pipe() returns (read end, write end).
    from_fuzzer, to_target = os.pipe()   # fuzzer writes to_target -> target reads 198
    from_target, to_fuzzer = os.pipe()   # target writes to_fuzzer -> fuzzer reads 199
    env = {k: v for k, v in os.environ.items() if not k.startswith('AFL_') and not k.startswith('FB_')}
    env.update(LD_PRELOAD=LIBRARY, FB_DUMP=dump)
    env.update(extra_env)
    cmd = [str(binary), *[a.replace('@@', str(infile)) for a in args]]
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=env, close_fds=False,
                            preexec_fn=lambda: (os.dup2(from_fuzzer, CTL_READ),
                                                os.dup2(to_fuzzer, CTL_WRITE)))
    os.close(from_fuzzer)  # child-side ends; the parent keeps to_target and from_target
    os.close(to_fuzzer)
    try:
        read_exact(from_target, 4)  # fork server ready
        order = list(range(len(seeds)))
        random.Random(seed).shuffle(order)
        statuses = []
        for i in range(count):
            infile.write_bytes(seeds[order[i % len(order)]])
            os.write(to_target, b'\0\0\0\0')
            read_exact(from_target, 4)  # child pid
            status = int.from_bytes(read_exact(from_target, 4), 'little')
            statuses.append(status)
        return statuses
    finally:
        try:
            os.close(to_target)
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        for fd in (from_fuzzer, to_fuzzer):
            try:
                os.close(fd)
            except OSError:
                pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', required=True)
    parser.add_argument('--seeds', required=True)
    parser.add_argument('--count', type=int, default=300)
    parser.add_argument('--dump', required=True)
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--env', action='append', default=[])
    parser.add_argument('args', nargs='*')
    options = parser.parse_args()
    seeds = [p.read_bytes() for p in sorted(Path(options.seeds).iterdir()) if p.is_file()]
    extra = dict(item.split('=', 1) for item in options.env)
    if Path(options.dump).exists():
        Path(options.dump).unlink()
    started = time.time()
    statuses = session(options.binary, seeds, options.count, options.dump, options.args,
                       options.seed, extra)
    crashes = sum(1 for s in statuses if s & 0x7f)
    print('executions', len(statuses), 'signalled', crashes, 'seconds', round(time.time() - started, 2))


if __name__ == '__main__':
    sys.exit(main())
