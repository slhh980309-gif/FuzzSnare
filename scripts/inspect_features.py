"""Feature distributions per target: normal steps vs fuzz steps split into the
early phase (dry run / calibration, n <= EARLY) and the mutation phase."""
import statistics
import sys
from pathlib import Path

sys.path.insert(0, './')
import fs_calibrate as c  # noqa: E402

EARLY = 3000


def q(v, p):
    return c.percentile(v, p) if v else float('nan')


def show(label, v):
    print('    %-14s n=%-6d P5=%.4g P50=%.4g P95=%.4g P99=%.4g' % (label, len(v), q(v, .05), q(v, .5), q(v, .95), q(v, .99)))


for target in ['mp3gain', 'tiffsplit', 'pdftotext', 'wav2swf']:
    print('==', target)
    normal = [st for p in (c.CALIB / 'normal').glob(f'{target}-n*.txt') for st in c.load_steps(p) if st[0] >= 200]
    early, late = [], []
    for p in (c.CALIB / 'fuzz').glob(f'{target}-*-f*.txt'):
        for st in c.load_steps(p):
            if 200 <= st[0] <= EARLY:
                early.append(st)
            elif st[0] > EARLY:
                late.append(st)
    for j, name in enumerate(c.FEATURES):
        print('  ', name)
        show('normal', [s[1][j] for s in normal])
        show('fuzz early', [s[1][j] for s in early])
        show('fuzz late', [s[1][j] for s in late])
