import os, subprocess, zipfile
from pathlib import Path

R = Path('${FUZZBENCH_ROOT:-/path/to/fuzzbench}')
BASE = Path('${HOME}/antifuzz_work')
FB = R / 'comparison/fuzzsnare'
SENS = FB / 'sensitivity_20261216'
SLIME = R / 'src/SLIME-main/SLIME'

def build_one(target, tag, k_ratio):
    out_dir = SENS / 'build' / target / tag
    if out_dir.exists():
        subprocess.run(['rm', '-rf', str(out_dir)], check=True)
    out_dir.mkdir(parents=True)
    env = dict(os.environ,
               PATH=str(R / 'deps/usr/lib/llvm-12/bin') + ':' + os.environ['PATH'],
               LD_LIBRARY_PATH=str(R / 'deps/usr/lib/x86_64-linux-gnu'),
               CPLUS_INCLUDE_PATH='/usr/include/c++/11:/usr/include/x86_64-linux-gnu/c++/11',
               LIBRARY_PATH='/usr/lib/gcc/x86_64-linux-gnu/11',
               AFL_PATH=str(SENS / 'aflpath/llvm_mode'),
               FB_ABLATION='0',
               FB_K_RATIO=str(k_ratio),
               CC=str(SLIME / 'llvm_mode/afl-clang-fast'),
               CXX=str(SLIME / 'llvm_mode/afl-clang-fast++'),
               CFLAGS='-O1 -g -fcommon -U_FORTIFY_SOURCE',
               CXXFLAGS='-O1 -g -fcommon -U_FORTIFY_SOURCE -std=gnu++11',
               LDFLAGS='-L' + str(R / 'deps/usr/lib/x86_64-linux-gnu'))
    if target == 'mp3gain':
        with zipfile.ZipFile(BASE / 'mp3gain.zip') as z:
            z.extractall(out_dir)
        src = out_dir
        env['CFLAGS'] += ' -DHAVE_MEMCPY'
        cmds = [['taskset', '-c', '32-35', 'make', '-j4', 'CC=' + env['CC'], 'CFLAGS=' + env['CFLAGS']]]
        rel = 'mp3gain'
    else:
        subprocess.run(['tar', '-xf', str(BASE / 'poppler-0.26.5.tar.xz'), '-C', str(out_dir)], check=True)
        src = out_dir / 'poppler-0.26.5'
        opts = ['--disable-shared', '--enable-static', '--disable-libopenjpeg',
                '--disable-poppler-qt4', '--disable-poppler-qt5',
                '--disable-cairo-output', '--disable-poppler-glib']
        cmds = [
            ['taskset', '-c', '32-35', './configure', *opts],
            ['taskset', '-c', '32-35', 'make', '-j4', '-C', 'goo'],
            ['taskset', '-c', '32-35', 'make', '-j4', '-C', 'fofi'],
            ['taskset', '-c', '32-35', 'make', '-j4', '-C', 'splash'],
            ['taskset', '-c', '32-35', 'make', '-j4', '-C', 'poppler', 'libpoppler.la'],
            ['taskset', '-c', '32-35', 'make', '-j4', '-C', 'utils', 'pdftotext'],
        ]
        rel = 'poppler-0.26.5/utils/pdftotext'
    log_p = out_dir / 'build.log'
    with log_p.open('wb') as f:
        for c in cmds:
            f.write((repr(c) + '\n').encode())
            f.flush()
            subprocess.run(c, cwd=src, env=env, stdout=f, stderr=subprocess.STDOUT, check=True, timeout=1800)
    bin_p = out_dir / rel
    assert bin_p.is_file(), f"Missing {bin_p}"
    fb_lines = [l for l in log_p.read_text(errors='replace').splitlines() if 'FuzzSnare:' in l]
    print(target, tag, '->', bin_p, '| pass log:', fb_lines[-1] if fb_lines else 'NONE')

for t in ['mp3gain', 'pdftotext']:
    for tag, kr in [('k05', 0.05), ('k20', 0.20)]:
        build_one(t, tag, kr)
