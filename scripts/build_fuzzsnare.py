"""Build FuzzSnare-protected binaries of the four targets.

Toolchain = SLIME llvm_mode afl-clang-fast (LLVM 12, full LTO), i.e. the same
compiler that produced the baseline binaries in comparison/build/<target>/ori.
The FuzzSnare pass is linked into the combined plugin at build/aflpath/
(afl-llvm-pass.so = AFL coverage pass + fuzzsnare_pass.cc) and selected through AFL_PATH.

Usage: python3 build_fuzzsnare.py <variant> <target> [<target> ...]
  variant: full | wo_score | wo_gate | wo_stage | wo_tricrab
Output:   comparison/fuzzsnare/build/<target>/<variant>/{llvm_mode,llvm_mode_crash}
"""
import json
import os
import subprocess
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path('${FUZZBENCH_ROOT:-/path/to/fuzzbench}')
BASE = Path('${HOME}/antifuzz_work')
SLIME = ROOT / 'src/SLIME-main/SLIME'
FB = ROOT / 'comparison/fuzzsnare'
OUT = FB / 'build'
VARIANTS = {'full': 0, 'wo_score': 1, 'wo_gate': 2, 'wo_stage': 3, 'wo_tricrab': 4}
CONFIG = {
    'mp3gain': (None, None, 'mp3gain'),
    'tiffsplit': ('tiff-4.0.10.tar.gz', 'tiff-4.0.10', 'tiff-4.0.10/tools/tiffsplit'),
    'pdftotext': ('poppler-0.26.5.tar.xz', 'poppler-0.26.5', 'poppler-0.26.5/utils/pdftotext'),
    'wav2swf': ('swftools-0.9.2.tar.gz', 'swftools-0.9.2', 'swftools-0.9.2/src/wav2swf'),
}


def commands_for(target):
    if target == 'mp3gain':
        return [['make', '-j8', 'CC=' + os.environ['CC'], 'CFLAGS=' + os.environ['CFLAGS']]]
    if target == 'wav2swf':
        return [['./configure'], ['make', '-j8', '-C', 'lib', 'librfxswf.a', 'libbase.a'],
                ['make', '-j8', '-C', 'src', 'wav2swf']]
    if target == 'pdftotext':
        options = ['--disable-shared', '--enable-static', '--disable-libopenjpeg',
                   '--disable-poppler-qt4', '--disable-poppler-qt5',
                   '--disable-cairo-output', '--disable-poppler-glib']
        return [['./configure', *options], ['make', '-j8', '-C', 'goo'],
                ['make', '-j8', '-C', 'fofi'], ['make', '-j8', '-C', 'splash'],
                ['make', '-j8', '-C', 'poppler', 'libpoppler.la'],
                ['make', '-j8', '-C', 'utils', 'pdftotext']]
    return [['./configure', '--disable-shared', '--enable-static'],
            ['make', '-j8', '-C', 'port'], ['make', '-j8', '-C', 'libtiff', 'libtiff.la'],
            ['make', '-j8', '-C', 'tools', 'tiffsplit']]


def build(variant, target):
    archive, dirname, relative = CONFIG[target]
    shared = OUT / target / variant
    if shared.exists():
        raise RuntimeError('Refusing to overwrite ' + str(shared))
    shared.mkdir(parents=True)
    records = []
    # llvm_mode_crash first: its coverage pass creates the shared edge-size file that the
    # runtime of both modes reads at start-up (AFL_LLVM_DOCUMENT_IDS), as in the other builds.
    for mode in ['llvm_mode_crash', 'llvm_mode']:
        build_dir = shared / mode
        build_dir.mkdir()
        if archive:
            subprocess.run(['tar', '-xf', str(BASE / archive), '-C', str(build_dir)], check=True)
            source = build_dir / dirname
        else:
            with zipfile.ZipFile(BASE / 'mp3gain.zip') as z:
                z.extractall(build_dir)
            source = build_dir
        # The FuzzSnare runtime is merged into build/aflpath/afl-llvm-rt.o, which the
        # compiler links after all user objects; only the pass option is needed here.
        # The linker accepts -fb-ablation exactly once, so it goes into the flags that the
        # build system uses at link time only (CFLAGS for mp3gain's Makefile, else LDFLAGS).
        flags = ''
        env = dict(os.environ,
                   PATH=str(ROOT / 'deps/usr/lib/llvm-12/bin') + ':' + os.environ['PATH'],
                   LD_LIBRARY_PATH=str(ROOT / 'deps/usr/lib/x86_64-linux-gnu'),
                   CPLUS_INCLUDE_PATH='/usr/include/c++/11:/usr/include/x86_64-linux-gnu/c++/11',
                   LIBRARY_PATH='/usr/lib/gcc/x86_64-linux-gnu/11',
                   AFL_PATH=str(FB / 'build/aflpath' / mode),
                   FB_ABLATION=str(VARIANTS[variant]),
                   AFL_LLVM_DOCUMENT_IDS=str(shared / 'edge-size.txt'),
                   CC=str(SLIME / mode / 'afl-clang-fast'),
                   CXX=str(SLIME / mode / 'afl-clang-fast++'),
                   CFLAGS='-O1 -g -fcommon -U_FORTIFY_SOURCE ' + flags,
                   CXXFLAGS='-O1 -g -fcommon -U_FORTIFY_SOURCE -std=gnu++11 ' + flags,
                   LDFLAGS='-L' + str(ROOT / 'deps/usr/lib/x86_64-linux-gnu') + ' ' + flags)
        if target == 'mp3gain':
            env['CFLAGS'] += ' -DHAVE_MEMCPY'
        if target == 'wav2swf':
            env['CPPFLAGS'] = ('-I' + str(ROOT / 'deps/usr/include') + ' -I' +
                               str(ROOT / 'deps/usr/include/lame'))
        os.environ.clear()
        os.environ.update(env)
        record = dict(target=target, variant=variant, mode=mode, source=str(source),
                      started_epoch=time.time())
        log_path = shared / (mode + '-build.log')
        with log_path.open('wb') as log:
            try:
                for command in commands_for(target):
                    log.write((repr(command) + '\n').encode())
                    log.flush()
                    subprocess.run(command, cwd=source, env=env, stdout=log,
                                   stderr=subprocess.STDOUT, check=True, timeout=5400)
                record['status'] = 'built'
            except Exception as error:
                record.update(status='failed', error=str(error))
        record['ended_epoch'] = time.time()
        record['binary'] = str(source / relative) if record['status'] == 'built' else None
        records.append(record)
        (shared / 'build_status.json').write_text(json.dumps(records, indent=2))
        print(json.dumps(record), flush=True)
    return records


if __name__ == '__main__':
    variant, targets = sys.argv[1], sys.argv[2:]
    assert variant in VARIANTS
    summary_path = OUT / 'build_summary.json'
    summary = json.loads(summary_path.read_text()) if summary_path.exists() else {}
    for name in targets:
        try:
            summary[name + '/' + variant] = build(variant, name)
        except Exception as error:
            summary[name + '/' + variant] = dict(status='failed', error=str(error))
            print(json.dumps(summary[name + '/' + variant]), flush=True)
        summary_path.write_text(json.dumps(summary, indent=2))
