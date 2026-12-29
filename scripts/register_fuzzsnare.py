"""Register the FuzzSnare builds: 105-input consistency check for every variant and
target (normal single execution, gate inactive), then an entry in binaries.json."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


ROOT = Path('${FUZZBENCH_ROOT:-/path/to/fuzzbench}')
CAMP = ROOT / 'comparison/external-campaign-20261214'
FB = ROOT / 'comparison/fuzzsnare'
RELATIVE = {'mp3gain': 'mp3gain', 'tiffsplit': 'tiff-4.0.10/tools/tiffsplit',
            'pdftotext': 'poppler-0.26.5/utils/pdftotext', 'wav2swf': 'swftools-0.9.2/src/wav2swf'}
VARIANTS = ('full', 'wo_score', 'wo_gate', 'wo_stage', 'wo_tricrab')


def main(variants):
    registry_path = CAMP / 'binaries.json'
    registry = json.loads(registry_path.read_text())
    table = registry.setdefault('fuzzsnare', {})
    for variant in variants:
        for target, relative in RELATIVE.items():
            binary = FB / 'build' / target / variant / 'llvm_mode' / relative
            out = CAMP / 'consistency' / f'fuzzsnare-{variant}-{target}-105'
            report_path = out / 'report.json'
            if report_path.is_file():
                # A rebuilt binary must be re-validated; keep the earlier report.
                old = json.loads(report_path.read_text())
                if (old.get('binary_sha256') or {}).get('fuzzsnare') != digest(binary):
                    suffix = 2
                    while (out.parent / f'{out.name}-r{suffix}').exists():
                        suffix += 1
                    out = out.parent / f'{out.name}-r{suffix}'
                    report_path = out / 'report.json'
            if not report_path.is_file():
                subprocess.run(['taskset', '-c', '56-63', sys.executable,
                                str(CAMP / 'check_target_consistency.py'), '--target', target,
                                '--out', str(out), '--label', 'fuzzsnare=' + str(binary)],
                               check=True, stdout=subprocess.DEVNULL)
            report = json.loads(report_path.read_text())
            if report['status'] != 'passed' or report['matching_cases'] != report['cases']:
                raise SystemExit(f'consistency failed for {variant}/{target}')
            if (report.get('binary_sha256') or {}).get('fuzzsnare') != digest(binary):
                raise SystemExit(f'report does not describe the current binary: {variant}/{target}')
            table.setdefault(variant, {})[target] = dict(
                binaries=dict(ori=str(ROOT / 'comparison/build' / target / 'ori/llvm_mode' / relative),
                              fuzzsnare=str(binary)),
                report=str(report_path),
                support=[str(FB / 'config' / f'thresholds-{target}-auto.txt')])
            print('registered', variant, target, report['matching_cases'], '/', report['cases'])
    registry_path.write_text(json.dumps(registry, indent=1))


if __name__ == '__main__':
    main(sys.argv[1:] or list(VARIANTS))
