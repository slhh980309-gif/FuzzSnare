#!/bin/bash
set -e
cd ./
bash src/build_components.sh > logs/rebuild-components.log 2>&1
for v in full wo_score wo_gate wo_stage wo_tricrab; do
  python3 build_fuzzsnare.py $v mp3gain tiffsplit pdftotext wav2swf > logs/rebuild-$v.log 2>&1 || echo "FAILED $v"
  echo "$(date +%H:%M:%S) done $v"
done
echo "$(date +%H:%M:%S) ALL DONE"
