#!/bin/bash
# Build the FuzzSnare compiler pass and runtime library (LLVM 12).
#
# Standalone mode (default): builds build/fuzzsnare_pass.so and build/fuzzsnare_rt.o.
# Optional AFL/SLIME integration mode: set FUZZBENCH_ROOT to merge the pass and
# runtime into per-mode AFL_PATH plugin directories.
set -euo pipefail

FS_HOME="${FUZZSNARE_HOME:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
CLANG="${CLANG:-clang-12}"
CLANGXX="${CLANGXX:-clang++-12}"
LLVM_CONFIG="${LLVM_CONFIG:-llvm-config-12}"

mkdir -p "$FS_HOME/build"

# 1. Build runtime object and static archive
"$CLANG" -O2 -g -fPIC -fno-math-errno -c "$FS_HOME/runtime/fuzzsnare_rt.c" \
    -o "$FS_HOME/build/fuzzsnare_rt.o" \
    -DFB_DEFAULT_CONFIG="\"$FS_HOME/config/thresholds.txt\""
ar rcs "$FS_HOME/build/libfuzzsnare_rt.a" "$FS_HOME/build/fuzzsnare_rt.o"

# 2. Build standalone LLVM 12 pass plugin
"$CLANGXX" -std=c++14 -O2 -shared -fPIC -fno-rtti -Wno-unused-command-line-argument \
    $("$LLVM_CONFIG" --cxxflags) "$FS_HOME/pass/fuzzsnare_pass.cc" \
    -o "$FS_HOME/build/fuzzsnare_pass.so" \
    -L$("$LLVM_CONFIG" --libdir) -lLLVM-12 -Wl,-rpath,$("$LLVM_CONFIG" --libdir)

echo "Built standalone FuzzSnare components:"
sha256sum "$FS_HOME/build/fuzzsnare_pass.so" "$FS_HOME/build/fuzzsnare_rt.o"

# 3. Optional: merge with AFL/SLIME llvm_mode plugins when FUZZBENCH_ROOT is provided
if [ -n "${FUZZBENCH_ROOT:-}" ]; then
  for mode in llvm_mode llvm_mode_crash; do
    LM="$FUZZBENCH_ROOT/src/SLIME-main/SLIME/$mode"
    [ -d "$LM" ] || continue
    D="$FS_HOME/build/aflpath/$mode"
    mkdir -p "$D"
    "$CLANGXX" -std=c++14 -O2 -shared -fPIC -Wl,-znodelete -fno-rtti -Wno-unused-command-line-argument \
        $("$LLVM_CONFIG" --cxxflags) "$LM/afl-llvm-pass.so.cc" "$FS_HOME/pass/fuzzsnare_pass.cc" \
        -o "$D/afl-llvm-pass.so" \
        -L$("$LLVM_CONFIG" --libdir) -lLLVM-12 -Wl,-rpath,$("$LLVM_CONFIG" --libdir)
    ld -r "$LM/afl-llvm-rt.o" "$FS_HOME/build/fuzzsnare_rt.o" -o "$D/afl-llvm-rt.o"
    ld -r "$LM/afl-llvm-rt-64.o" "$FS_HOME/build/fuzzsnare_rt.o" -o "$D/afl-llvm-rt-64.o"
    sha256sum "$D/afl-llvm-pass.so" "$D/afl-llvm-rt.o"
  done
fi
