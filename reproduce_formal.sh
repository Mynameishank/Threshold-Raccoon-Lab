#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "$HOME/thrc_formal_repro_XXXXXX")
mkdir -p "$work/analysis" "$work/backup/v8_final"
git clone https://github.com/masksign/ec24-thrc.git "$work/ec24-thrc"
git -C "$work/ec24-thrc" checkout 8ef114a100e35feec69ca1121f168eef1dba0aca
cp "$here/backup/v8_final/"*.c "$work/backup/v8_final/"
cp "$here/analysis/benchmark_formal.py" "$work/analysis/"
python3 "$work/analysis/benchmark_formal.py"
printf 'Reproduction directory: %s\n' "$work"
