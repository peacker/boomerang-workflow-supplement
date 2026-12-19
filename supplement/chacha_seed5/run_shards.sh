#!/usr/bin/env bash
set -euo pipefail
scope="$1"
base_seed="$2"
workers="$3"
mkdir -p "counts/$scope"
cc -O3 -march=native -std=c11 -Wall -Wextra -Werror count.c -o count
export scope base_seed
seq 0 63 | xargs -P "$workers" -I '{}' bash -c '
  target="counts/$scope/$(printf %03d "$1").json"
  if [[ ! -s "$target" ]]; then
    ./count 1073741824 "$((base_seed + $1))" "$scope" > "$target.tmp"
    mv "$target.tmp" "$target"
  fi
' _ '{}'
