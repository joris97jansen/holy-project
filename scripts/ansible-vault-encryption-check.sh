#!/usr/bin/env bash
# Encrypted deployment files also belong outside the public checkout.
set -euo pipefail

for path in "$@"; do
  if [[ -e "$path" || -L "$path" ]]; then
    echo 'Keep private deployment material outside Git.' >&2
    exit 1
  fi
done
