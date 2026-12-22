#!/bin/bash
set -eu
here="$(cd -- "$(/usr/bin/dirname -- "$0")" && pwd -P)"
printf 'Anubis VM Image Doctor — read-only copy comparison\n'
IFS= read -r -p 'Original image (full path, no added quotes): ' original
IFS= read -r -p 'Copied image (full path, no added quotes): ' copy
if [[ -z "$original" || -z "$copy" ]]; then
  printf 'Both paths are required.\n' >&2
  exit 2
fi
code=0
/usr/bin/python3 "$here/doctor.py" "--compare-to=$original" -- "$copy" || code=$?
printf '\n'; read -r -p 'Press Return to close. ' _ || :
exit "$code"
