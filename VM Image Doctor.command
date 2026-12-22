#!/bin/bash
set -eu
here="$(cd -- "$(/usr/bin/dirname -- "$0")" && pwd -P)"
if [[ $# -gt 0 ]]; then exec /usr/bin/python3 "$here/doctor.py" "$@"; fi
printf 'Anubis VM Image Doctor — read-only\n'
read -r -p 'Enter the full path to a raw VM image (no added quotes): ' target
code=0
/usr/bin/python3 "$here/doctor.py" -- "$target" || code=$?
printf '\n'; read -r -p 'Press Return to close. ' _ || :
exit "$code"
