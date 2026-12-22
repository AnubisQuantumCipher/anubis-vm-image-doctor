#!/bin/bash
# Rebuild the whole package into a NEW directory, with native proofs required.
set -euo pipefail
umask 022
if (( $# != 3 )); then
  echo "Usage: $0 /absolute/path/to/anubis /absolute/path/to/rust-bin /absolute/path/to/new-output" >&2
  exit 2
fi
for arg in "$@"; do
  [[ "$arg" == /* ]] || { echo "All three paths must be absolute" >&2; exit 2; }
done
compiler="$1"
rustbin="$2"
out="$3"
src="$(cd -- "$(/usr/bin/dirname -- "$0")" && pwd -P)"
export PATH="$rustbin:/usr/bin:/bin:/usr/sbin:/sbin"
export ANUBIS_REQUIRE_NATIVE_PROOFS=1
unset DYLD_LIBRARY_PATH Z3 SMT_SOLVER
test -x "$compiler"
read -r host expected_compiler < <(cd "$src"; python3 -c 'from platform_profile import host,pins;print(host(),pins()["compiler_sha256"])')
expected_rust="$(cd "$src"; python3 -c 'from platform_profile import pins;print(pins()["rust_version"])')"
actual="$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$compiler")"
[[ "$actual" == "$expected_compiler" ]] || { echo "Compiler pin mismatch" >&2; exit 2; }
[[ "$("$rustbin/rustc" --version)" == "$expected_rust" ]] || { echo "Rust compiler pin mismatch" >&2; exit 2; }
if command -v z3 >/dev/null; then
  echo "Z3 is visible on the restricted build PATH; refusing" >&2
  exit 2
fi
mkdir -- "$out"
cd -- "$out"
mkdir evidence build-adapter
export ANUBIS_Z3_ONLY_LOG="$out/evidence/z3-only.jsonl"
for f in README.md LICENSE THIRD_PARTY_NOTICES.md SECURITY.md CHANGELOG.md STABILITY.md platform_profile.py compiler-pins.json install.py qcow2_header.py bundle.py utm_preflight.py test_bundle.py linux_recovery.py test_linux_recovery.py qcow_check.py test_qcow_check.py test_utm_boot.py normal_recovery.py test_normal_recovery.py uefi_recovery.py test_uefi_recovery.py secureboot_recovery.py test_secureboot_recovery.py secure_boot_control.c app_recovery.py sqlite_guest.py recovery_engine.py test_recovery_engine.py service_guest.py service_recovery.py service_fixture.py service_fixture.service test_service_recovery.py qualify_recovery.py test_qualification.py arm_recovery.py test_arm_recovery.py migration.py test_migration.py multidisk_recovery.py bounded_bundle.py test_multidisk_recovery.py test_stability.py test_platform_selection.py test_app_recovery.py bundle_diff.py test_review_fixes.py test_reporting.py test_platform.py build-native-only.sh "VM Image Doctor.command" "Compare VM Copy.command" doctor.py native_runtime.py fat_health.py ext_health.py recovery_smoke.py audit_obligations.py qualification.py test_doctor.py proof_gate.py proof-lock.json release_identity.py image_verdict.anb gpt_header.anb gpt_partitions.anb protective_mbr.anb assurance_policy.anb assurance.py release_spec.py test_assurance.py; do
  cp -- "$src/$f" .
  case "$f" in *.command|build-native-only.sh) chmod 755 "$f" ;; *) chmod 644 "$f" ;; esac
done
for f in README.md cargo deterministic_cargo.py test_adapter.py collect_rebuild.py replay.py Cargo.toml Cargo.lock vendor-inventory.json; do
  cp -- "$src/build-adapter/$f" "build-adapter/$f"
  if [[ "$f" == cargo ]]; then chmod 755 "build-adapter/$f"; else chmod 644 "build-adapter/$f"; fi
done
# Carry only the shared historical inputs needed by the regression suite.
# New platform evidence is collected by actual execution, never copied as a fresh run.
for f in real-image-validation.json real-image-build-reference.json normal-boot-smoke.json uefi-boot-smoke.json secure-boot-smoke.json sqlite-recovery-smoke.json doctor-v038.txt recovery_engine-v038.txt bundle-v041.txt linux_recovery-v041.txt historical-native-identities.json proof_gate-v041.txt compiler-pins-v041.json; do
  cp -- "$src/evidence/$f" evidence/
  chmod 644 "evidence/$f"
done
python3 - "$expected_compiler" <<'EOF'
import json,sys
from pathlib import Path
p=Path("proof-lock.json"); data=json.loads(p.read_text()); data["compiler_sha256"]=sys.argv[1]; p.write_text(json.dumps(data,indent=2)+"\n")
EOF
for spec in "image_verdict:image-verdict-core" "gpt_header:gpt-header-core" "gpt_partitions:gpt-partitions-core" "protective_mbr:protective-mbr-core" "assurance_policy:assurance-policy-core"; do
  stem="${spec%%:*}"
  executable="${spec#*:}"
  "$compiler" build --evidence "$stem.anb" -o "build-$stem" >"evidence/$stem-build.txt" 2>&1 ||
    { cat "evidence/$stem-build.txt" >&2; exit 1; }
  cp -p -- "build-$stem/anubis_out" "$executable"
  receipts=("build-$stem"/evidence-*)
  test "${#receipts[@]}" = 1
  cp -- "${receipts[0]}/solver.json" "evidence/$stem-solver.json"
  cp -- "${receipts[0]}/environment.json" "evidence/$stem-environment.json"
done
test ! -s "$ANUBIS_Z3_ONLY_LOG"
PYTHONDONTWRITEBYTECODE=1 python3 proof_gate.py . evidence > evidence/native-proof-summary.txt
printf "Fresh native build: checked restricted PATH had no Z3; native-only instrumentation reported no fallback.\n" >> evidence/native-proof-summary.txt
python3 release_identity.py
PYTHONDONTWRITEBYTECODE=1 python3 -O test_doctor.py > evidence/regression.txt 2>&1 ||
  { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_assurance.py >> evidence/regression.txt 2>&1 ||
  { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_reporting.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_bundle.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_linux_recovery.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_qcow_check.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_utm_boot.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_normal_recovery.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_uefi_recovery.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_secureboot_recovery.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_app_recovery.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_review_fixes.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_recovery_engine.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_platform_selection.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_service_recovery.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_qualification.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_arm_recovery.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_migration.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_multidisk_recovery.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -O test_stability.py >> evidence/regression.txt 2>&1 || { cat evidence/regression.txt >&2; exit 1; }
PYTHONDONTWRITEBYTECODE=1 python3 -B build-adapter/test_adapter.py >> evidence/regression-adapter.txt 2>&1 || { cat evidence/regression-adapter.txt >&2; exit 1; }
cat evidence/native-proof-summary.txt
printf 'Native build and regression suite passed. Output: %s\n' "$out"
