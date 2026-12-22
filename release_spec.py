"""Exact package contract for the ARM64 platform-preview profile."""
import json
from pathlib import Path
import re
from proof_gate import COMPONENTS, validate, digest
from platform_profile import host, pins, check_binary

BINARIES = {name.replace("_", "-") + "-core" for name in COMPONENTS}
EXECUTABLE = BINARIES | {"VM Image Doctor.command", "Compare VM Copy.command", "build-native-only.sh"}
MANDATORY = EXECUTABLE | {
    "README.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "SECURITY.md", "CHANGELOG.md", "doctor.py", "native_runtime.py", "fat_health.py", "ext_health.py",
    "recovery_smoke.py", "audit_obligations.py", "qualification.py",
    "proof_gate.py", "proof-lock.json", "release_identity.py", "release-identity.json",
    "platform_profile.py", "compiler-pins.json", "install.py", "test_platform.py", "test_doctor.py", "assurance.py", "release_spec.py", "test_assurance.py",
    "evidence/compiler-provenance.txt", "evidence/native-proof-summary.txt",
    "evidence/regression.txt", "evidence/recovery-platform.json",
} | {f"{part}.anb" for part in COMPONENTS} | {
    f"evidence/{part}-{suffix}" for part in COMPONENTS
    for suffix in ("solver.json", "environment.json", "build.txt")
}
OPTIONAL = {
    "evidence/ext-clean.img.json", "evidence/ext-damaged.img.json",
    "evidence/ext-tool-provenance.txt", "evidence/real-argon.json",
    "evidence/real-arm64.json",
    "evidence/recovery-negative.txt", "evidence/regression-platform.txt",
}
MAX_FILE = 4 << 20
MAX_TOTAL = 24 << 20


def required_layout(rows):
    paths = {row["path"] for row in rows}
    if len(paths) != len(rows) or (MANDATORY - paths) or (paths - MANDATORY - OPTIONAL):
        raise ValueError(f"release layout mismatch: missing={sorted(MANDATORY-paths)}, "
                         f"unexpected={sorted(paths-MANDATORY-OPTIONAL)}")
    for row in rows:
        name, mode, size = row["path"], row["mode"], row["bytes"]
        if not 0 < size <= MAX_FILE or mode & 0o7022 or bool(mode & 0o100) != (name in EXECUTABLE):
            raise ValueError(f"invalid release permissions or size: {name}")


def build_evidence(root, by_path):
    lock = json.loads((root/"proof-lock.json").read_text())
    if lock.get("compiler_sha256") != pins(root)["compiler_sha256"] or set(lock["components"]) != set(COMPONENTS):
        raise ValueError("release compiler or native proof set mismatch")
    for stem in COMPONENTS:
        validate(stem, root, root/"evidence", lock)
    for name in BINARIES:
        check_binary((root/name).read_bytes())
    record = json.loads((root/"release-identity.json").read_text())
    native = {key: by_path[key]["sha256"] for key in BINARIES}
    if record != {"build_id": digest(json.dumps(native,sort_keys=True).encode()), "native_sha256": native, "platform":host()}:
        raise ValueError("release identity does not match native binaries")


def recovery_evidence(root, by_path):
    data = json.loads((root/"evidence/recovery-platform.json").read_text())
    if host()=="linux-x86_64":
        if data != {"status":"not_tested", "platform":"linux-x86_64", "reason":"guest recovery not qualified on this platform"}:
            raise ValueError("Linux recovery must be explicitly not tested until separately qualified")
        platform_log=(root/"evidence/regression-platform.txt").read_text()
        for expected in ("PASS exact host and native executable identity", "PASS actual Debian ext checker FILESYSTEM PASS checked_clean", "PASS actual Debian ext checker REJECT checker_failed"):
            if expected not in platform_log:
                raise ValueError("Linux-specific regression evidence missing")
        return
    stages = ("source_pin_matched","copy_verified","console_ready","challenge_sent",
              "post_challenge_guest_reply","original_unchanged")
    if (data["status"] != "passed" or data["boot_smoke_policy"] != "passed"
            or data["full_recovery_policy"] != "incomplete" or data["network"] != "disabled"
            or data["stages"] != dict.fromkeys(stages, True)
            or not re.fullmatch(r"Darwin [0-9]+(?:\.[0-9]+){1,3} arm64",data["guest_uname"])
            or data["source"]["sha256"] != "52c6f6b67cedbbdb855f596346e07787d203220f37aa6c99675d04825d8e41b2"
            or data["source"]["bytes"] != 1344274432 or data["copy"]["bytes"] != data["source"]["bytes"]
            or data["source"]["sha256"] != data["copy"]["sha256"]
            or data["application_recovery"] != "not_tested"
            or data["recovery_script"]["sha256"] != by_path["recovery_smoke.py"]["sha256"]
            or data["policy_core"]["sha256"] != by_path["assurance-policy-core"]["sha256"]):
        raise ValueError("missing or inconsistent ARM64 smoke-test receipt")


def validate_release(root, rows):
    required_layout(rows)
    by_path = {row["path"]:row for row in rows}
    build_evidence(root, by_path)
    recovery_evidence(root, by_path)
    regression = (root/"evidence/regression.txt").read_text()
    if ("PASS all 25 native assurance combinations" not in regression
            or "PASS native recovery stage gates" not in regression):
        raise ValueError("assurance regression evidence missing")
