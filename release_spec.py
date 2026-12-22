"""Exact package contract for the ARM64 platform-preview profile."""
import json
from pathlib import Path
import re
from proof_gate import COMPONENTS, validate, digest
from platform_profile import host, pins, check_binary

BINARIES = {name.replace("_", "-") + "-core" for name in COMPONENTS}
EXECUTABLE = BINARIES | {"VM Image Doctor.command", "Compare VM Copy.command", "build-native-only.sh", "build-adapter/cargo"}
MANDATORY = EXECUTABLE | {
    "build-adapter/README.md", "build-adapter/deterministic_cargo.py", "build-adapter/test_adapter.py",
    "build-adapter/collect_rebuild.py", "build-adapter/Cargo.toml", "build-adapter/Cargo.lock", "build-adapter/vendor-inventory.json",
    "evidence/native-rebuild-validation.json", "evidence/native-proof-objects.zip",
    "build-adapter/replay.py", "evidence/independent-proof-replay.json", "evidence/independent-proof-replay-records.json", "evidence/independent-model-review.json",
    "evidence/historical-native-identities.json", "evidence/proof_gate-v041.txt", "evidence/compiler-pins-v041.json",
    "README.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "SECURITY.md", "CHANGELOG.md", "doctor.py", "native_runtime.py", "fat_health.py", "ext_health.py",
    "recovery_smoke.py", "audit_obligations.py", "qualification.py",
    "proof_gate.py", "proof-lock.json", "release_identity.py", "release-identity.json",
    "platform_profile.py", "compiler-pins.json", "install.py", "qcow2_header.py", "bundle.py", "utm_preflight.py", "test_bundle.py", "linux_recovery.py", "test_linux_recovery.py", "qcow_check.py", "test_qcow_check.py", "test_utm_boot.py", "normal_recovery.py", "test_normal_recovery.py", "uefi_recovery.py", "test_uefi_recovery.py", "secureboot_recovery.py", "test_secureboot_recovery.py", "app_recovery.py", "sqlite_guest.py", "test_app_recovery.py", "bundle_diff.py", "test_review_fixes.py", "secure_boot_control.c", "test_reporting.py", "test_platform.py", "test_doctor.py", "assurance.py", "release_spec.py", "test_assurance.py",
    "recovery_engine.py", "test_recovery_engine.py", "test_platform_selection.py", "evidence/recovery-engine-validation.json", "evidence/linux-arm64-qualification.json",
    "arm_recovery.py", "test_arm_recovery.py", "evidence/arm64-guest-recovery.json",
    "migration.py", "test_migration.py", "multidisk_recovery.py", "test_multidisk_recovery.py", "bounded_bundle.py", "test_stability.py", "STABILITY.md",
    "evidence/doctor-v041.txt", "evidence/recovery_engine-v041.txt", "evidence/bundle-v041.txt", "evidence/linux_recovery-v041.txt",
    "evidence/migration-validation.json", "evidence/multidisk-recovery-validation.json", "evidence/utm-config-validation.json",
    "evidence/doctor-v040.txt", "evidence/recovery_engine-v040.txt", "evidence/qualify_recovery-v040.txt",
    "qualify_recovery.py", "test_qualification.py", "evidence/unified-recovery-qualification.json",
    "evidence/doctor-v039.txt", "evidence/recovery_engine-v039.txt",
    "service_guest.py", "service_recovery.py", "service_fixture.py", "service_fixture.service", "test_service_recovery.py",
    "evidence/service-recovery-smoke.json", "evidence/doctor-v038.txt", "evidence/recovery_engine-v038.txt", "evidence/install-v038.txt", "evidence/test_platform_selection-v038.txt",
    "evidence/normal_recovery-v036.txt", "evidence/uefi_recovery-v036.txt",
    "evidence/secureboot_recovery-v036.txt", "evidence/app_recovery-v036.txt",
    "evidence/compiler-provenance.txt", "evidence/native-proof-summary.txt",
    "evidence/regression.txt", "evidence/regression-adapter.txt", "evidence/bundle-validation.json", "evidence/linux-recovery-smoke.json", "evidence/qcow-check-validation.json", "evidence/normal-boot-smoke.json", "evidence/uefi-boot-smoke.json", "evidence/secure-boot-smoke.json", "evidence/sqlite-recovery-smoke.json", "evidence/recovery-platform.json", "evidence/real-image-validation.json", "evidence/real-image-build-reference.json", "evidence/puredarwin-historical-runner.txt",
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


def historical_identities(root):
    identities=json.loads((root/"evidence/historical-native-identities.json").read_text())
    expected={"macos-arm64":"10e65fe3a67190d3e60a636a1b97e8ec9e0815866ca8e709e8ac39bae1a97d25",
              "linux-x86_64":"ee99815fa5ab5d7b4c63840c9151745bb0a15a9d112e6e018bdf788c6b70d09d",
              "linux-arm64":"f4aa91f2a0a90cec62232a2e30e62eb1a9f0f1ee9bf80a3fb806c34c3f66d553"}
    if set(identities)!=set(expected):
        raise ValueError("historical native platform set differs")
    for name,build in expected.items():
        record=identities[name];native=record["native_sha256"]
        if (record.get("platform")!=name or set(native)!=BINARIES or record.get("build_id")!=build
                or digest(json.dumps(native,sort_keys=True).encode())!=build):
            raise ValueError("historical native identity mismatch")
    return identities

def recovery_evidence(root, by_path):
    data = json.loads((root/"evidence/recovery-platform.json").read_text())
    if host().startswith("linux-"):
        reason="PureDarwin guest recovery not qualified on this platform"
        if data != {"status":"not_tested", "platform":host(), "reason":reason}:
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
            or data["recovery_script"]["sha256"] not in (by_path["recovery_smoke.py"]["sha256"],by_path["evidence/puredarwin-historical-runner.txt"]["sha256"])
            or data["policy_core"]["sha256"] != historical_identities(root)["macos-arm64"]["native_sha256"]["assurance-policy-core"]):
        raise ValueError("missing or inconsistent ARM64 smoke-test receipt")


def validate_real_image_build(root,by_path,real):
    reference=json.loads((root/"evidence/real-image-build-reference.json").read_text())
    linux=reference["linux_native_identity"]
    native=linux["native_sha256"]
    if (linux.get("platform")!="linux-x86_64" or set(native)!=BINARIES
            or any(re.fullmatch(r"[0-9a-f]{64}",h) is None for h in native.values())
            or digest(json.dumps(native,sort_keys=True).encode())!=linux["build_id"]
            or reference["core_sources"]!={f"{c}.anb":by_path[f"{c}.anb"]["sha256"] for c in COMPONENTS}
            or linux!=historical_identities(root)["linux-x86_64"]):
        raise ValueError("historical Linux real-image native build reference mismatch")
    for collection in ("inspection_receipts","expanded_budget_receipts","v020_baseline_controls"):
        if any(r.get("build_id")!=linux["build_id"] for r in real[collection].values()):
            raise ValueError("historical real-image receipt build ID mismatch")

def validate_shared_recovery(root, by_path):
    record = json.loads((root/"evidence/recovery-engine-validation.json").read_text())
    source_names = ("recovery_engine.py", "linux_recovery.py", "normal_recovery.py",
                    "uefi_recovery.py", "secureboot_recovery.py", "app_recovery.py",
                    "sqlite_guest.py", "assurance.py", "qcow_check.py", "bundle.py",
                    "native_runtime.py", "release_identity.py", "doctor.py")
    linux = json.loads((root/"evidence/real-image-build-reference.json").read_text())["linux_native_identity"]
    archived={"doctor.py":"evidence/doctor-v038.txt","recovery_engine.py":"evidence/recovery_engine-v038.txt","bundle.py":"evidence/bundle-v041.txt","linux_recovery.py":"evidence/linux_recovery-v041.txt"}
    if (record.get("sources") != {n:by_path[archived.get(n,n)]["sha256"] for n in source_names}
            or record.get("native_policy_sha256") != linux["native_sha256"]["assurance-policy-core"]
            or record.get("tested_platform") != "Debian 13 x86-64"):
        raise ValueError("shared recovery execution provenance mismatch")
    runs = record["runs"]
    expected = {"bios":("normal_boot_smoke_policy", "passed", 0),
                "uefi":("uefi_boot_smoke_policy", "passed", 0),
                "secure":("secure_boot_smoke_policy", "passed", 0),
                "sqlite-positive":("sqlite_recovery_smoke_policy", "passed", 0),
                "sqlite-negative":("sqlite_recovery_smoke_policy", "failed", 3)}
    if set(runs) != set(expected) or set(record["exit_codes"]) != set(expected):
        raise ValueError("shared recovery profile evidence missing")
    for name, (policy, status, exit_code) in expected.items():
        r = runs[name]
        if (record["exit_codes"][name] != exit_code or r.get(policy) != status
                or r.get("network") != "disabled" or r.get("guest_exit_code") != 0
                or r.get("full_recovery_policy") != "incomplete"
                or any(r.get(k) != "passed" for k in ("guest_boot", "python_known_answer",
                       "selected_guest_files", "original_unchanged"))):
            raise ValueError("shared recovery guest evidence mismatch: "+name)
        if name != "bios" and any(r.get(k) != "passed" for k in ("guest_firmware", "firmware_inputs_unchanged")):
            raise ValueError("shared recovery firmware evidence mismatch: "+name)
        if name not in ("bios", "uefi") and r.get("guest_secure_boot") != "passed":
            raise ValueError("shared recovery Secure Boot evidence mismatch: "+name)
        if name.startswith("sqlite") and r.get("sqlite_application_recovery") != status:
            raise ValueError("shared recovery SQLite result mismatch: "+name)
    historical = {
        "bios": json.loads((root/"evidence/normal-boot-smoke.json").read_text()),
        "uefi": json.loads((root/"evidence/uefi-boot-smoke.json").read_text()),
        "secure": json.loads((root/"evidence/secure-boot-smoke.json").read_text()),
    }
    sqlite_history = json.loads((root/"evidence/sqlite-recovery-smoke.json").read_text())
    historical.update({"sqlite-positive":sqlite_history["positive"],
                       "sqlite-negative":sqlite_history["negative"]})
    for name, r in runs.items():
        previous = historical[name]
        for key in ("scope", "source_sha256", "guest_manifest_sha256",
                    "ovmf_code_sha256", "ovmf_vars_sha256", "sqlite_manifest_sha256"):
            if r.get(key) != previous.get(key):
                raise ValueError("shared recovery fixture pin mismatch: "+name)
        if not re.fullmatch(r"[0-9a-f]{64}",r.get("console_sha256","")):
            raise ValueError("shared recovery console fingerprint missing: "+name)
    if (runs["sqlite-positive"]["source_sha256"] != runs["sqlite-negative"]["source_sha256"]
            or runs["sqlite-positive"]["sqlite_manifest_sha256"] == runs["sqlite-negative"]["sqlite_manifest_sha256"]):
        raise ValueError("shared recovery SQLite positive/negative controls not distinct")


def validate_arm64_qualification(root, by_path):
    data = json.loads((root/"evidence/linux-arm64-qualification.json").read_text())
    pins_all = json.loads((root/"evidence/compiler-pins-v041.json").read_text())
    identity = data["native_identity"]
    sources = ("platform_profile.py", "install.py", "test_platform.py", "test_platform_selection.py",
               "doctor.py", "native_runtime.py", "release_identity.py", "compiler-pins.json",
               "proof_gate.py", "test_doctor.py")
    expected_compiler = pins_all["linux-arm64"]
    archived={"doctor.py":"evidence/doctor-v038.txt","install.py":"evidence/install-v038.txt","test_platform_selection.py":"evidence/test_platform_selection-v038.txt","proof_gate.py":"evidence/proof_gate-v041.txt","compiler-pins.json":"evidence/compiler-pins-v041.json"}
    if (data.get("platform") != "linux-arm64" or data.get("machine") != "aarch64"
            or data.get("distribution") != "Debian GNU/Linux 13 (trixie)"
            or data.get("compiler") != expected_compiler
            or data.get("sources") != {n:by_path[archived.get(n,n)]["sha256"] for n in sources}
            or identity.get("platform") != "linux-arm64"
            or set(identity["native_sha256"]) != BINARIES
            or any(not re.fullmatch(r"[0-9a-f]{64}",v) for v in identity["native_sha256"].values())
            or identity["build_id"] != digest(json.dumps(identity["native_sha256"],sort_keys=True).encode())
            or data.get("native_obligations") != 135 or data.get("z3") != "unavailable"
            or data.get("native_execution") is not True
            or data.get("wrong_platform_refused_before_payload") is not True
            or data.get("regression_passes") != 300
            or data.get("guest_recovery") != "not_tested"
            or data.get("publisher_sha512") != "01c43b2d68fdf077706b2bb8fff92a47937314d2f862cecfd1d7eab9cba7fe40d58c2bcc80cbe04bb77c2d0876b6448cc5ba23384ea2749af40c1b632c1ef094"
            or data.get("image_sha256") != "9a712e9b7dd21f8346583fa1fbf45ddfaecd9d97524b3b1c26db3e9bd876d138"
            or data.get("source_unchanged") is not True):
        raise ValueError("missing or inconsistent native ARM64 qualification")
    if identity!=historical_identities(root)["linux-arm64"]:
        raise ValueError("ARM64 historical qualification identity does not match reference")
    for name in ("inspection", "copy_match", "copy_mismatch"):
        r = data[name]
        if r.get("build_id") != identity["build_id"] or r.get("original_disposal_authorized") is not False:
            raise ValueError("ARM64 receipt build identity mismatch: "+name)
    good = data["inspection"]
    match = data["copy_match"]
    bad = data["copy_mismatch"]
    if (good["verdict"] != "STRUCTURAL PASS" or good["checks"]["copy_identity"] != "matched"
            or good["sha256"] != data["image_sha256"]
            or good["checks"]["filesystem_health"] != "both_requested_checks_clean"
            or good["checks"]["gpt"] != "consistent"
            or match["verdict"] != "STRUCTURAL PASS" or match["checks"]["copy_identity"] != "matched"
            or bad["verdict"] != "REJECT" or bad["checks"]["copy_identity"] != "mismatch"
            or bad["comparison"]["first_different_byte"] != 0
            or any(x["checks"]["boot"] != "not_tested" or x["checks"]["restore"] != "not_tested" for x in (good,match,bad))
            or data["exit_codes"] != {"inspection":0,"copy_match":0,"copy_mismatch":3}):
        raise ValueError("missing or inconsistent ARM64 public-image inspection controls")


def validate_service_recovery(root,by_path):
    record=json.loads((root/"evidence/service-recovery-smoke.json").read_text())
    sources=("doctor.py","recovery_engine.py","service_recovery.py","service_guest.py",
             "service_fixture.py","service_fixture.service","normal_recovery.py",
             "uefi_recovery.py","secureboot_recovery.py","linux_recovery.py",
             "assurance.py","native_runtime.py","bundle.py","qcow_check.py")
    linux=json.loads((root/"evidence/real-image-build-reference.json").read_text())["linux_native_identity"]
    archived={"doctor.py":"evidence/doctor-v039.txt","recovery_engine.py":"evidence/recovery_engine-v039.txt","bundle.py":"evidence/bundle-v041.txt","linux_recovery.py":"evidence/linux_recovery-v041.txt"}
    if (record.get("sources")!={n:by_path[archived.get(n,n)]["sha256"] for n in sources}
            or record.get("native_policy_sha256")!=linux["native_sha256"]["assurance-policy-core"]
            or record.get("tested_platform")!="Debian 13 x86-64"
            or record.get("source_unchanged") is not True
            or record.get("fixture_filesystem_health")!="both_requested_checks_clean"
            or record.get("exit_codes")!={"positive":0,"negative":3}):
        raise ValueError("service recovery provenance or fixture evidence mismatch")
    pos,neg=record["positive"],record["negative"]
    for r,status in ((pos,"passed"),(neg,"failed")):
        if (r.get("scope")!="linux_x86_64_service_recovery_smoke" or r.get("service_recovery_smoke_policy")!=status
                or r.get("service_application_recovery")!=status or r.get("service_endpoint_count")!=2
                or r.get("network")!="disabled" or r.get("guest_exit_code")!=0
                or r.get("full_recovery_policy")!="incomplete" or r.get("selected_guest_file_count")!=5
                or any(r.get(k)!="passed" for k in ("guest_boot","python_known_answer","selected_guest_files",
                   "guest_secure_boot","guest_firmware","original_unchanged","firmware_inputs_unchanged"))):
            raise ValueError("service recovery guest evidence mismatch")
    if (pos.get("source_sha256")!=neg.get("source_sha256")
            or pos.get("guest_manifest_sha256")!=neg.get("guest_manifest_sha256")
            or pos.get("service_manifest_sha256")==neg.get("service_manifest_sha256")
            or pos.get("source_sha256")!=record.get("source_sha256")):
        raise ValueError("service recovery positive and negative fixture mismatch")
    health=record["fixture_inspection"]
    if (health.get("build_id")!=linux["build_id"] or health.get("sha256")!=record["source_sha256"]
            or health.get("verdict")!="STRUCTURAL PASS" or health["checks"]["copy_identity"]!="matched"
            or health["checks"]["filesystem_health"]!="both_requested_checks_clean"
            or health.get("original_disposal_authorized") is not False):
        raise ValueError("service fixture inspection receipt mismatch")
    manifests=record["manifests"]
    positive_manifest=manifests["positive"]
    negative_manifest=manifests["negative"]
    expected_negative=json.loads(json.dumps(positive_manifest))
    expected_negative["checks"][1]["sha256"]="0"*64
    if (len(positive_manifest["checks"])!=2 or negative_manifest!=expected_negative
            or positive_manifest["checks"][1]["sha256"]=="0"*64):
        raise ValueError("service negative control must differ only in the expected ledger digest")
    for name,r in (("positive",pos),("negative",neg)):
        if digest((json.dumps(manifests[name],sort_keys=True)+"\n").encode())!=r["service_manifest_sha256"]:
            raise ValueError("service manifest fingerprint mismatch")
    guest=record["guest_manifest"]
    if digest((json.dumps(guest,sort_keys=True)+"\n").encode())!=pos["guest_manifest_sha256"]:
        raise ValueError("service guest manifest fingerprint mismatch")
    files={r["path"]:r["sha256"] for r in guest["files"]}
    if (files.get("/usr/local/lib/image-doctor-service-fixture.py")!=by_path["service_fixture.py"]["sha256"]
            or files.get("/etc/systemd/system/image-doctor-demo.service")!=by_path["service_fixture.service"]["sha256"]
            or files.get("/var/lib/image-doctor-demo.sqlite")!=record.get("database_sha256")):
        raise ValueError("service fixture pins missing or substituted")


def validate_unified_qualification(root,by_path):
    r=json.loads((root/"evidence/unified-recovery-qualification.json").read_text())
    service=json.loads((root/"evidence/service-recovery-smoke.json").read_text())
    linux=json.loads((root/"evidence/real-image-build-reference.json").read_text())["linux_native_identity"]
    sources=("qualify_recovery.py","doctor.py","recovery_engine.py","service_recovery.py",
             "service_guest.py","assurance.py","native_runtime.py","ext_health.py","fat_health.py",
             "platform_profile.py","linux_recovery.py","bundle.py","qcow_check.py","release_identity.py")
    archived={"doctor.py":"evidence/doctor-v040.txt","recovery_engine.py":"evidence/recovery_engine-v040.txt","bundle.py":"evidence/bundle-v041.txt","linux_recovery.py":"evidence/linux_recovery-v041.txt","qualify_recovery.py":"evidence/qualify_recovery-v040.txt"}
    if (r.get("sources")!={n:by_path[archived.get(n,n)]["sha256"] for n in sources}
            or r.get("native_policy_sha256")!=linux["native_sha256"]["assurance-policy-core"]
            or r.get("tested_platform")!="Debian 13 x86-64"
            or r.get("source_unchanged") is not True
            or r.get("exit_codes")!={"positive":0,"negative":3,"wrong-source":3,"blocked-checker":2}):
        raise ValueError("unified qualification provenance or exit codes mismatch")
    runs=r["runs"]
    expected={"positive":("passed","recovery_verified",True),
              "negative":("failed","guest_booted",True),
              "wrong-source":("failed","identified",False),
              "blocked-checker":("incomplete","identity_verified",False)}
    if set(runs)!=set(expected):
        raise ValueError("unified qualification controls missing")
    for name,(status,stage,launched) in expected.items():
        receipt=runs[name]
        if (receipt.get("scope")!="selected_linux_x86_64_service_recovery_qualification"
                or receipt.get("selected_recovery_policy")!=status or receipt.get("last_verified_stage")!=stage
                or receipt.get("guest_launch_attempted") is not launched
                or receipt.get("original_disposal_authorized") is not False
                or receipt.get("full_recovery_policy")!="incomplete" or receipt.get("network")!="disabled"
                or receipt.get("source_unchanged")!="passed" or receipt.get("build_id")!=linux["build_id"]
                or receipt.get("observed_sha256")!=service["source_sha256"]):
            raise ValueError("unified qualification outcome mismatch: "+name)
    pos,neg,wrong,blocked=(runs[k] for k in ("positive","negative","wrong-source","blocked-checker"))
    keys=("identified","structure_checked","identity_verified","filesystem_checked","restore_prepared",
          "guest_booted","applications_verified","original_unchanged")
    if pos["observations"]!=dict.fromkeys(keys,"passed"):
        raise ValueError("unified qualification stage chain not complete")
    for key,receipt in (("positive",pos),("negative",neg)):
        inspection=receipt["inspection"]
        guest=receipt["guest"]
        if (inspection["verdict"]!="STRUCTURAL PASS" or inspection["sha256"]!=service["source_sha256"]
                or inspection["checks"]["filesystem_health"]!="both_requested_checks_clean"
                or receipt["inspection_exit_code"]!=0
                or guest.get("disposable_copy_verified")!="passed" or guest.get("guest_exit_code")!=0
                or guest.get("service_application_recovery")!=("passed" if key=="positive" else "failed")
                or guest.get("service_manifest_sha256")!=service[key]["service_manifest_sha256"]
                or guest.get("guest_manifest_sha256")!=service[key]["guest_manifest_sha256"]
                or guest.get("source_sha256")!=service["source_sha256"]):
            raise ValueError("unified qualification nested stage evidence mismatch")
    if (wrong["expected_sha256"]==wrong["observed_sha256"] or wrong["inspection"] is not None
            or wrong["guest"] is not None or wrong["observations"]["identity_verified"]!="failed"
            or blocked["guest"] is not None or blocked["inspection"]["checks"]["ext_check"]!="not_checked_tool"):
        raise ValueError("unified fail-before-boot controls mismatch")


def validate_arm64_guest_recovery(root,by_path):
    r=json.loads((root/"evidence/arm64-guest-recovery.json").read_text())
    arm=json.loads((root/"evidence/linux-arm64-qualification.json").read_text())
    sources=("arm_recovery.py","qualify_recovery.py","doctor.py","recovery_engine.py","service_recovery.py",
             "service_guest.py","service_fixture.py","service_fixture.service","assurance.py","native_runtime.py",
             "ext_health.py","fat_health.py","platform_profile.py","linux_recovery.py","bundle.py","qcow_check.py")
    archived={"doctor.py":"evidence/doctor-v041.txt","recovery_engine.py":"evidence/recovery_engine-v041.txt","bundle.py":"evidence/bundle-v041.txt","linux_recovery.py":"evidence/linux_recovery-v041.txt"}
    if (r.get("sources")!={n:by_path[archived.get(n,n)]["sha256"] for n in sources}
            or r.get("native_policy_sha256")!=arm["native_identity"]["native_sha256"]["assurance-policy-core"]
            or r.get("native_build_id")!=arm["native_identity"]["build_id"]
            or r.get("tested_platform")!="Debian 13 ARM64 Linux"
            or r.get("public_base_sha256")!=arm["image_sha256"]
            or r.get("source_unchanged") is not True
            or r.get("exit_codes")!={"positive":0,"negative":3,"wrong-source":3}):
        raise ValueError("ARM64 guest recovery provenance mismatch")
    replay=r["x86_regression_replay"]
    x86=json.loads((root/"evidence/real-image-build-reference.json").read_text())["linux_native_identity"]
    prior=json.loads((root/"evidence/unified-recovery-qualification.json").read_text())["runs"]["positive"]
    if (replay.get("build_id")!=x86["build_id"] or replay.get("selected_recovery_policy")!="passed"
            or replay.get("last_verified_stage")!="recovery_verified" or replay.get("source_unchanged")!="passed"
            or replay.get("observed_sha256")!=prior["observed_sha256"]
            or replay.get("guest_manifest_sha256")!=prior["guest_manifest_sha256"]
            or replay.get("service_manifest_sha256")!=prior["service_manifest_sha256"]
            or replay.get("original_disposal_authorized") is not False
            or replay.get("guest",{}).get("guest_secure_boot")!="passed"
            or replay.get("guest",{}).get("service_application_recovery")!="passed"):
        raise ValueError("current shared engine x86 recovery replay missing or invalid")
    runs=r["runs"]
    expected={"positive":("passed","recovery_verified",True),"negative":("failed","guest_booted",True),
              "wrong-source":("failed","identified",False)}
    if set(runs)!=set(expected):
        raise ValueError("ARM64 guest recovery control missing")
    for name,(status,stage,launched) in expected.items():
        run=runs[name]
        if (run.get("scope")!="selected_linux_arm64_service_recovery_qualification"
                or run.get("selected_recovery_policy")!=status or run.get("last_verified_stage")!=stage
                or run.get("guest_launch_attempted") is not launched or run.get("source_unchanged")!="passed"
                or run.get("observed_sha256")!=r["source_sha256"] or run.get("build_id")!=r["native_build_id"]
                or run.get("full_recovery_policy")!="incomplete" or run.get("original_disposal_authorized") is not False):
            raise ValueError("ARM64 unified recovery result mismatch: "+name)
    keys=("identified","structure_checked","identity_verified","filesystem_checked","restore_prepared",
          "guest_booted","applications_verified","original_unchanged")
    if runs["positive"]["observations"]!=dict.fromkeys(keys,"passed") or runs["negative"]["observations"]["applications_verified"]!="failed":
        raise ValueError("ARM64 unified native stage chain mismatch")
    expected_negative=json.loads(json.dumps(r["manifests"]["positive"]))
    expected_negative["checks"][1]["sha256"]="0"*64
    if r["manifests"]["negative"]!=expected_negative:
        raise ValueError("ARM64 negative service expectation differs beyond the ledger digest")
    for name in ("positive","negative"):
        run=runs[name]; guest=run["guest"]; inspection=run["inspection"]
        if (inspection["checks"]["filesystem_health"]!="both_requested_checks_clean"
                or inspection["sha256"]!=r["source_sha256"] or inspection["verdict"]!="STRUCTURAL PASS"
                or guest.get("scope")!="linux_arm64_service_recovery_smoke"
                or guest.get("network")!="disabled" or guest.get("guest_exit_code")!=0
                or guest.get("aavmf_code_sha256")!=r["aavmf_code_sha256"]
                or guest.get("aavmf_vars_sha256")!=r["aavmf_vars_sha256"]
                or any(guest.get(k)!="passed" for k in ("guest_boot","guest_firmware","guest_secure_boot",
                     "python_known_answer","selected_guest_files","disposable_copy_verified","original_unchanged",
                     "firmware_inputs_unchanged"))
                or guest.get("service_application_recovery")!=("passed" if name=="positive" else "failed")):
            raise ValueError("ARM64 guest or filesystem observations mismatch: "+name)
        if guest.get("service_manifest_sha256")!=digest((json.dumps(r["manifests"][name],sort_keys=True)+"\n").encode()):
            raise ValueError("ARM64 service manifest hash mismatch")
    if (runs["wrong-source"]["guest"] is not None or runs["wrong-source"]["inspection"] is not None
            or runs["wrong-source"]["expected_sha256"]==runs["wrong-source"]["observed_sha256"]
            or runs["wrong-source"]["observations"]["identity_verified"]!="failed"):
        raise ValueError("ARM64 wrong-source control launched")
    gm=r["guest_manifest"]
    gm_hash=digest((json.dumps(gm,sort_keys=True)+"\n").encode())
    if any(runs[n]["guest"]["guest_manifest_sha256"]!=gm_hash for n in ("positive","negative")):
        raise ValueError("ARM64 guest manifest mismatch")
    files={m["path"]:m["sha256"] for m in gm["files"]}
    if (files.get("/usr/local/lib/image-doctor-service-fixture.py")!=by_path["service_fixture.py"]["sha256"]
            or files.get("/etc/systemd/system/image-doctor-demo.service")!=by_path["service_fixture.service"]["sha256"]
            or files.get("/var/lib/image-doctor-demo.sqlite")!=r["database_sha256"]):
        raise ValueError("ARM64 service fixture files mismatch")


def validate_migration_validation(root,by_path):
    r=json.loads((root/"evidence/migration-validation.json").read_text())
    sources=("migration.py","utm_preflight.py","bundle.py","bundle_diff.py","doctor.py")
    if r.get("sources")!={n:by_path[n]["sha256"] for n in sources}:
        raise ValueError("migration evidence source mismatch")
    runs=r["runs"]
    if (set(runs)!={"baseline","copied","shared","missing","corrupt"}
            or r.get("source_unchanged") is not True
            or r.get("exit_codes")!={"baseline":0,"copied":0,"shared":3,"missing":3,"corrupt":3}):
        raise ValueError("migration control missing or incorrect CLI outcome")
    if (runs["baseline"]["audit_policy"]!="passed" or runs["copied"]["migration_policy"]!="passed"
            or runs["shared"]["audit_policy"]!="failed" or not runs["shared"]["shared_physical_members"]
            or runs["missing"]["migration_policy"]!="failed" or not runs["missing"]["differences"]["missing"]["count"]
            or runs["corrupt"]["migration_policy"]!="failed" or not runs["corrupt"]["differences"]["changed"]["count"]
            or any(run.get("original_disposal_authorized") is not False for run in runs.values())):
        raise ValueError("migration control outcome mismatch")

def validate_utm_config_validation(root,by_path):
    r=json.loads((root/"evidence/utm-config-validation.json").read_text())
    sources=("utm_preflight.py","migration.py","bundle.py","bundle_diff.py","doctor.py")
    if r.get("sources")!={n:by_path[n]["sha256"] for n in sources}:
        raise ValueError("UTM public-config evidence source mismatch")
    records=r["records"]
    if set(records)!={"7841","6476","7545"}:
        raise ValueError("UTM real config control missing")
    for key,backend,policy in (("7841","QEMU","passed"),("6476","QEMU","incomplete"),("7545","Apple","passed")):
        row=records[key]
        if (row.get("url")!="https://github.com/utmapp/UTM/issues/"+key or row.get("configuration_version")!=4
                or row.get("backend")!=backend or row.get("observed_preflight_policy")!=policy
                or row.get("full_recovery_policy")!="incomplete" or row.get("original_disposal_authorized") is not False
                or not re.fullmatch(r"[0-9a-f]{64}",row.get("original_xml_sha256",""))
                or (policy=="passed" and (row.get("exact_copy")!="passed" or row.get("missing_required_resource")!="failed"))):
            raise ValueError("UTM real config acceptance evidence mismatch")

def validate_multidisk_validation(root,by_path):
    from bundle import canonical,HEX,unique
    from normal_recovery import validate_manifest,file_response
    from service_recovery import validate_service_manifest,service_response
    from secureboot_recovery import secure_response
    from arm_recovery import arm_responses
    from multidisk_recovery import mount_response
    from recovery_engine import command_line,SERVICE,ARM_SERVICE
    from types import SimpleNamespace
    import hashlib,base64
    r=json.loads((root/"evidence/multidisk-recovery-validation.json").read_text())
    sources=("doctor.py","recovery_engine.py","multidisk_recovery.py","qualify_recovery.py","bundle.py",
             "qcow_check.py","service_recovery.py","service_guest.py","arm_recovery.py","linux_recovery.py",
             "ext_health.py","fat_health.py","assurance.py","native_runtime.py","bounded_bundle.py","normal_recovery.py","uefi_recovery.py","secureboot_recovery.py","platform_profile.py","qcow2_header.py","app_recovery.py","sqlite_guest.py")
    if r.get("sources")!={n:by_path[n]["sha256"] for n in sources}:
        raise ValueError("two-disk runtime source mismatch")
    architectures=r["architectures"]
    if set(architectures)!={"x86_64","aarch64"}:
        raise ValueError("both two-disk architectures required")
    builds=json.loads((root/"evidence/native-rebuild-validation.json").read_text())["platforms"]
    x86=builds["linux-x86_64"]["native_identity"]
    arm=builds["linux-arm64"]["native_identity"]
    keys=("identified","structure_checked","identity_verified","filesystem_checked","restore_prepared",
          "guest_booted","applications_verified","original_unchanged")
    for arch,native in (("x86_64",x86),("aarch64",arm)):
        record=architectures[arch];runs=record["runs"];manifest=record["manifest"]
        pin=hashlib.sha256(canonical(manifest)).hexdigest()
        files={x["path"]:x for x in manifest["files"]}
        if (record["native_identity"]!=native or record.get("source_verified_after_controls") is not True
                or record.get("exit_codes")!={"positive":0,"wrong-data":3,"missing":3,"bad-pin":2}
                or set(runs)!={"positive","wrong-data","missing","bad-pin"}
                or set(files)!={"system.raw","data/base.raw","data/disk.qcow2","firmware/code.fd","firmware/vars.fd"}):
            raise ValueError("two-disk architecture provenance mismatch: "+arch)
        positive=runs["positive"];negative=runs["wrong-data"]
        def load_pinned(encoded,validator):
            if type(encoded) is not str or len(encoded)>90000:
                raise ValueError("oversize replay manifest")
            raw=base64.b64decode(encoded,validate=True)
            return hashlib.sha256(raw).hexdigest(),validator(json.loads(raw,object_pairs_hook=unique))
        guest_pin,guest_files=load_pinned(record["guest_manifest_b64"],validate_manifest)
        profiles={n:load_pinned(record["service_manifests_b64"][n],validate_service_manifest)
                  for n in ("positive","wrong-data")}
        expected_negative=json.loads(json.dumps(profiles["positive"][1]))
        expected_negative["checks"][1]["sha256"]="0"*64
        if (profiles["wrong-data"][1]!=expected_negative or
                not any(f["path"].startswith("/var/lib/image-doctor-data/") for f in guest_files)):
            raise ValueError("two-disk independent manifest replay differs")
        tool_pins=record["tool_pins"]
        if set(tool_pins)!={"qemu","seed_tool","qemu_img","fsck_fat","e2fsck"} or any(
                type(v) is not str or HEX.fullmatch(v) is None for v in tool_pins.values()):
            raise ValueError("two-disk tool identity missing")
        profile=SERVICE if arch=="x86_64" else ARM_SERVICE
        command=command_line(SimpleNamespace(qemu="<pinned-qemu>",firmware_dir="<trusted-firmware-dir>"),profile)
        command+=["-drive","file=data.raw,format=raw,if=none,id=data",
                  "-device","virtio-blk-pci,drive=data,serial=doctor-data"]
        command_pin=hashlib.sha256(json.dumps(command,separators=(",",":")).encode()).hexdigest()
        prefix="ovmf" if arch=="x86_64" else "aavmf"
        for name,run in (("positive",positive),("wrong-data",negative)):
            guest=run["guest"];protocol=run["guest_protocol"]
            nonce=protocol["nonce"];lines=protocol["lines"]
            if (type(nonce) is not str or not re.fullmatch("[0-9a-f]{48}",nonce)
                    or type(lines) is not list or not 1<=len(lines)<=16
                    or any(type(line) is not str or len(line)>256 or nonce not in line or not line.startswith("IMAGE-DOCTOR-") for line in lines)):
                raise ValueError("two-disk protocol replay shape invalid")
            console=("\n".join(lines)+"\n").encode()
            expected_service="passed" if name=="positive" else "failed"
            if (hashlib.sha256(console).hexdigest()!=protocol["sha256"] or
                    (arch=="x86_64" and (secure_response(console,nonce)!="passed" or file_response(console,nonce)!="passed" or service_response(console,nonce)!=expected_service))
                    or (arch=="aarch64" and arm_responses(console,nonce)["service"]!=expected_service)
                    or (name=="positive" and mount_response(console,nonce)!="passed")):
                raise ValueError("two-disk fresh protocol replay refuses receipt")
            if (run.get("tool_pins")!=tool_pins or run.get("filesystem_tools_unchanged")!="passed"
                    or run.get("guest_manifest_sha256")!=guest_pin or guest.get("guest_manifest_sha256")!=guest_pin
                    or run.get("service_manifest_sha256")!=profiles[name][0] or guest.get("service_manifest_sha256")!=profiles[name][0]
                    or guest.get("command_profile")!=command or guest.get("command_profile_sha256")!=command_pin
                    or guest.get(prefix+"_code_sha256")!=files["firmware/code.fd"]["sha256"]
                    or guest.get(prefix+"_vars_sha256")!=files["firmware/vars.fd"]["sha256"]
                    or guest.get("source_sha256")!=files["system.raw"]["sha256"]
                    or type(guest.get("console_sha256")) is not str or HEX.fullmatch(guest["console_sha256"]) is None):
                raise ValueError("two-disk replay input, command or observation binding mismatch")
            if (run.get("scope")!="selected_two_disk_linux_service_recovery"
                    or run.get("architecture")!=arch or run.get("build_id")!=native["build_id"]
                    or run.get("network")!="disabled" or run.get("manifest_sha256")!=pin
                    or run.get("data_logical_sha256")!=files["data/base.raw"]["sha256"]
                    or run.get("source_unchanged")!="passed" or run.get("staged_bundle_verified")!="passed"
                    or run.get("bundle_identity")!="matched" or not run.get("container_checks")
                    or any(c["status"]!="passed" for c in run["container_checks"])
                    or run["system_inspection"]["checks"]["filesystem_health"]!="both_requested_checks_clean"
                    or run["system_inspection"]["sha256"]!=files["system.raw"]["sha256"]
                    or run["data_inspection"]["verdict"]!="FILESYSTEM PASS"
                    or run["data_inspection"]["sha256"]!=run["data_logical_sha256"]
                    or any(guest.get(k)!="passed" for k in ("guest_secure_boot","guest_boot","guest_firmware",
                           "selected_guest_files","python_known_answer","original_unchanged","firmware_inputs_unchanged",
                           "disposable_copy_verified"))
                    or guest.get("guest_exit_code")!=0 or run.get("guest_launch_attempted") is not True
                    or run.get("full_recovery_policy")!="incomplete"
                    or run.get("original_disposal_authorized") is not False
                    or guest.get("service_application_recovery")!=("passed" if name=="positive" else "failed")):
                raise ValueError("two-disk boot provenance or check mismatch: "+arch+" "+name)
        if (positive.get("selected_recovery_policy")!="passed" or positive.get("last_verified_stage")!="recovery_verified"
                or positive.get("data_mount")!="passed" or positive.get("observations")!=dict.fromkeys(keys,"passed")
                or negative.get("selected_recovery_policy")!="failed" or negative.get("last_verified_stage")!="guest_booted"
                or negative["observations"]["applications_verified"]!="failed"
                or positive["guest"]["service_manifest_sha256"]==negative["guest"]["service_manifest_sha256"]
                or positive["guest_protocol"]["nonce"]==negative["guest_protocol"]["nonce"]
                or runs["missing"].get("bundle_identity")!="mismatch"
                or any(runs[k].get("guest_launch_attempted") is not False or runs[k].get("selected_recovery_policy")=="passed" for k in ("missing","bad-pin"))):
            raise ValueError("two-disk acceptance control mismatch: "+arch)

def validate_native_rebuild(root,by_path):
    import hashlib,zipfile
    from proof_gate import obligations
    r=json.loads((root/"evidence/native-rebuild-validation.json").read_text())
    platforms=r["platforms"];pins_all=json.loads((root/"compiler-pins.json").read_text())
    if set(platforms)!={"macos-arm64","linux-arm64","linux-x86_64"}:
        raise ValueError("native reproducibility requires all three platforms")
    adapter_sources=("build-adapter/cargo","build-adapter/deterministic_cargo.py","build-adapter/test_adapter.py",
                     "build-adapter/collect_rebuild.py","build-adapter/Cargo.toml","build-adapter/Cargo.lock",
                     "build-adapter/vendor-inventory.json")
    if r.get("adapter_sources")!={n:by_path[n]["sha256"] for n in adapter_sources}:
        raise ValueError("build adapter input identity mismatch")
    for name,record in platforms.items():
        pins_here=pins_all[name];identity=record["native_identity"]
        if (record["platform"]!=name or record["compiler_sha256"]!=pins_here["compiler_sha256"]
                or record["source_commit"]!=pins_here["source_commit"] or record["rust_version"]!=pins_here["rust_version"]
                or record.get("new_clean_builds")!=2 or record.get("distinct_paths") is not True
                or record.get("no_z3_fallback") is not True or record.get("native_obligations_per_build")!=135
                or set(record["components"])!=set(COMPONENTS)
                or record["vendor_inventory_sha256"]!=by_path["build-adapter/vendor-inventory.json"]["sha256"]
                or identity["platform"]!=name or set(identity["native_sha256"])!=BINARIES
                or digest(json.dumps(identity["native_sha256"],sort_keys=True).encode())!=identity["build_id"]):
            raise ValueError("native rebuild identity mismatch: "+name)
        total=0
        for stem,pair in record["components"].items():
            a,b=pair["first"],pair["second"];native=identity["native_sha256"][stem.replace("_","-")+"-core"]
            if (pair["source_sha256"]!=by_path[stem+".anb"]["sha256"]
                    or a["artifact_sha256"]!=b["artifact_sha256"] or a["artifact_sha256"]!=native
                    or a["lowered_rust_sha256"]!=b["lowered_rust_sha256"]
                    or a["formula_set_sha256"]!=b["formula_set_sha256"] or a["obligations"]!=b["obligations"]
                    or any(x["adapter"]["executable_sha256"]!=native
                        or x["adapter"]["lowered_rust_sha256"]!=x["lowered_rust_sha256"]
                        or x["adapter"]["adapter_sha256"]!=by_path["build-adapter/deterministic_cargo.py"]["sha256"]
                        or x["adapter"]["cargo_lock_sha256"]!=by_path["build-adapter/Cargo.lock"]["sha256"]
                        or x["adapter"]["manifest_sha256"]!=by_path["build-adapter/Cargo.toml"]["sha256"] for x in (a,b))):
                raise ValueError("native two-build evidence differs: "+name+" "+stem)
            total+=a["obligations"]
        if total!=135:
            raise ValueError("native fresh proof coverage differs")
    current=platforms[host()]
    if (current["native_identity"]!=json.loads((root/"release-identity.json").read_text())
            or current["proof_objects_sha256"]!=by_path["evidence/native-proof-objects.zip"]["sha256"]):
        raise ValueError("current deterministic native release identity mismatch")
    lock=json.loads((root/"proof-lock.json").read_text())
    with zipfile.ZipFile(root/"evidence/native-proof-objects.zip") as z:
        infos=z.infolist();names=[x.filename for x in infos]
        if (len(names)!=len(set(names)) or len(names)!=current["proof_objects_count"] or len(names)>1800
                or sum(x.file_size for x in infos)>32<<20 or any(not 0<x.file_size<=2<<20 for x in infos)):
            raise ValueError("native proof object archive inventory invalid")
        for info in infos:
            parts=info.filename.split("/")
            if (len(parts)<3 or parts[0] not in ("first","second") or parts[1] not in COMPONENTS
                    or any(x in ("",".","..") for x in parts) or info.is_dir()):
                raise ValueError("unsafe native proof object member")
            if not ("/".join(parts[2:]) in ("manifest.json","evidence.json","solver.json","environment.json","analysis/proofs.json")
                    or re.fullmatch(r"analysis/proofs/obligation_[0-9]+\.(cnf|drat|smt2|lrat)","/".join(parts[2:]))):
                raise ValueError("unexpected native proof object member")
        if z.testzip() is not None:
            raise ValueError("native proof object archive integrity failed")
        for stem,pair in current["components"].items():
            for side in ("first","second"):
                prefix=side+"/"+stem+"/"
                proof=pair[side]
                solver=z.read(prefix+"solver.json")
                manifest=z.read(prefix+"manifest.json")
                if (hashlib.sha256(solver).hexdigest()!=proof["solver_sha256"]
                        or hashlib.sha256(manifest).hexdigest()!=proof["compiler_manifest_sha256"]
                        or json.loads(manifest)["artifact_hash"]!=proof["artifact_sha256"]
                        or obligations(json.loads(solver))!=lock["components"][stem]["obligations"]):
                    raise ValueError("native proof archive replay mismatch")
                if side=="first" and proof["solver_sha256"]!=by_path["evidence/"+stem+"-solver.json"]["sha256"]:
                    raise ValueError("stored solver rows not from selected fresh build")
                proofs=json.loads(z.read(prefix+"analysis/proofs.json"))
                if len(proofs["obligations"])!=proof["obligations"]:
                    raise ValueError("native proof objects incomplete")
                for obj in proofs["obligations"]:
                    for k in ("cnf_dimacs","proof_drat"):
                        n=prefix+obj[k]
                        if n not in names:
                            raise ValueError("missing native proof object")

def validate_independent_replay(root,by_path):
    import hashlib,zipfile
    receipt=json.loads((root/"evidence/independent-proof-replay-records.json").read_text())
    rebuild=json.loads((root/"evidence/native-rebuild-validation.json").read_text())["platforms"]
    lock=json.loads((root/"proof-lock.json").read_text())
    if set(receipt)!=set(rebuild):
        raise ValueError("independent replay requires all three platforms")
    expected_controls={"valid_nonunit_refutation":(0,"s VERIFIED"),
        "explicit_empty_clause":(1,"s VERIFIED"),
        "invalid_empty_step_for_nonunit_formula":(1,"s NOT VERIFIED"),
        "false_refutation_of_satisfiable_formula":(1,"s NOT VERIFIED")}
    for name,r in receipt.items():
        checker=r["checker"]
        if (r["schema"]!=1 or r["platform"]!=name or r["status"]!="passed"
                or r["scope"]!="DIMACS CNF unsatisfiability, not source-to-CNF correctness"
                or r["archive_sha256"]!=rebuild[name]["proof_objects_sha256"]
                or r["replay_script_sha256"]!=by_path["build-adapter/replay.py"]["sha256"]
                or r["verified"]!=270 or r["proof_objects_equal_across_builds"] is not True
                or checker["commit"]!="2e3b2dc0ecf938addbd779d42877b6ed69d9a985"
                or checker["source_sha256"]!="d834b649f437e091597f5347f259b9f681087f89ca0844d0cee250a1a1a0c2ee"
                or checker["executable_sha256"]!="68c9571c78cc4e12bbae7120c7b34fb46dae25f94e1ec3961c5405ebea37a41e"
                or checker["options"]!=["-f"] or len(r["controls"])!=4
                or {c["control"]:(c["exit_code"],c["status"]) for c in r["controls"]}!=expected_controls
                or set(r["builds"])!={"first","second"}):
            raise ValueError("independent proof checker identity or controls mismatch: "+name)
        observed_methods={"drat_trim_forward":0,"explicit_empty_clause":0}
        for side,components in r["builds"].items():
            if set(components)!=set(COMPONENTS):
                raise ValueError("independent replay component set mismatch")
            for stem,component in components.items():
                records=component["verified_records"]
                if (component["artifact_sha256"]!=rebuild[name]["components"][stem][side]["artifact_sha256"]
                        or len(records)!=rebuild[name]["components"][stem][side]["obligations"]
                        or {v["formula_sha256"]:v["obligation"] for v in records}!=lock["components"][stem]["obligations"]
                        or {v["index"] for v in records}!=set(range(len(records)))):
                    raise ValueError("independent replay formula lock mismatch")
                for v in records:
                    observed_methods[v["method"]]+=1
                    if any(re.fullmatch("[0-9a-f]{64}",v[k]) is None for k in ("cnf_sha256","drat_sha256","formula_sha256")):
                        raise ValueError("independent replay object identity missing")
                if (components[stem]!=r["builds"]["first"][stem]
                        or records!=receipt["linux-x86_64"]["builds"]["first"][stem]["verified_records"]):
                    raise ValueError("independent replay differs across clean builds")
        if observed_methods!=r["methods"] or sum(observed_methods.values())!=270:
            raise ValueError("independent replay counts mismatch")
    aggregate=json.loads((root/"evidence/independent-proof-replay.json").read_text())
    review=json.loads((root/"evidence/independent-model-review.json").read_text())
    if (set(aggregate["platforms"])!=set(receipt) or aggregate["total_replays"]!=810
            or aggregate["method_counts"]!={"drat_trim_forward":810,"explicit_empty_clause":0}
            or aggregate["all_platform_builds_have_identical_smt_cnf_drat_hashes"] is not True
            or aggregate["replay_script_sha256"]!=by_path["build-adapter/replay.py"]["sha256"]
            or review["review_kind"]!="independent_model_qa" or review["external_human_audit"] is not False
            or review["targeted_rc_tests"]["final_suite_total"]!=81
            or review["formal_replay_reference"]["aggregate_sha256"]!=by_path["evidence/independent-proof-replay.json"]["sha256"]):
        raise ValueError("independent aggregate or model review differs")
    for name,r in receipt.items():
        a=aggregate["platforms"][name]
        if (r["proof_lock_sha256"]!=aggregate["proof_lock_sha256"]
                or a["proof_objects_sha256"]!=r["archive_sha256"]
                or a["replay_receipt_sha256"]!=digest((json.dumps(r,sort_keys=True,indent=2)+"\n").encode())
                or a["native_component_sha256"]!={k:v["artifact_sha256"] for k,v in r["builds"]["first"].items()}
                or review["formal_replay_reference"]["platform_receipt_sha256"][name]!=a["replay_receipt_sha256"]):
            raise ValueError("independent aggregate replay receipts differ")
    current=receipt[host()]
    # The replay host used its own lock for all platforms. Each current host
    # separately matches every formula above and its own compiler pin.
    if host()=="linux-x86_64" and current["proof_lock_sha256"]!=by_path["proof-lock.json"]["sha256"]:
        raise ValueError("independent replay host lock not current")
    with zipfile.ZipFile(root/"evidence/native-proof-objects.zip") as z:
        for side,components in current["builds"].items():
            for stem,component in components.items():
                prefix=side+"/"+stem+"/"
                proof=json.loads(z.read(prefix+"analysis/proofs.json"))["obligations"]
                for row in component["verified_records"]:
                    obj=proof[row["index"]]
                    if (row["obligation"]!=obj["obligation"]
                            or hashlib.sha256(z.read(prefix+obj["cnf_dimacs"])).hexdigest()!=row["cnf_sha256"]
                            or hashlib.sha256(z.read(prefix+obj["proof_drat"])).hexdigest()!=row["drat_sha256"]):
                        raise ValueError("independent replay object digest differs")

def validate_release(root, rows):
    required_layout(rows)
    by_path = {row["path"]:row for row in rows}
    build_evidence(root, by_path)
    validate_native_rebuild(root,by_path)
    validate_independent_replay(root,by_path)
    recovery_evidence(root, by_path)
    real=json.loads((root/"evidence/real-image-validation.json").read_text())
    validate_real_image_build(root,by_path,real)
    if (real["tested_platform"]!="Debian 13.7 x86-64" or real["originals_unchanged"] is not True
            or real["publisher_checksums_matched"] is not True
            or {name:row["verdict"] for name,row in real["inspection_receipts"].items()}!={"debian":"NEEDS REVIEW","alpine":"REJECT","alpine-normalized":"STRUCTURAL PASS","ubuntu":"NEEDS REVIEW","ubuntu-converted":"NEEDS REVIEW"}):
        raise ValueError("missing or inconsistent real-image validation receipt")
    expanded=real["expanded_budget_receipts"]
    if set(expanded)!={"debian","ubuntu-converted"} or any(row["verdict"]!="STRUCTURAL PASS" or row["checks"]["ext_check"]!="checked_clean" for row in expanded.values()):
        raise ValueError("expanded budget real-image test did not pass")
    bundle = json.loads((root/"evidence/bundle-validation.json").read_text())
    if bundle.get("source_unchanged") is not True or bundle.get("qemu_check_exit") != 0 or bundle.get("missing_backing_refused") is not True or bundle.get("verified_copy",{}).get("bundle_policy") != "passed" or bundle.get("verified_copy",{}).get("full_recovery_policy") != "incomplete":
        raise ValueError("missing or inconsistent public bundle evidence")
    smoke=json.loads((root/"evidence/linux-recovery-smoke.json").read_text())
    if (smoke.get("scope")!="linux_x86_64_direct_kernel_smoke"
            or smoke.get("runner_sha256")!=by_path["evidence/linux_recovery-v041.txt"]["sha256"]
            or smoke.get("direct_kernel_smoke_policy")!="passed"
            or smoke.get("guest_boot")!="passed" or smoke.get("python_known_answer")!="passed"
            or smoke.get("network")!="disabled" or smoke.get("original_unchanged")!="passed"
            or smoke.get("guest_exit_code")!=0 or smoke.get("full_recovery_policy")!="incomplete"
            or any(smoke.get(k)!="not_tested" for k in ("guest_bootloader","application_recovery","filesystem_health"))
            or (host()=="linux-x86_64" and smoke.get("native_policy_sha256")!=historical_identities(root)["linux-x86_64"]["native_sha256"]["assurance-policy-core"])):
        raise ValueError("missing or inconsistent direct-kernel smoke evidence")
    qcow=json.loads((root/"evidence/qcow-check-validation.json").read_text())
    if (qcow.get("checker_source_sha256")!=by_path["qcow_check.py"]["sha256"]
            or qcow.get("bundle_source_sha256")!=by_path["evidence/bundle-v041.txt"]["sha256"]
            or (host()=="linux-x86_64" and qcow.get("native_policy_sha256")!=historical_identities(root)["linux-x86_64"]["native_sha256"]["assurance-policy-core"])
            or qcow["clean"]["container_integrity"]!="passed" or len(qcow["clean"]["checks"])!=2
            or qcow["corrupt"]["container_integrity"]!="failed" or qcow["corrupt"]["manifest_identity"]!="matched"
            or qcow["missing"]["container_integrity"]!="incomplete" or qcow["missing"]["checks"]
            or any(qcow[k]["source_unchanged"]!="passed" or qcow[k]["staged_copy_unchanged"]!="passed" for k in ("clean","corrupt"))
            or any(qcow[k]["full_recovery_policy"]!="incomplete" for k in ("clean","corrupt","missing"))):
        raise ValueError("missing or inconsistent QCOW2 real validation evidence")
    normal=json.loads((root/"evidence/normal-boot-smoke.json").read_text())
    if (normal.get("runner_sha256")!=by_path["evidence/normal_recovery-v036.txt"]["sha256"]
            or normal.get("normal_boot_smoke_policy")!="passed"
            or normal.get("guest_boot")!="passed" or normal.get("python_known_answer")!="passed"
            or normal.get("selected_guest_files")!="passed" or normal.get("selected_guest_file_count")!=2
            or normal.get("network")!="disabled" or normal.get("original_unchanged")!="passed"
            or normal.get("guest_exit_code")!=0 or normal.get("full_recovery_policy")!="incomplete"
            or normal.get("arbitrary_application_recovery")!="not_tested"
            or normal.get("independent_offline_filesystem_checks")!="both_requested_checks_clean"
            or (host()=="linux-x86_64" and normal.get("native_policy_sha256")!=historical_identities(root)["linux-x86_64"]["native_sha256"]["assurance-policy-core"])):
        raise ValueError("missing or inconsistent normal boot recovery evidence")
    uefi=json.loads((root/"evidence/uefi-boot-smoke.json").read_text())
    if (uefi.get("runner_sha256")!=by_path["evidence/uefi_recovery-v036.txt"]["sha256"]
            or uefi.get("uefi_boot_smoke_policy")!="passed" or uefi.get("guest_firmware")!="passed"
            or uefi.get("guest_boot")!="passed" or uefi.get("python_known_answer")!="passed"
            or uefi.get("selected_guest_files")!="passed" or uefi.get("selected_guest_file_count")!=2
            or uefi.get("network")!="disabled" or uefi.get("original_unchanged")!="passed"
            or uefi.get("firmware_inputs_unchanged")!="passed" or uefi.get("guest_exit_code")!=0
            or uefi.get("full_recovery_policy")!="incomplete" or uefi.get("secure_boot")!="not_tested"
            or (host()=="linux-x86_64" and uefi.get("native_policy_sha256")!=historical_identities(root)["linux-x86_64"]["native_sha256"]["assurance-policy-core"])):
        raise ValueError("missing or inconsistent UEFI boot recovery evidence")
    secure=json.loads((root/"evidence/secure-boot-smoke.json").read_text())
    control=secure.get("unsigned_control",{})
    if (secure.get("runner_sha256")!=by_path["evidence/secureboot_recovery-v036.txt"]["sha256"]
            or secure.get("secure_boot_smoke_policy")!="passed" or secure.get("guest_secure_boot")!="passed"
            or secure.get("guest_firmware")!="passed" or secure.get("guest_boot")!="passed"
            or secure.get("python_known_answer")!="passed" or secure.get("selected_guest_files")!="passed"
            or secure.get("selected_guest_file_count")!=2 or secure.get("network")!="disabled"
            or secure.get("original_unchanged")!="passed" or secure.get("firmware_inputs_unchanged")!="passed"
            or secure.get("guest_exit_code")!=0 or secure.get("full_recovery_policy")!="incomplete"
            or control.get("source_sha256")!=by_path["secure_boot_control.c"]["sha256"]
            or control.get("unsigned_signature_table_absent") is not True
            or control.get("secure_off_executed") is not True or control.get("secure_off_exit_code")!=0
            or control.get("secure_on_explicit_denial") is not True or control.get("secure_on_executed") is not False
            or control.get("source_and_firmware_unchanged") is not True
            or (host()=="linux-x86_64" and secure.get("native_policy_sha256")!=historical_identities(root)["linux-x86_64"]["native_sha256"]["assurance-policy-core"])):
        raise ValueError("missing or inconsistent Secure Boot recovery/control evidence")
    app=json.loads((root/"evidence/sqlite-recovery-smoke.json").read_text())
    pos=app["positive"];neg=app["negative"]
    if (app.get("runner_sha256")!=by_path["evidence/app_recovery-v036.txt"]["sha256"]
            or app.get("sqlite_guest_sha256")!=by_path["sqlite_guest.py"]["sha256"]
            or pos.get("sqlite_recovery_smoke_policy")!="passed" or pos.get("sqlite_application_recovery")!="passed"
            or neg.get("sqlite_recovery_smoke_policy")!="failed" or neg.get("sqlite_application_recovery")!="failed"
            or pos.get("source_sha256")!=neg.get("source_sha256")
            or pos.get("sqlite_manifest_sha256")==neg.get("sqlite_manifest_sha256")
            or any(x.get("guest_secure_boot")!="passed" or x.get("selected_guest_files")!="passed"
                   or x.get("guest_exit_code")!=0 or x.get("original_unchanged")!="passed"
                   or x.get("firmware_inputs_unchanged")!="passed" or x.get("full_recovery_policy")!="incomplete" for x in (pos,neg))
            or app.get("fixture_filesystem_health")!="both_requested_checks_clean"
            or app.get("public_base_image_unchanged") is not True
            or (host()=="linux-x86_64" and app.get("native_policy_sha256")!=historical_identities(root)["linux-x86_64"]["native_sha256"]["assurance-policy-core"])):
        raise ValueError("missing or inconsistent SQLite application recovery evidence")
    validate_shared_recovery(root, by_path)
    validate_arm64_qualification(root, by_path)
    validate_service_recovery(root,by_path)
    validate_unified_qualification(root,by_path)
    validate_arm64_guest_recovery(root,by_path)
    validate_migration_validation(root,by_path)
    validate_utm_config_validation(root,by_path)
    validate_multidisk_validation(root,by_path)
    adapter_regression=(root/"evidence/regression-adapter.txt").read_text()
    if "Ran 16 tests" not in adapter_regression or not adapter_regression.rstrip().endswith("OK"):
        raise ValueError("adapter regression evidence missing")
    regression = (root/"evidence/regression.txt").read_text()
    if ("PASS all 25 native assurance combinations" not in regression
            or "PASS native recovery stage gates" not in regression
            or "PASS all 36 selected-filesystem summary combinations" not in regression
            or "PASS bounded QCOW2 header observations" not in regression
            or "PASS multi-volume budget" not in regression
            or "PASS explicit larger scratch budget" not in regression
            or "PASS scratch reserve and copy deadline" not in regression
            or "PASS bundle pinned copy passed but recovery incomplete" not in regression
            or "PASS UTM missing configured drive rejected" not in regression
            or "PASS Linux smoke ordered fresh guest and Python response" not in regression
            or "PASS Linux smoke guest deadline" not in regression
            or "PASS QCOW strict external checker unknown extension refused" not in regression
            or "PASS UTM QEMU custom arguments blocked" not in regression
            or "PASS normal recovery ordered fresh file response" not in regression
            or "PASS normal recovery explicit guest content mismatch" not in regression
            or "PASS UEFI fresh firmware attestation" not in regression
            or "PASS UEFI rejects BIOS fallback" not in regression
            or "PASS Secure Boot fresh enabled firmware response" not in regression
            or "PASS Secure Boot disabled refused" not in regression
            or "PASS SQLite recovery exact query result" not in regression
            or "PASS SQLite recovery wrong expected query digest rejected" not in regression
            or "PASS SQLite guest template inserts literal paths once" not in regression
            or "PASS review independent PureDarwin pin required" not in regression
            or "PASS review receipt build substitution rejected" not in regression
            or "PASS shared recovery verifies all originals on error" not in regression
            or "PASS shared recovery wrong platform refused" not in regression
            or "PASS unsupported operating system and CPU refused" not in regression
            or "PASS installer preflight refuses mixed native architecture" not in regression
            or "PASS service probe refuses unrelated listener" not in regression
            or "PASS service distinct negative reply" not in regression
            or "PASS qualification native complete selected stage chain" not in regression
            or "PASS qualification wrong source pin prevents inspection and boot" not in regression
            or "PASS qualification source mutation fails closed" not in regression
            or "PASS ARM64 fresh ordered secure service response" not in regression
            or "PASS ARM64 refuses x86 architecture response" not in regression
            or "PASS migration shared hardlinked disk detected" not in regression
            or "PASS migration reports exact missing configured member" not in regression
            or "PASS multidisk native refuses absent applications_verified" not in regression
            or "PASS multidisk wrong mount refused" not in regression
            or "PASS stable oversized member never hashed" not in regression
            or "PASS stable chain depth limit order b,a" not in regression
            or "PASS stable process group child terminated" not in regression
            or "PASS stable manifest rejects bytes true" not in regression
            or "PASS stable deadline after final inventory refused" not in regression
            or "PASS installer accepts declared build adapter directory" not in regression
            or "PASS installer rejects unrelated nested directory" not in regression
            or "PASS sealer accepts declared build adapter directory" not in regression
            or "PASS sealer rejects unrelated nested directory" not in regression):
        raise ValueError("assurance regression evidence missing")
