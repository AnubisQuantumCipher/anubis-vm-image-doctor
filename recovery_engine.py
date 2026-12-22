"""Common host orchestration for pinned Linux normal-boot profiles."""
import argparse
import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

from assurance import decide, PASSED, FAILED, NOT_TESTED, BLOCKED
from bundle import need
from linux_recovery import stage, unchanged, run_guest, MAX_IMAGE, RESERVE, responses
from qcow_check import pinned_tool

CODE_BYTES = 3653632
VARS_BYTES = 540672
MAX_SEED = 4 << 20
MIN_TIMEOUT = 60
MAX_TIMEOUT = 900


@dataclass(frozen=True)
class Profile:
    command: str
    scope: str
    policy: str
    description: str
    firmware: str
    sqlite: bool = False
    service: bool = False
    architecture: str = "x86_64"


BIOS = Profile("linux-normal-recovery-smoke", "linux_x86_64_normal_bios_smoke",
               "normal_boot_smoke_policy", "BIOS normal boot", "bios")
UEFI = Profile("linux-uefi-recovery-smoke", "linux_x86_64_uefi_smoke",
               "uefi_boot_smoke_policy", "UEFI normal boot", "uefi")
SECURE = Profile("linux-secure-boot-recovery-smoke", "linux_x86_64_secure_boot_smoke",
                 "secure_boot_smoke_policy", "Secure Boot normal boot", "secure")
SQLITE = Profile("linux-sqlite-recovery-smoke", "linux_x86_64_sqlite_recovery_smoke",
                 "sqlite_recovery_smoke_policy", "Secure Boot and bounded SQLite recovery",
                 "secure", True)
SERVICE = Profile("linux-service-recovery-smoke", "linux_x86_64_service_recovery_smoke",
                  "service_recovery_smoke_policy", "Secure Boot and bounded systemd HTTP service recovery",
                  "secure", service=True)
ARM_SERVICE = Profile("linux-arm64-service-recovery-smoke", "linux_arm64_service_recovery_smoke",
                      "service_recovery_smoke_policy", "ARM64 AAVMF Secure Boot and bounded systemd HTTP service recovery",
                      "secure", service=True, architecture="aarch64")
PROFILES = (BIOS, UEFI, SECURE, SQLITE, SERVICE, ARM_SERVICE)


def firmware_sizes(profile):
    return (64<<20,64<<20) if profile.architecture=="aarch64" else (CODE_BYTES,VARS_BYTES)


def render_guest(template, nonce, manifest):
    replacements = {"NONCE_PLACEHOLDER": repr(nonce), "MANIFEST_PLACEHOLDER": repr(manifest)}
    return re.sub("NONCE_PLACEHOLDER|MANIFEST_PLACEHOLDER",
                  lambda match: replacements[match.group(0)], template)


def create_seed(work, nonce, guest, tool):
    encoded = base64.b64encode(guest.encode()).decode()
    (work/"user-data").write_text("""#cloud-config
write_files:
  - path: /var/tmp/image-doctor-smoke.py
    permissions: '0600'
    encoding: b64
    content: %s
runcmd:
  - [ /usr/bin/python3, /var/tmp/image-doctor-smoke.py ]
power_state:
  mode: poweroff
  delay: now
  timeout: 30
  condition: true
""" % encoded)
    (work/"meta-data").write_text("instance-id: doctor-"+nonce+"\nlocal-hostname: image-doctor-test\n")
    (work/"network-config").write_text("version: 2\nethernets: {}\n")
    result = subprocess.run(
        [tool,"-output","seed.iso","-volid","cidata","-joliet","-rock",
         "user-data","meta-data","network-config"],
        cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=20)
    need(result.returncode == 0 and 0 < (work/"seed.iso").stat().st_size <= MAX_SEED,
         "seed creation failed")


def parser(profile):
    need(profile in PROFILES, "unknown recovery profile")
    p = argparse.ArgumentParser(prog="doctor.py "+profile.command,
        description="Trusted pinned Linux "+profile.architecture+" raw cloud-init image; "+profile.description+
                    "; selected evidence only.")
    p.add_argument("image", type=Path)
    p.add_argument("--expected-sha256", required=True)
    p.add_argument("--guest-manifest", type=Path, required=True)
    p.add_argument("--guest-manifest-sha256", required=True)
    for name in ("qemu","seed-tool"):
        p.add_argument("--"+name, type=Path, required=True)
        p.add_argument("--"+name+"-sha256", required=True)
    for name in ("firmware-dir","scratch-dir"):
        p.add_argument("--"+name, type=Path, required=True)
    if profile.firmware == "bios":
        p.add_argument("--bios", type=Path, required=True)
    else:
        prefix="aavmf" if profile.architecture=="aarch64" else "ovmf"
        for name in ("code","vars"):
            p.add_argument("--"+prefix+"-"+name,dest="ovmf_"+name,type=Path,required=True)
            p.add_argument("--"+prefix+"-"+name+"-sha256",dest="ovmf_"+name+"_sha256",required=True)
    if profile.sqlite:
        p.add_argument("--sqlite-manifest", type=Path, required=True)
        p.add_argument("--sqlite-manifest-sha256", required=True)
    if profile.service:
        p.add_argument("--service-manifest",type=Path,required=True)
        p.add_argument("--service-manifest-sha256",required=True)
    p.add_argument("--timeout-seconds", type=int, default=540)
    p.add_argument("--trusted-guest", action="store_true", required=True)
    return p


def initial_report(profile):
    report = dict(scope=profile.scope, network="disabled", guest_boot="not_tested",
        python_known_answer="not_tested", selected_guest_files="not_tested",
        original_unchanged="not_tested", filesystem_health="not_tested",
        full_recovery_policy="incomplete", arbitrary_application_recovery="not_tested")
    if profile.firmware != "bios":
        report.update(guest_firmware="not_tested", firmware_inputs_unchanged="not_tested")
        report["secure_boot" if profile.firmware == "uefi" else "guest_secure_boot"] = "not_tested"
    if profile.sqlite:
        report["sqlite_application_recovery"] = "not_tested"
    if profile.service:
        report["service_application_recovery"] = "not_tested"
    return report


def validate_resources(a, profile):
    need(sys.platform == "linux" and os.uname().machine == profile.architecture, "unsupported host")
    need(MIN_TIMEOUT <= a.timeout_seconds <= MAX_TIMEOUT, "invalid guest deadline")
    resources = (a.firmware_dir, a.scratch_dir)
    extra = 0
    if profile.firmware == "bios":
        resources += (a.bios,)
    else:
        resources += (a.ovmf_code, a.ovmf_vars)
        code_bytes,vars_bytes=firmware_sizes(profile)
        need(a.ovmf_code.stat().st_size == code_bytes and a.ovmf_vars.stat().st_size == vars_bytes,
             "unsupported firmware layout")
        extra = code_bytes + vars_bytes
    for path in resources:
        need(path.is_absolute() and path.exists(), "explicit absolute tool/resource path required")
    need(a.scratch_dir.is_dir() and a.firmware_dir.is_dir(), "invalid scratch or firmware directory")
    need(shutil.disk_usage(a.scratch_dir).free >= a.image.stat().st_size + extra + RESERVE,
         "insufficient scratch reserve")


def command_line(a, profile):
    command = [str(a.qemu), "-L", str(a.firmware_dir)]
    if profile.architecture=="aarch64":
        return command+["-machine","virt,accel=tcg,gic-version=3","-cpu","max","-m","1536","-smp","2",
            "-display","none","-serial","stdio","-monitor","none","-nic","none","-no-reboot",
            "-drive","if=pflash,format=raw,unit=0,readonly=on,file=ovmf-code.fd",
            "-drive","if=pflash,format=raw,unit=1,file=ovmf-vars.fd",
            "-drive","file=disk.raw,format=raw,if=none,id=root",
            "-device","virtio-blk-pci,drive=root,bootindex=1",
            "-drive","file=seed.iso,format=raw,if=none,readonly=on,id=seed",
            "-device","virtio-blk-pci,drive=seed"]
    if profile.firmware == "bios":
        command += ["-bios",str(a.bios),"-machine","pc,accel=tcg"]
    else:
        machine = "q35,accel=tcg"
        if profile.firmware == "secure":
            machine += ",smm=on"
        command += ["-machine",machine]
        if profile.firmware == "secure":
            command += ["-global","driver=cfi.pflash01,property=secure,value=on"]
        command += ["-drive","if=pflash,format=raw,unit=0,readonly=on,file=ovmf-code.fd",
                    "-drive","if=pflash,format=raw,unit=1,file=ovmf-vars.fd"]
    return command + ["-cpu","max","-m","1536","-smp","2","-display","none","-vga","std",
        "-serial","stdio","-monitor","none","-nic","none","-no-reboot",
        "-drive","file=disk.raw,format=raw,if=virtio",
        "-drive","file=seed.iso,format=raw,media=cdrom,readonly=on","-boot","c"]


def prepare_firmware(a, work, staged, profile):
    code_bytes,vars_bytes=firmware_sizes(profile)
    code = stage(a.ovmf_code,a.ovmf_code_sha256,work/"ovmf-code.fd",code_bytes)
    staged.append((a.ovmf_code,a.ovmf_code_sha256,code))
    variables = stage(a.ovmf_vars,a.ovmf_vars_sha256,work/"ovmf-vars.fd",vars_bytes)
    staged.append((a.ovmf_vars,a.ovmf_vars_sha256,variables))
    (work/"ovmf-code.fd").chmod(0o400)


def verify_originals(staged, report, profile):
    errors = []
    for index, (path, digest, info) in enumerate(staged):
        try:
            unchanged(path,digest,info)
            if index == 0:
                report["original_unchanged"] = "passed"
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(str(exc))
    if profile.firmware != "bios" and len(staged) >= 3 and not errors:
        report["firmware_inputs_unchanged"] = "passed"
    need(not errors, "original input verification failed: "+"; ".join(errors))


def execute_guest(a, profile, manifest, application_profile, seed_builder, report, data_disk=None):
    q_sig = pinned_tool(a.qemu,a.qemu_sha256)
    seed_sig = pinned_tool(a.seed_tool,a.seed_tool_sha256)
    with tempfile.TemporaryDirectory(prefix="doctor-recovery-",dir=a.scratch_dir) as temp:
        work = Path(temp)
        staged = []
        try:
            info = stage(a.image,a.expected_sha256,work/"disk.raw",MAX_IMAGE)
            staged.append((a.image,a.expected_sha256,info))
            if profile.firmware != "bios":
                prepare_firmware(a,work,staged,profile)
            if data_disk is not None:
                need(profile in (SERVICE,ARM_SERVICE),"extra data disk requires service profile")
                path,digest=data_disk
                data_info=stage(path,digest,work/"data.raw",MAX_IMAGE)
                staged.append((path,digest,data_info))
            report["disposable_copy_verified"]="passed"
            nonce = secrets.token_hex(24)
            if profile.sqlite or profile.service:
                seed_builder(work,nonce,manifest,application_profile,str(a.seed_tool))
            else:
                seed_builder(work,nonce,manifest,str(a.seed_tool))
            need(pinned_tool(a.seed_tool,a.seed_tool_sha256) == seed_sig,"seed tool changed")
            need(pinned_tool(a.qemu,a.qemu_sha256) == q_sig,"QEMU tool changed before launch")
            report["guest_launch_attempted"]=True
            command=command_line(a,profile)
            if data_disk is not None:
                command += ["-drive","file=data.raw,format=raw,if=none,id=data",
                            "-device","virtio-blk-pci,drive=data,serial=doctor-data"]
                public_command=["<pinned-qemu>","-L","<trusted-firmware-dir>"]+command[3:]
                report["command_profile"]=public_command
                report["command_profile_sha256"]=hashlib.sha256(json.dumps(public_command,separators=(",",":")).encode()).hexdigest()
            console, code = run_guest(command,work,a.timeout_seconds)
        finally:
            verify_originals(staged,report,profile)
        need(pinned_tool(a.qemu,a.qemu_sha256) == q_sig,"QEMU changed during execution")
    return console, code, nonce


def status(value):
    return {"passed":PASSED,"failed":FAILED}.get(value,BLOCKED)


def observe(a, profile, manifest, application_profile, console, code, nonce, report):
    from normal_recovery import file_response
    from uefi_recovery import firmware_response
    from secureboot_recovery import secure_response
    from app_recovery import sqlite_response
    from service_recovery import service_response

    arm=None
    if profile.architecture=="aarch64":
        from arm_recovery import arm_responses
        arm=arm_responses(console,nonce)
        boot,app=arm["boot"]=="passed",arm["app"]=="passed"
        files=arm["files"]
    else:
        boot, app = responses(console,nonce)
        files = file_response(console,nonce)
    states = [PASSED if boot else NOT_TESTED,PASSED if app else NOT_TESTED]
    if profile.firmware != "bios":
        firmware = arm["firmware"] if arm is not None else firmware_response(console,nonce)
        states.append(status(firmware))
        report["guest_firmware"]=firmware
        prefix="aavmf" if arm is not None else "ovmf"
        report[prefix+"_code_sha256"]=a.ovmf_code_sha256
        report[prefix+"_vars_sha256"]=a.ovmf_vars_sha256
    if profile.firmware == "secure":
        secure = arm["secure"] if arm is not None else secure_response(console,nonce)
        states.append(status(secure))
        report["guest_secure_boot"] = secure
    if profile.sqlite:
        sqlite = sqlite_response(console,nonce)
        states.append(status(sqlite))
        report.update(sqlite_application_recovery=sqlite,sqlite_manifest_sha256=a.sqlite_manifest_sha256,
                      sqlite_check_count=len(application_profile["checks"]))
    if profile.service:
        service=arm["service"] if arm is not None else service_response(console,nonce)
        states.append(status(service))
        report.update(service_application_recovery=service,service_manifest_sha256=a.service_manifest_sha256,
                      service_endpoint_count=len(application_profile["checks"]))
    states += [status(files),PASSED if code == 0 else FAILED]
    summary = decide(*states)
    report.update(guest_boot="passed" if boot else "not_observed",
        python_known_answer="passed" if app else "not_observed",
        selected_guest_files=files,selected_guest_file_count=len(manifest),
        source_sha256=a.expected_sha256,guest_manifest_sha256=a.guest_manifest_sha256,
        guest_exit_code=code,console_sha256=hashlib.sha256(console).hexdigest())
    report[profile.policy] = summary
    return {"passed":0,"failed":3,"incomplete":2}[summary]


def cli(argv, profile, seed_builder):
    from normal_recovery import load_manifest
    from app_recovery import load_sqlite_manifest
    from service_recovery import load_service_manifest

    a = parser(profile).parse_args(argv)
    report = initial_report(profile)
    try:
        validate_resources(a,profile)
        manifest = load_manifest(a.guest_manifest,a.guest_manifest_sha256)
        application_profile = None
        if profile.sqlite:
            application_profile = load_sqlite_manifest(a.sqlite_manifest,a.sqlite_manifest_sha256)
        elif profile.service:
            application_profile = load_service_manifest(a.service_manifest,a.service_manifest_sha256)
        console, code, nonce = execute_guest(a,profile,manifest,application_profile,seed_builder,report)
        result = observe(a,profile,manifest,application_profile,console,code,nonce,report)
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,RecursionError,subprocess.SubprocessError) as exc:
        report.update(error=str(exc))
        report[profile.policy] = "incomplete"
        result = 2
    print(json.dumps(report))
    return result
