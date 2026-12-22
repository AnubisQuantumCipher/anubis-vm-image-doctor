"""Trusted Secure Boot Linux guest and declarative SQLite application recovery."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import re
import stat
from assurance import decide, PASSED, FAILED, NOT_TESTED, BLOCKED
from bundle import need, FILE, HEX, unique, signature, read_exact
from linux_recovery import stage, unchanged, run_guest, MAX_IMAGE, RESERVE, responses
from qcow_check import pinned_tool
from normal_recovery import GUEST_CODE, load_manifest, file_response, validate_manifest

CODE_BYTES=3653632
VARS_BYTES=540672
from secureboot_recovery import SECURE_CODE,secure_response,firmware_response
from sqlite_guest import NAME,MAX_DB,MAX_CHECKS,MAX_QUERY_ROWS,MAX_COLUMNS

def validate_sqlite_manifest(profile):
    need(type(profile) is dict and set(profile)=={"schema","database","checks"} and type(profile["schema"]) is int and profile["schema"]==1,
         "invalid SQLite recovery manifest")
    database=profile["database"]
    validate_manifest({"schema":1,"files":[database]})
    need(database["bytes"]>=100 and database["bytes"]<=MAX_DB,"invalid SQLite database size")
    checks=profile["checks"]
    need(type(checks) is list and 1<=len(checks)<=MAX_CHECKS,"invalid SQLite check count")
    for check in checks:
        need(type(check) is dict and set(check)=={"table","columns","expected_rows","expected_sha256"},"invalid SQLite check")
        need(type(check["table"]) is str and NAME.fullmatch(check["table"]) is not None,"invalid SQLite table identifier")
        columns=check["columns"]
        need(type(columns) is list and 1<=len(columns)<=MAX_COLUMNS and all(type(c) is str and NAME.fullmatch(c) for c in columns)
             and len(set(columns))==len(columns),"invalid SQLite columns")
        need(type(check["expected_rows"]) is int and 0<=check["expected_rows"]<=MAX_QUERY_ROWS,"invalid expected row count")
        need(type(check["expected_sha256"]) is str and HEX.fullmatch(check["expected_sha256"]) is not None,"invalid expected result digest")
    return profile

def load_sqlite_manifest(path,expected):
    need(HEX.fullmatch(expected) is not None,"invalid SQLite manifest digest")
    fd=os.open(path,FILE)
    try:
        info=os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and 0<info.st_size<=65536,"SQLite manifest size/type refused")
        data=read_exact(fd,0,info.st_size,info.st_size)
        need(signature(os.fstat(fd))==signature(info),"SQLite manifest changed")
        need(hashlib.sha256(data).hexdigest()==expected,"SQLite manifest digest mismatch")
    finally:os.close(fd)
    return validate_sqlite_manifest(json.loads(data,object_pairs_hook=unique))

def guest_code(nonce,manifest,sqlite_profile):
    check_source=Path(__file__).with_name("sqlite_guest.py").read_text()
    guest=SECURE_CODE.replace("nonce=NONCE_PLACEHOLDER",check_source+"\nnonce=NONCE_PLACEHOLDER")
    guest=guest.replace('    send("IMAGE-DOCTOR-FILES "+nonce+(" PASS" if matched else " FAIL"))',
        '    send("IMAGE-DOCTOR-FILES "+nonce+(" PASS" if matched else " FAIL"))\n    status=check_database(SQLITE_PROFILE_PLACEHOLDER)\n    send("IMAGE-DOCTOR-SQLITE "+nonce+" "+status.upper())')
    replacements={"NONCE_PLACEHOLDER":repr(nonce),"MANIFEST_PLACEHOLDER":repr(manifest),"SQLITE_PROFILE_PLACEHOLDER":repr(sqlite_profile)}
    return re.sub("NONCE_PLACEHOLDER|MANIFEST_PLACEHOLDER|SQLITE_PROFILE_PLACEHOLDER",lambda m:replacements[m.group(0)],guest)

def sqlite_response(console,nonce):
    lines=[line.strip() for line in console.decode("utf-8","replace").splitlines()]
    if secure_response(console,nonce)!="passed" or file_response(console,nonce)!="passed":return "not_observed"
    files="IMAGE-DOCTOR-FILES "+nonce+" PASS"
    prefix="IMAGE-DOCTOR-SQLITE "+nonce+" "
    matches=[(i,line[len(prefix):]) for i,line in enumerate(lines) if line.startswith(prefix)]
    if len(matches)!=1 or matches[0][0]<=lines.index(files):return "not_observed"
    return {"PASSED":"passed","FAILED":"failed","BLOCKED":"blocked"}.get(matches[0][1],"not_observed")

def make_seed(work,nonce,manifest,sqlite_profile,tool):
    guest=guest_code(nonce,manifest,sqlite_profile)
    encoded=base64.b64encode(guest.encode()).decode()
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
    result=subprocess.run([tool,"-output","seed.iso","-volid","cidata","-joliet","-rock","user-data","meta-data","network-config"],
                          cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    need(result.returncode==0 and 0<(work/"seed.iso").stat().st_size<=4<<20,"seed creation failed")

def cli(argv):
    p=argparse.ArgumentParser(prog="doctor.py linux-sqlite-recovery-smoke",
        description="Trusted pinned Linux x86-64 raw cloud-init image, Secure Boot with pinned OVMF and bounded SQLite query recovery.")
    p.add_argument("image",type=Path)
    p.add_argument("--expected-sha256",required=True)
    p.add_argument("--guest-manifest",required=True,type=Path)
    p.add_argument("--guest-manifest-sha256",required=True)
    p.add_argument("--sqlite-manifest",required=True,type=Path)
    p.add_argument("--sqlite-manifest-sha256",required=True)
    for n in ("qemu","seed-tool","firmware-dir","ovmf-code","ovmf-vars","scratch-dir"):
        p.add_argument("--"+n,required=True,type=Path)
    p.add_argument("--qemu-sha256",required=True)
    p.add_argument("--seed-tool-sha256",required=True)
    p.add_argument("--ovmf-code-sha256",required=True)
    p.add_argument("--ovmf-vars-sha256",required=True)
    p.add_argument("--timeout-seconds",type=int,default=540)
    p.add_argument("--trusted-guest",action="store_true",required=True)
    a=p.parse_args(argv)
    report={"scope":"linux_x86_64_sqlite_recovery_smoke","network":"disabled","guest_firmware":"not_tested","sqlite_application_recovery":"not_tested","guest_secure_boot":"not_tested","firmware_inputs_unchanged":"not_tested","guest_boot":"not_tested",
        "python_known_answer":"not_tested","selected_guest_files":"not_tested","original_unchanged":"not_tested",
        "filesystem_health":"not_tested","full_recovery_policy":"incomplete","arbitrary_application_recovery":"not_tested"}
    try:
        need(sys.platform=="linux" and os.uname().machine=="x86_64","unsupported host")
        need(60<=a.timeout_seconds<=900,"invalid guest deadline")
        manifest=load_manifest(a.guest_manifest,a.guest_manifest_sha256)
        sqlite_profile=load_sqlite_manifest(a.sqlite_manifest,a.sqlite_manifest_sha256)
        q_sig=pinned_tool(a.qemu,a.qemu_sha256)
        seed_sig=pinned_tool(a.seed_tool,a.seed_tool_sha256)
        for t in (a.firmware_dir,a.ovmf_code,a.ovmf_vars,a.scratch_dir):
            need(t.is_absolute() and t.exists(),"explicit absolute tool/resource path required")
        need(a.scratch_dir.is_dir() and a.firmware_dir.is_dir(),"invalid scratch or firmware directory")
        need(a.ovmf_code.stat().st_size==CODE_BYTES and a.ovmf_vars.stat().st_size==VARS_BYTES,"unsupported OVMF firmware layout")
        need(shutil.disk_usage(a.scratch_dir).free>=a.image.stat().st_size+CODE_BYTES+VARS_BYTES+RESERVE,"insufficient scratch reserve")
        with tempfile.TemporaryDirectory(prefix="doctor-sqlite-smoke-",dir=a.scratch_dir) as temp:
            work=Path(temp)
            info=stage(a.image,a.expected_sha256,work/"disk.raw",MAX_IMAGE)
            code_info=stage(a.ovmf_code,a.ovmf_code_sha256,work/"ovmf-code.fd",CODE_BYTES)
            vars_info=stage(a.ovmf_vars,a.ovmf_vars_sha256,work/"ovmf-vars.fd",VARS_BYTES)
            (work/"ovmf-code.fd").chmod(0o400)
            nonce=secrets.token_hex(24)
            make_seed(work,nonce,manifest,sqlite_profile,str(a.seed_tool))
            need(pinned_tool(a.seed_tool,a.seed_tool_sha256)==seed_sig,"seed tool changed")
            cmd=[str(a.qemu),"-L",str(a.firmware_dir),"-machine","q35,accel=tcg,smm=on","-global","driver=cfi.pflash01,property=secure,value=on",
                  "-drive","if=pflash,format=raw,unit=0,readonly=on,file=ovmf-code.fd",
                  "-drive","if=pflash,format=raw,unit=1,file=ovmf-vars.fd",
                  "-cpu","max","-m","1536","-smp","2","-display","none","-vga","std","-serial","stdio",
                  "-monitor","none","-nic","none","-no-reboot","-drive","file=disk.raw,format=raw,if=virtio",
                  "-drive","file=seed.iso,format=raw,media=cdrom,readonly=on","-boot","c"]
            try:
                need(pinned_tool(a.qemu,a.qemu_sha256)==q_sig,"QEMU tool changed before launch")
                console,code=run_guest(cmd,work,a.timeout_seconds)
            finally:
                unchanged(a.image,a.expected_sha256,info)
                report["original_unchanged"]="passed"
            unchanged(a.ovmf_code,a.ovmf_code_sha256,code_info)
            unchanged(a.ovmf_vars,a.ovmf_vars_sha256,vars_info)
            report["firmware_inputs_unchanged"]="passed"
            need(pinned_tool(a.qemu,a.qemu_sha256)==q_sig,"QEMU changed during execution")
            firmware=firmware_response(console,nonce)
            secure=secure_response(console,nonce)
            sqlite_status=sqlite_response(console,nonce)
            boot,app=responses(console,nonce);files=file_response(console,nonce)
            summary=decide(PASSED if boot else NOT_TESTED,PASSED if app else NOT_TESTED,
                           PASSED if firmware=="passed" else FAILED if firmware=="failed" else BLOCKED,
                           PASSED if secure=="passed" else FAILED if secure=="failed" else BLOCKED,
                           PASSED if sqlite_status=="passed" else FAILED if sqlite_status=="failed" else BLOCKED,
                           PASSED if files=="passed" else FAILED if files=="failed" else BLOCKED,
                           PASSED if code==0 else FAILED)
            report.update(sqlite_application_recovery=sqlite_status,sqlite_manifest_sha256=a.sqlite_manifest_sha256,sqlite_check_count=len(sqlite_profile["checks"]),guest_secure_boot=secure,guest_firmware=firmware,ovmf_code_sha256=a.ovmf_code_sha256,ovmf_vars_sha256=a.ovmf_vars_sha256,guest_boot="passed" if boot else "not_observed",
                          python_known_answer="passed" if app else "not_observed",
                          selected_guest_files=files,selected_guest_file_count=len(manifest),
                          sqlite_recovery_smoke_policy=summary,source_sha256=a.expected_sha256,
                          guest_manifest_sha256=a.guest_manifest_sha256,guest_exit_code=code,
                          console_sha256=hashlib.sha256(console).hexdigest())
            print(json.dumps(report))
            return {"passed":0,"failed":3,"incomplete":2}[summary]
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,RecursionError,subprocess.SubprocessError) as e:
        report.update(error=str(e),sqlite_recovery_smoke_policy="incomplete")
        print(json.dumps(report));return 2
