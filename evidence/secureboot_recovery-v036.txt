"""Trusted pinned Linux x86-64 Secure Boot (OVMF SMM) recovery profile."""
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
from assurance import decide, PASSED, FAILED, NOT_TESTED, BLOCKED
from bundle import need
from linux_recovery import stage, unchanged, run_guest, MAX_IMAGE, RESERVE, responses
from qcow_check import pinned_tool
from normal_recovery import GUEST_CODE, load_manifest, file_response

CODE_BYTES=3653632
VARS_BYTES=540672
from uefi_recovery import UEFI_CODE,firmware_response

SECURE_CODE=UEFI_CODE.replace('    if hashlib.sha256(b"abc")',"""    def read_flag(name):
        path="/sys/firmware/efi/efivars/"+name+"-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        try:
            with open(path,"rb") as stream: value=stream.read(6)
            return value[4] if len(value)==5 and value[4] in (0,1) else None
        except OSError:
            return None
    sb=read_flag("SecureBoot")
    setup=read_flag("SetupMode")
    state="ENABLED" if (sb,setup)==(1,0) else "DISABLED" if sb==0 or setup==1 else "UNKNOWN"
    send("IMAGE-DOCTOR-SECUREBOOT "+nonce+" "+state)
    if hashlib.sha256(b"abc")""")

def secure_response(console,nonce):
    lines=[line.strip() for line in console.decode("utf-8","replace").splitlines()]
    fw="IMAGE-DOCTOR-FIRMWARE "+nonce+" UEFI"
    app="IMAGE-DOCTOR-APP "+nonce+" PASS"
    good="IMAGE-DOCTOR-SECUREBOOT "+nonce+" ENABLED"
    bad="IMAGE-DOCTOR-SECUREBOOT "+nonce+" DISABLED"
    unknown="IMAGE-DOCTOR-SECUREBOOT "+nonce+" UNKNOWN"
    if firmware_response(console,nonce)!="passed":return "not_observed"
    indices=[i for i,line in enumerate(lines) if line in (good,bad,unknown)]
    if len(indices)!=1 or not lines.index(fw)<indices[0]<lines.index(app):return "not_observed"
    return "passed" if lines[indices[0]]==good else "failed" if lines[indices[0]]==bad else "not_observed"

def make_seed(work,nonce,manifest,tool):
    guest=SECURE_CODE.replace("NONCE_PLACEHOLDER",repr(nonce)).replace("MANIFEST_PLACEHOLDER",repr(manifest))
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
    p=argparse.ArgumentParser(prog="doctor.py linux-secure-boot-recovery-smoke",
        description="Trusted pinned Linux x86-64 raw cloud-init image, Secure Boot with pinned OVMF Secure Boot code and enrolled variables; selected file evidence only.")
    p.add_argument("image",type=Path)
    p.add_argument("--expected-sha256",required=True)
    p.add_argument("--guest-manifest",required=True,type=Path)
    p.add_argument("--guest-manifest-sha256",required=True)
    for n in ("qemu","seed-tool","firmware-dir","ovmf-code","ovmf-vars","scratch-dir"):
        p.add_argument("--"+n,required=True,type=Path)
    p.add_argument("--qemu-sha256",required=True)
    p.add_argument("--seed-tool-sha256",required=True)
    p.add_argument("--ovmf-code-sha256",required=True)
    p.add_argument("--ovmf-vars-sha256",required=True)
    p.add_argument("--timeout-seconds",type=int,default=540)
    p.add_argument("--trusted-guest",action="store_true",required=True)
    a=p.parse_args(argv)
    report={"scope":"linux_x86_64_secure_boot_smoke","network":"disabled","guest_firmware":"not_tested","guest_secure_boot":"not_tested","firmware_inputs_unchanged":"not_tested","guest_boot":"not_tested",
        "python_known_answer":"not_tested","selected_guest_files":"not_tested","original_unchanged":"not_tested",
        "filesystem_health":"not_tested","full_recovery_policy":"incomplete","arbitrary_application_recovery":"not_tested"}
    try:
        need(sys.platform=="linux" and os.uname().machine=="x86_64","unsupported host")
        need(60<=a.timeout_seconds<=900,"invalid guest deadline")
        manifest=load_manifest(a.guest_manifest,a.guest_manifest_sha256)
        q_sig=pinned_tool(a.qemu,a.qemu_sha256)
        seed_sig=pinned_tool(a.seed_tool,a.seed_tool_sha256)
        for t in (a.firmware_dir,a.ovmf_code,a.ovmf_vars,a.scratch_dir):
            need(t.is_absolute() and t.exists(),"explicit absolute tool/resource path required")
        need(a.scratch_dir.is_dir() and a.firmware_dir.is_dir(),"invalid scratch or firmware directory")
        need(a.ovmf_code.stat().st_size==CODE_BYTES and a.ovmf_vars.stat().st_size==VARS_BYTES,"unsupported OVMF firmware layout")
        need(shutil.disk_usage(a.scratch_dir).free>=a.image.stat().st_size+CODE_BYTES+VARS_BYTES+RESERVE,"insufficient scratch reserve")
        with tempfile.TemporaryDirectory(prefix="doctor-secure-smoke-",dir=a.scratch_dir) as temp:
            work=Path(temp)
            info=stage(a.image,a.expected_sha256,work/"disk.raw",MAX_IMAGE)
            code_info=stage(a.ovmf_code,a.ovmf_code_sha256,work/"ovmf-code.fd",CODE_BYTES)
            vars_info=stage(a.ovmf_vars,a.ovmf_vars_sha256,work/"ovmf-vars.fd",VARS_BYTES)
            (work/"ovmf-code.fd").chmod(0o400)
            nonce=secrets.token_hex(24)
            make_seed(work,nonce,manifest,str(a.seed_tool))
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
            boot,app=responses(console,nonce);files=file_response(console,nonce)
            summary=decide(PASSED if boot else NOT_TESTED,PASSED if app else NOT_TESTED,
                           PASSED if firmware=="passed" else FAILED if firmware=="failed" else BLOCKED,
                           PASSED if secure=="passed" else FAILED if secure=="failed" else BLOCKED,
                           PASSED if files=="passed" else FAILED if files=="failed" else BLOCKED,
                           PASSED if code==0 else FAILED)
            report.update(guest_secure_boot=secure,guest_firmware=firmware,ovmf_code_sha256=a.ovmf_code_sha256,ovmf_vars_sha256=a.ovmf_vars_sha256,guest_boot="passed" if boot else "not_observed",
                          python_known_answer="passed" if app else "not_observed",
                          selected_guest_files=files,selected_guest_file_count=len(manifest),
                          secure_boot_smoke_policy=summary,source_sha256=a.expected_sha256,
                          guest_manifest_sha256=a.guest_manifest_sha256,guest_exit_code=code,
                          console_sha256=hashlib.sha256(console).hexdigest())
            print(json.dumps(report))
            return {"passed":0,"failed":3,"incomplete":2}[summary]
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,RecursionError,subprocess.SubprocessError) as e:
        report.update(error=str(e),secure_boot_smoke_policy="incomplete")
        print(json.dumps(report));return 2
