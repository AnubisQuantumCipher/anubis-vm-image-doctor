"""Opt-in normal BIOS boot of a trusted, pinned Linux x86-64 cloud-init raw disk."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile

from assurance import decide, PASSED, FAILED, NOT_TESTED, BLOCKED
from bundle import FILE, HEX, need, signature, unique, read_exact
from linux_recovery import stage, unchanged, run_guest, MAX_IMAGE, RESERVE, responses
from qcow_check import pinned_tool

MAX_MANIFEST=65536
MAX_GUEST_FILE=32<<20
MAX_GUEST_TOTAL=64<<20
MAX_ITEMS=64

GUEST_CODE = r'''import os,sys,stat,json,hashlib,platform
def read_member(name,expected):
    parts=name.split("/")[1:]
    fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            new=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=new
        child=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        try:
            before=os.fstat(child)
            if not stat.S_ISREG(before.st_mode) or before.st_size!=expected["bytes"]:
                return False
            h=hashlib.sha256()
            remaining=before.st_size
            while remaining:
                block=os.read(child,min(remaining,1<<20))
                if not block:return False
                h.update(block);remaining-=len(block)
            after=os.fstat(child)
            return (before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns) and h.hexdigest()==expected["sha256"]
        finally: os.close(child)
    finally: os.close(fd)
nonce=NONCE_PLACEHOLDER
manifest=MANIFEST_PLACEHOLDER
with open("/dev/ttyS0","w") as out:
    def send(message): print(message,file=out,flush=True)
    send("IMAGE-DOCTOR-BOOT "+nonce+" "+platform.system()+" "+platform.machine())
    if hashlib.sha256(b"abc").hexdigest()=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad":
        send("IMAGE-DOCTOR-APP "+nonce+" PASS")
    try:
        matched=all(read_member(row["path"],row) for row in manifest)
    except (OSError,ValueError):matched=False
    send("IMAGE-DOCTOR-FILES "+nonce+(" PASS" if matched else " FAIL"))
'''

def validate_manifest(data):
    need(type(data) is dict and set(data)=={"schema","files"} and type(data["schema"]) is int and data["schema"]==1,
         "invalid guest manifest schema")
    rows=data["files"]
    need(type(rows) is list and 1<=len(rows)<=MAX_ITEMS,"invalid guest manifest count")
    seen=set();total=0
    for row in rows:
        need(type(row) is dict and set(row)=={"path","bytes","sha256"},"invalid guest manifest row")
        name=row["path"]
        need(type(name) is str and 1<len(name)<=1024 and name.startswith("/") and
             all(p not in ("",".","..") for p in name.split("/")[1:]) and
             not any(ord(c)<32 or ord(c)==127 for c in name),"invalid absolute guest file path")
        need(name not in seen,"duplicate guest file")
        seen.add(name)
        need(type(row["bytes"]) is int and 0<=row["bytes"]<=MAX_GUEST_FILE and
             type(row["sha256"]) is str and HEX.fullmatch(row["sha256"]) is not None,"invalid guest file size or digest")
        total+=row["bytes"]
        need(total<=MAX_GUEST_TOTAL,"guest file byte limit")
    return rows

def load_manifest(path,expected):
    need(HEX.fullmatch(expected) is not None,"invalid guest manifest digest")
    fd=os.open(path,FILE)
    try:
        info=os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and 0<info.st_size<=MAX_MANIFEST,"guest manifest size/type refused")
        data=read_exact(fd,0,info.st_size,info.st_size)
        need(signature(os.fstat(fd))==signature(info),"guest manifest changed")
        need(hashlib.sha256(data).hexdigest()==expected,"guest manifest digest mismatch")
    finally:os.close(fd)
    return validate_manifest(json.loads(data,object_pairs_hook=unique))

def make_seed(work,nonce,manifest,tool):
    guest=GUEST_CODE.replace("NONCE_PLACEHOLDER",repr(nonce)).replace("MANIFEST_PLACEHOLDER",repr(manifest))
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

def file_response(console,nonce):
    lines=[line.strip() for line in console.decode("utf-8","replace").splitlines()]
    boot="IMAGE-DOCTOR-BOOT "+nonce+" Linux x86_64"
    app="IMAGE-DOCTOR-APP "+nonce+" PASS"
    okay="IMAGE-DOCTOR-FILES "+nonce+" PASS"
    fail="IMAGE-DOCTOR-FILES "+nonce+" FAIL"
    b,a=responses(console,nonce)
    if not b or not a:return "not_observed"
    mapped=[i for i,line in enumerate(lines) if line in (okay,fail)]
    if len(mapped)!=1 or not lines.index(boot)<lines.index(app)<mapped[0]:return "not_observed"
    return "passed" if lines[mapped[0]]==okay else "failed"

def cli(argv):
    p=argparse.ArgumentParser(prog="doctor.py linux-normal-recovery-smoke",
        description="Trusted pinned Linux x86-64 raw cloud-init image, BIOS boot; selected file evidence only.")
    p.add_argument("image",type=Path)
    p.add_argument("--expected-sha256",required=True)
    p.add_argument("--guest-manifest",required=True,type=Path)
    p.add_argument("--guest-manifest-sha256",required=True)
    for n in ("qemu","seed-tool","firmware-dir","bios","scratch-dir"):
        p.add_argument("--"+n,required=True,type=Path)
    p.add_argument("--qemu-sha256",required=True)
    p.add_argument("--seed-tool-sha256",required=True)
    p.add_argument("--timeout-seconds",type=int,default=540)
    p.add_argument("--trusted-guest",action="store_true",required=True)
    a=p.parse_args(argv)
    report={"scope":"linux_x86_64_normal_bios_smoke","network":"disabled","guest_boot":"not_tested",
        "python_known_answer":"not_tested","selected_guest_files":"not_tested","original_unchanged":"not_tested",
        "filesystem_health":"not_tested","full_recovery_policy":"incomplete","arbitrary_application_recovery":"not_tested"}
    try:
        need(sys.platform=="linux" and os.uname().machine=="x86_64","unsupported host")
        need(60<=a.timeout_seconds<=900,"invalid guest deadline")
        manifest=load_manifest(a.guest_manifest,a.guest_manifest_sha256)
        q_sig=pinned_tool(a.qemu,a.qemu_sha256)
        seed_sig=pinned_tool(a.seed_tool,a.seed_tool_sha256)
        for t in (a.firmware_dir,a.bios,a.scratch_dir):
            need(t.is_absolute() and t.exists(),"explicit absolute tool/resource path required")
        need(a.scratch_dir.is_dir() and a.firmware_dir.is_dir(),"invalid scratch or firmware directory")
        need(shutil.disk_usage(a.scratch_dir).free>=a.image.stat().st_size+RESERVE,"insufficient scratch reserve")
        with tempfile.TemporaryDirectory(prefix="doctor-normal-smoke-",dir=a.scratch_dir) as temp:
            work=Path(temp)
            info=stage(a.image,a.expected_sha256,work/"disk.raw",MAX_IMAGE)
            nonce=secrets.token_hex(24)
            make_seed(work,nonce,manifest,str(a.seed_tool))
            need(pinned_tool(a.seed_tool,a.seed_tool_sha256)==seed_sig,"seed tool changed")
            cmd=[str(a.qemu),"-L",str(a.firmware_dir),"-bios",str(a.bios),"-machine","pc,accel=tcg",
                  "-cpu","max","-m","1536","-smp","2","-display","none","-vga","std","-serial","stdio",
                  "-monitor","none","-nic","none","-no-reboot","-drive","file=disk.raw,format=raw,if=virtio",
                  "-drive","file=seed.iso,format=raw,media=cdrom,readonly=on","-boot","c"]
            try:
                need(pinned_tool(a.qemu,a.qemu_sha256)==q_sig,"QEMU tool changed before launch")
                console,code=run_guest(cmd,work,a.timeout_seconds)
            finally:
                unchanged(a.image,a.expected_sha256,info)
                report["original_unchanged"]="passed"
            need(pinned_tool(a.qemu,a.qemu_sha256)==q_sig,"QEMU changed during execution")
            boot,app=responses(console,nonce);files=file_response(console,nonce)
            summary=decide(PASSED if boot else NOT_TESTED,PASSED if app else NOT_TESTED,
                           PASSED if files=="passed" else FAILED if files=="failed" else BLOCKED,
                           PASSED if code==0 else FAILED)
            report.update(guest_boot="passed" if boot else "not_observed",
                          python_known_answer="passed" if app else "not_observed",
                          selected_guest_files=files,selected_guest_file_count=len(manifest),
                          normal_boot_smoke_policy=summary,source_sha256=a.expected_sha256,
                          guest_manifest_sha256=a.guest_manifest_sha256,guest_exit_code=code,
                          console_sha256=hashlib.sha256(console).hexdigest())
            print(json.dumps(report))
            return {"passed":0,"failed":3,"incomplete":2}[summary]
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,RecursionError,subprocess.SubprocessError) as e:
        report.update(error=str(e),normal_boot_smoke_policy="incomplete")
        print(json.dumps(report));return 2
