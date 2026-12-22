"""Opt-in trusted Linux x86-64 direct-kernel recovery smoke; never a general VM boot proof."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

from assurance import decide, PASSED, FAILED, NOT_TESTED
from bundle import FILE, HEX, signature, need, read_exact

MAX_IMAGE = 16 << 30
MAX_BOOTFILE = 128 << 20
CHUNK = 8 << 20
CONSOLE_LIMIT = 4 << 20
RESERVE = 2 << 30

def fingerprint(fd, info, out=None):
    h = hashlib.sha256()
    size = info.st_size
    for off in range(0,size,CHUNK):
        block = read_exact(fd,off,min(CHUNK,size-off),size)
        h.update(block)
        if out is not None:
            if block.count(0) == len(block):
                out.seek(len(block),1)
            else:
                out.write(block)
    if out is not None:
        out.truncate(size)
    need(signature(os.fstat(fd)) == signature(info), "source changed")
    return h.hexdigest()

def checked_file(path, fd, expected, limit):
    info = os.fstat(fd)
    need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "input size/type refused")
    need(HEX.fullmatch(expected) is not None, "invalid trusted SHA-256")
    need(signature(os.stat(path,follow_symlinks=False)) == signature(info), "input path changed")
    return info

def stage(path, expected, dest, limit):
    fd = os.open(path,FILE)
    try:
        info = checked_file(path,fd,expected,limit)
        with dest.open("xb") as out:
            need(fingerprint(fd,info,out)==expected, "input digest mismatch")
        check = os.open(dest,FILE)
        try:
            need(fingerprint(check,os.fstat(check))==expected, "copy digest mismatch")
        finally:
            os.close(check)
        return info
    finally:
        os.close(fd)

def unchanged(path, expected, info):
    fd=os.open(path,FILE)
    try:
        need(signature(os.fstat(fd))==signature(info),"original changed during guest operation")
        need(fingerprint(fd,info)==expected,"original digest changed")
    finally:
        os.close(fd)

def seed(work, nonce, tool):
    (work/"user-data").write_text("""#cloud-config
runcmd:
  - |
    printf 'IMAGE-DOCTOR-BOOT %s ' > /dev/ttyS0
    uname -sm > /dev/ttyS0
    if test -r /etc/os-release && /usr/bin/python3 -c 'import hashlib; assert hashlib.sha256(b"abc").hexdigest() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"'; then
      printf 'IMAGE-DOCTOR-APP %s PASS\\n' > /dev/ttyS0
    fi
power_state:
  mode: poweroff
  delay: now
  timeout: 30
  condition: true
""" % (nonce,nonce))
    (work/"meta-data").write_text("instance-id: doctor-"+nonce+"\nlocal-hostname: image-doctor-test\n")
    result=subprocess.run([tool,"-output","seed.iso","-volid","cidata","-joliet","-rock","user-data","meta-data"],
                          cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    need(result.returncode==0 and 0<(work/"seed.iso").stat().st_size<=4<<20, "seed creation failed")

def responses(console, nonce):
    lines=console.decode("utf-8","replace").splitlines()
    boot="IMAGE-DOCTOR-BOOT "+nonce+" Linux x86_64"
    app="IMAGE-DOCTOR-APP "+nonce+" PASS"
    boots=[i for i,line in enumerate(lines) if line.strip()==boot]
    apps=[i for i,line in enumerate(lines) if line.strip()==app]
    return len(boots)==1, len(boots)==1 and len(apps)==1 and apps[0]>boots[0]

def run_guest(command, work, seconds):
    result=bytearray()
    proc=subprocess.Popen(command,cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT,start_new_session=True)
    end=time.monotonic()+seconds
    finished=False
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout,selectors.EVENT_READ)
            while True:
                remaining=end-time.monotonic()
                need(remaining>0,"guest deadline exceeded")
                if not selector.select(min(remaining,1)):
                    continue
                chunk=os.read(proc.stdout.fileno(),65536)
                if not chunk:
                    break
                need(len(result)+len(chunk)<=CONSOLE_LIMIT,"guest console budget exceeded")
                result.extend(chunk)
            # On systems supporting WNOWAIT, retain the leader's process identity
            # until its descendants have been terminated. Don't reap/poll first
            # on a timeout: an exited leader can still have live pipe holders.
            if all(hasattr(os,key) for key in ("waitid","P_PID","WEXITED","WNOHANG","WNOWAIT")):
                while True:
                    need(time.monotonic()<end,"guest deadline exceeded before exit")
                    result_wait=os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                    if result_wait and result_wait.si_pid==proc.pid:
                        break
                    time.sleep(min(0.02,max(0,end-time.monotonic())))
                try:
                    os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:
                    pass
            status=proc.wait(timeout=max(0.1,end-time.monotonic()))
            finished=True
            return bytes(result),status
    finally:
        if not finished:
            try:
                os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=10)
        proc.stdout.close()

def cli(argv):
    p=argparse.ArgumentParser(prog="doctor.py linux-recovery-smoke",
        description="Trusted Linux x86-64 cloud-init capable raw image ONLY; direct kernel bypasses bootloader.")
    p.add_argument("image",type=Path)
    p.add_argument("--expected-sha256",required=True)
    for n in ("kernel","initrd"):
        p.add_argument("--"+n,type=Path,required=True)
        p.add_argument("--"+n+"-sha256",required=True)
    p.add_argument("--root-partuuid",required=True)
    p.add_argument("--qemu",required=True,type=Path)
    p.add_argument("--seed-tool",required=True,type=Path)
    p.add_argument("--firmware-dir",required=True,type=Path)
    p.add_argument("--bios",required=True,type=Path)
    p.add_argument("--scratch-dir",required=True,type=Path)
    p.add_argument("--timeout-seconds",type=int,default=300)
    p.add_argument("--trusted-guest",action="store_true",required=True)
    a=p.parse_args(argv)
    record={"scope":"linux_x86_64_direct_kernel_smoke","network":"disabled","guest_bootloader":"not_tested",
            "application_recovery":"not_tested","filesystem_health":"not_tested","full_recovery_policy":"incomplete",
            "guest_boot":"not_tested","python_known_answer":"not_tested","original_unchanged":"not_tested"}
    try:
        need(sys.platform=="linux" and os.uname().machine=="x86_64","unsupported host")
        need(60<=a.timeout_seconds<=900 and re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}",a.root_partuuid),"invalid timeout or root PARTUUID")
        for t in (a.qemu,a.seed_tool,a.bios,a.firmware_dir,a.scratch_dir):
            need(t.is_absolute() and t.exists(),"explicit absolute tool/resource path required")
        need(a.scratch_dir.is_dir() and a.firmware_dir.is_dir(),"invalid scratch or firmware directory")
        need(shutil.disk_usage(a.scratch_dir).free >= a.image.stat().st_size+
             a.kernel.stat().st_size+a.initrd.stat().st_size+RESERVE,"insufficient scratch reserve")
        with tempfile.TemporaryDirectory(prefix="doctor-linux-smoke-",dir=a.scratch_dir) as temp:
            work=Path(temp)
            info=stage(a.image,a.expected_sha256,work/"disk.raw",MAX_IMAGE)
            stage(a.kernel,a.kernel_sha256,work/"kernel",MAX_BOOTFILE)
            stage(a.initrd,a.initrd_sha256,work/"initrd",MAX_BOOTFILE)
            nonce=secrets.token_hex(24)
            seed(work,nonce,str(a.seed_tool))
            command=[str(a.qemu),"-L",str(a.firmware_dir),"-bios",str(a.bios),"-machine","pc,accel=tcg",
                "-cpu","max","-m","1536","-smp","2","-display","none","-vga","none","-serial","stdio",
                "-monitor","none","-nic","none","-no-reboot","-kernel","kernel","-initrd","initrd",
                "-append","root=PARTUUID="+a.root_partuuid+" ro console=ttyS0,115200n8 ds=nocloud systemd.mask=systemd-networkd-wait-online.service systemd.mask=NetworkManager-wait-online.service",
                "-drive","file=disk.raw,format=raw,if=virtio","-drive","file=seed.iso,format=raw,media=cdrom,readonly=on"]
            try:
                console,exit_code=run_guest(command,work,a.timeout_seconds)
            finally:
                unchanged(a.image,a.expected_sha256,info)
                record["original_unchanged"]="passed"
            boot,app=responses(console,nonce)
            record.update(guest_exit_code=exit_code,console_sha256=hashlib.sha256(console).hexdigest(),
                          source_sha256=a.expected_sha256,kernel_sha256=a.kernel_sha256,initrd_sha256=a.initrd_sha256,
                          guest_boot="passed" if boot else "not_observed",python_known_answer="passed" if app else "not_observed",
                          direct_kernel_smoke_policy=decide(PASSED if boot else NOT_TESTED,
                              PASSED if app else NOT_TESTED,PASSED if exit_code==0 else FAILED))
            print(json.dumps(record))
            return 0 if record["direct_kernel_smoke_policy"]=="passed" else 2
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as e:
        record.update(error=str(e),direct_kernel_smoke_policy="incomplete")
        print(json.dumps(record))
        return 2
