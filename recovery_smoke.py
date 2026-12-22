"""Bounded, isolated recovery smoke test for the known ARM64 PureDarwin image."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import secrets
import selectors
import shutil
import stat
import subprocess
import tempfile
import time
from assurance import CORE, PASSED, NOT_TESTED, BLOCKED, decide

MAX_LOG = 256 << 10
MAX_IMAGE = 2 << 30
MIN_FREE = 2 << 30
GUEST_RAM_MIB = 3072
BOOT_TIMEOUT = 70
READY = re.compile(rb"(?m)^Darwin/arm64 \([^\n]{1,120}\) \(console\)$")

def artifact(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= limit:
            raise ValueError(f"unsupported artifact size or type: {path.name}")
        h = hashlib.sha256()
        for block in iter(lambda:f.read(8<<20),b""):
            h.update(block)
        end = os.fstat(f.fileno())
        if (st.st_size,st.st_mtime_ns,st.st_ctime_ns) != (end.st_size,end.st_mtime_ns,end.st_ctime_ns):
            raise ValueError(f"artifact changed: {path.name}")
        return {"name":path.name,"bytes":st.st_size,"sha256":h.hexdigest()}

class Console:
    def __init__(self, nonce, cap=MAX_LOG):
        self.nonce = nonce
        self.cap = cap
        self.sent_at = None
        self.data = bytearray()
        self.uname = None

    def feed(self, block):
        if len(self.data)+len(block)>self.cap:
            raise ValueError("console output exceeded its byte budget")
        self.data.extend(block)
        if self.sent_at is None:
            return
        tail = bytes(self.data[self.sent_at:]).replace(b"\r",b"\n")
        pattern = rb"(?m)^DOCTOR_REPLY "+self.nonce+rb" (Darwin [0-9]+(?:\.[0-9]+){1,3} arm64)\n"
        answer = re.search(pattern,tail)
        if answer:
            self.uname = answer.group(1).decode("ascii")

    def ready(self):
        return bool(READY.search(bytes(self.data).replace(b"\r",b"\n")))

    def send(self, stdin):
        if self.sent_at is not None or not self.ready():
            raise ValueError("challenge requires a ready console and no previous send")
        a,b = self.nonce[:16],self.nonce[16:]
        # The echoed command does not contain the complete literal reply.
        command = b"\nprintf 'DOCTOR_REPLY %s%s %s\\n' '"+a+b"' '"+b+b"' \"$(uname -smr)\"\n"
        stdin.write(command)
        stdin.flush()
        self.sent_at = len(self.data)

def limit_recovery_writes():
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_IMAGE,MAX_IMAGE))


def observe(args, env, log, stages):
    protocol = Console(secrets.token_hex(16).encode("ascii"))
    deadline = time.monotonic()+BOOT_TIMEOUT
    with subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=env,preexec_fn=limit_recovery_writes) as guest:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(guest.stdout,selectors.EVENT_READ)
                while time.monotonic()<deadline:
                    if not sel.select(max(0,deadline-time.monotonic())):
                        break
                    block=os.read(guest.stdout.fileno(),min(8192,protocol.cap+1-len(protocol.data)))
                    if not block:
                        break
                    protocol.feed(block)
                    log.write(block)
                    if protocol.sent_at is None and protocol.ready():
                        stages["console_ready"]=True
                        protocol.send(guest.stdin)
                        stages["challenge_sent"]=True
                    if protocol.uname is not None:
                        stages["post_challenge_guest_reply"]=True
                        return protocol.uname
        finally:
            if guest.poll() is None:
                guest.terminate()
                try: guest.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    guest.kill()
                    guest.wait()
    raise ValueError("no valid post-challenge Darwin/arm64 response")

def check_source_pin(actual, expected):
    if re.fullmatch(r"[0-9a-fA-F]{64}",expected) is None or actual!=expected.lower():
        raise ValueError("source digest did not match the independently supplied reference")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,required=True,help="explicit trusted public PureDarwin fixture root")
    parser.add_argument("--expected-sha256",required=True,help="independently obtained pinned image SHA-256; never read a neighboring sidecar")
    args=parser.parse_args()
    root=args.root.expanduser()
    if not root.is_absolute():
        parser.error("--root must be absolute")
    source=root/"guest"/"base.img"
    fw=root/"runtime"
    qemu=fw/"qemu-system-aarch64"
    code=fw/"edk2-aarch64-code.fd"
    variables=fw/"edk2-aarch64-vars.fd"
    folder=Path(tempfile.mkdtemp(prefix="doctor-recovery-evidence-"))
    stages={key:False for key in ("source_pin_matched","copy_verified","console_ready","challenge_sent",
                                  "post_challenge_guest_reply","original_unchanged")}
    result={"profile":"TryPureDarwin guest/base.img (ARM64 native panel base)",
            "status":"not_verified","stages":stages,"guest_uname":None,"expected_arch":"arm64",
            "network":"disabled","application_recovery":"not_tested","omarchy_recovery":"not_tested",
            "guest_ram_mib":GUEST_RAM_MIB,"console_byte_cap":MAX_LOG,"image_byte_cap":MAX_IMAGE,
            "console_log":str(folder/"console.log")}
    initial=None
    try:
        result["recovery_script"]=artifact(Path(__file__),1<<20)
        result["policy_core"]=artifact(CORE,2<<20)
        initial=artifact(source,MAX_IMAGE)
        result["source"]=initial
        check_source_pin(initial["sha256"],args.expected_sha256)
        stages["source_pin_matched"]=True
        result["qemu"]=artifact(qemu,128<<20)
        result["firmware_code"]=artifact(code,128<<20)
        result["firmware_vars_template"]=artifact(variables,128<<20)
        with tempfile.TemporaryDirectory(prefix="doctor-recovery-scratch-") as scratch:
            d=Path(scratch)
            if shutil.disk_usage(d).free < MIN_FREE+initial["bytes"]+result["firmware_vars_template"]["bytes"]:
                raise ValueError("scratch free-space reserve would be exceeded")
            copy=d/"restored.img"
            var=d/"vars.fd"
            shutil.copyfile(source,copy)
            result["copy"]=artifact(copy,MAX_IMAGE)
            if (copy.stat().st_dev,copy.stat().st_ino)==(source.stat().st_dev,source.stat().st_ino) or result["copy"]["sha256"]!=initial["sha256"]:
                raise ValueError("separate image copy failed identity check")
            stages["copy_verified"]=True
            shutil.copyfile(variables,var)
            args=[str(qemu),"-machine","virt,gic-version=3,accel=hvf","-cpu","host","-smp","1",
                  "-m",str(GUEST_RAM_MIB),"-boot","order=c,strict=on",
                  "-drive",f"if=pflash,format=raw,readonly=on,file={code}",
                  "-drive",f"if=pflash,format=raw,file={var}",
                  "-drive",f"if=none,id=root,format=raw,file={copy}",
                  "-device","virtio-blk-pci,drive=root,bootindex=1","-nic","none",
                  "-display","none","-serial","stdio","-monitor","none","-no-reboot"]
            with (folder/"console.log").open("xb") as log:
                result["guest_uname"]=observe(args,dict(os.environ,DYLD_FALLBACK_LIBRARY_PATH=f"{fw}/lib:/usr/lib"),log,stages)
    except (OSError,ValueError,IndexError,subprocess.SubprocessError) as exc:
        result["reason"]=str(exc)
    finally:
        if initial is not None:
            try:
                stages["original_unchanged"]=artifact(source,MAX_IMAGE)==initial
            except (OSError,ValueError):
                pass
        try:
            identity = PASSED if stages["source_pin_matched"] and stages["copy_verified"] else BLOCKED
            boot = PASSED if (result["guest_uname"] and stages["console_ready"]
                             and stages["challenge_sent"] and stages["post_challenge_guest_reply"]) else BLOCKED
            unchanged = PASSED if stages["original_unchanged"] else BLOCKED
            result["boot_smoke_policy"]=decide(identity,boot,unchanged)
            result["full_recovery_policy"]=decide(identity,NOT_TESTED,boot,NOT_TESTED,unchanged)
            if result["boot_smoke_policy"] == "passed":
                result["status"]="passed"
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            result["policy_error"]=str(exc)
        (folder/"receipt.json").write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps(result,indent=2))
    return 0 if result["status"]=="passed" else 2

if __name__=="__main__":
    raise SystemExit(main())
