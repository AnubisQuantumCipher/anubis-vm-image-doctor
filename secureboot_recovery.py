"""Trusted pinned Linux x86-64 Secure Boot (OVMF SMM) recovery profile."""
from recovery_engine import SECURE, create_seed, render_guest, cli as recovery_cli, CODE_BYTES, VARS_BYTES
from normal_recovery import GUEST_CODE, load_manifest, file_response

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
    create_seed(work,nonce,render_guest(SECURE_CODE,nonce,manifest),tool)

def cli(argv):
    return recovery_cli(argv,SECURE,make_seed)
