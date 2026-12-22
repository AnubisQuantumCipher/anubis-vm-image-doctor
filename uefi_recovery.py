"""Trusted pinned Linux x86-64 UEFI (OVMF) recovery profile; Secure Boot not qualified."""
from recovery_engine import UEFI, create_seed, render_guest, cli as recovery_cli, CODE_BYTES, VARS_BYTES
from linux_recovery import responses
from normal_recovery import GUEST_CODE, load_manifest, file_response

UEFI_CODE=GUEST_CODE.replace('    if hashlib.sha256(b"abc")',
    '    send("IMAGE-DOCTOR-FIRMWARE "+nonce+(" UEFI" if os.path.isdir("/sys/firmware/efi") else " BIOS"))\n    if hashlib.sha256(b"abc")')

def firmware_response(console,nonce):
    lines=[line.strip() for line in console.decode("utf-8","replace").splitlines()]
    b="IMAGE-DOCTOR-BOOT "+nonce+" Linux x86_64"
    a="IMAGE-DOCTOR-APP "+nonce+" PASS"
    good="IMAGE-DOCTOR-FIRMWARE "+nonce+" UEFI"
    bad="IMAGE-DOCTOR-FIRMWARE "+nonce+" BIOS"
    boot,app=responses(console,nonce)
    indices=[i for i,line in enumerate(lines) if line in (good,bad)]
    if not boot or not app or len(indices)!=1 or not lines.index(b)<indices[0]<lines.index(a):
        return "not_observed"
    return "passed" if lines[indices[0]]==good else "failed"

def make_seed(work,nonce,manifest,tool):
    create_seed(work,nonce,render_guest(UEFI_CODE,nonce,manifest),tool)

def cli(argv):
    return recovery_cli(argv,UEFI,make_seed)
