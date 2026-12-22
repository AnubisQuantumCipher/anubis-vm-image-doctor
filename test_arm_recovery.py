"""ARM-specific response, host and command controls; actual boot evidence separate."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from arm_recovery import arm_responses,guest_code
from recovery_engine import ARM_SERVICE,SERVICE,firmware_sizes,command_line,validate_resources,parser

def check(ok,label):
    if not ok:
        raise RuntimeError(label)
    print("PASS "+label)

def main():
    nonce="a"*48
    boot=f"IMAGE-DOCTOR-BOOT {nonce} Linux aarch64\n"
    fw=f"IMAGE-DOCTOR-FIRMWARE {nonce} UEFI\n"
    secure=f"IMAGE-DOCTOR-SECUREBOOT {nonce} ENABLED\n"
    app=f"IMAGE-DOCTOR-APP {nonce} PASS\n"
    files=f"IMAGE-DOCTOR-FILES {nonce} PASS\n"
    service=f"IMAGE-DOCTOR-SERVICE {nonce} PASSED\n"
    console=(boot+fw+secure+app+files+service).encode()
    check(set(arm_responses(console,nonce).values())=={"passed"},"ARM64 fresh ordered secure service response")
    check(arm_responses(console.replace(b"aarch64",b"x86_64"),nonce)["boot"]=="not_observed","ARM64 refuses x86 architecture response")
    check(arm_responses(console.replace(b"PASSED",b"FAILED"),nonce)["service"]=="failed","ARM64 incorrect service data rejected")
    check(arm_responses(console.replace(b"ENABLED",b"DISABLED"),nonce)["secure"]=="failed","ARM64 disabled Secure Boot rejected")
    for data in ((service+boot+fw+secure+app+files).encode(),console+service.encode(),
                 console.replace(nonce.encode(),b"0"*48),console.replace(fw.encode(),b"")):
        check(arm_responses(data,nonce)["service"]!="passed","ARM64 stale duplicate premature or missing stage refused")
    profile={"schema":1,"unit":"demo.service","port":18672,"checks":[{"path":"/SERVICE_PROFILE_PLACEHOLDER","bytes":3,"sha256":"a"*64}]}
    script=guest_code(nonce,[{"path":"/SERVICE_PROFILE_PLACEHOLDER","bytes":1,"sha256":"a"*64}],profile)
    check('with open("/dev/ttyAMA0","w")' in script and 'with open("/dev/ttyS0","w")' not in script,
          "ARM64 guest uses actual ARM serial console")
    check(script.count("/SERVICE_PROFILE_PLACEHOLDER")==2,"ARM64 guest literal data preserved")
    compile(script,"guest","exec")
    print("PASS ARM64 generated guest verifier parses")
    check(firmware_sizes(ARM_SERVICE)==(64<<20,64<<20) and sum(firmware_sizes(SERVICE))==4<<20,
          "ARM64 independent AAVMF flash geometry")
    a=SimpleNamespace(qemu=Path("/qemu"),firmware_dir=Path("/firmware"))
    cmd=command_line(a,ARM_SERVICE)
    check("virt,accel=tcg,gic-version=3" in cmd and "driver=cfi.pflash01,property=secure,value=on" not in cmd,
          "ARM64 virt machine does not assume x86 SMM")
    check("virtio-blk-pci,drive=root,bootindex=1" in cmd and "virtio-blk-pci,drive=seed" in cmd
          and cmd[cmd.index("-nic")+1]=="none","ARM64 isolated boot and read-only seed devices")
    check("--aavmf-code" in parser(ARM_SERVICE).format_help() and "--ovmf-code" not in parser(ARM_SERVICE).format_help(),
          "ARM64 explicit firmware arguments")
    with patch("recovery_engine.sys.platform","linux"),patch("recovery_engine.os.uname",return_value=SimpleNamespace(machine="x86_64")):
        try:validate_resources(a,ARM_SERVICE)
        except ValueError:print("PASS ARM64 wrong host refused")
        else:raise RuntimeError("cross host accepted")


if __name__=="__main__":
    main()
