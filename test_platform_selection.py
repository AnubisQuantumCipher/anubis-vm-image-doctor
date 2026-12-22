"""Cross-target header and host-selection negative controls (not emulation)."""
import struct
import json
from pathlib import Path
import tempfile
from install import validate_target,extract_checked
from qualification import inventory
import zipfile,stat
from unittest.mock import patch
from platform_profile import host, check_binary

def check(ok, label):
    if not ok:
        raise RuntimeError(label)
    print("PASS "+label)

def reject(fn, label):
    try:
        fn()
    except ValueError:
        print("PASS "+label)
    else:
        raise RuntimeError(label)

def elf(machine):
    data=bytearray(64)
    data[:6]=b"\x7fELF\x02\x01"
    struct.pack_into("<H",data,18,machine)
    return bytes(data)

def macho():
    data=bytearray(32)
    data[:4]=b"\xcf\xfa\xed\xfe"
    struct.pack_into("<I",data,4,0x0100000c)
    return bytes(data)

def main():
    targets=(("Linux","aarch64","linux-arm64",elf(183)),
             ("Linux","arm64","linux-arm64",elf(183)),
             ("Linux","x86_64","linux-x86_64",elf(62)),
             ("Darwin","arm64","macos-arm64",macho()))
    for system,cpu,target,binary in targets:
        with patch("platform_profile.platform.system",return_value=system),patch("platform_profile.platform.machine",return_value=cpu):
            check(host()==target,"platform normalization "+system+"/"+cpu)
            check_binary(binary)
            print("PASS matching binary header "+target)
            for wrong in (elf(62),elf(183),macho(),b"not a binary"):
                if wrong!=binary:
                    reject(lambda:check_binary(wrong),"wrong architecture or format refused "+target)
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        names={"image-verdict-core","gpt-header-core","gpt-partitions-core",
               "protective-mbr-core","assurance-policy-core"}
        identity={"platform":"linux-arm64","native_sha256":dict.fromkeys(names,"0"*64)}
        (root/"release-identity.json").write_text(json.dumps(identity))
        for name in names:
            (root/name).write_bytes(elf(183))
        with patch("platform_profile.platform.system",return_value="Linux"),patch("platform_profile.platform.machine",return_value="aarch64"):
            validate_target(root,"linux-arm64")
            print("PASS installer preflight accepts matching native headers")
            reject(lambda:validate_target(root,"linux-x86_64"),"installer preflight refuses wrong platform")
            (root/"gpt-header-core").write_bytes(elf(62))
            reject(lambda:validate_target(root,"linux-arm64"),"installer preflight refuses mixed native architecture")
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        payload=root/"payload.zip"
        def make_archive(member):
            with zipfile.ZipFile(payload,"w") as z:
                info=zipfile.ZipInfo(member)
                info.external_attr=(stat.S_IFREG|0o644)<<16
                z.writestr(info,b"x")
        make_archive("build-adapter/replay.py")
        dest=root/"dest";dest.mkdir()
        extract_checked(payload,dest)
        check((dest/"build-adapter/replay.py").read_bytes()==b"x","installer accepts declared build adapter directory")
        make_archive("arbitrary/replay.py")
        reject(lambda:extract_checked(payload,dest),"installer rejects unrelated nested directory")
        with patch("qualification.validate_release"):
            check(inventory(dest)["files"][0]["path"]=="build-adapter/replay.py","sealer accepts declared build adapter directory")
            (dest/"unexpected").mkdir()
            reject(lambda:inventory(dest),"sealer rejects unrelated nested directory")
    for system,cpu in (("Linux","riscv64"),("Darwin","x86_64"),("Windows","arm64")):
        with patch("platform_profile.platform.system",return_value=system),patch("platform_profile.platform.machine",return_value=cpu):
            reject(host,"unsupported operating system and CPU refused")
if __name__=="__main__":
    main()
