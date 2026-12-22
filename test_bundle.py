"""Portable acceptance and negative tests (assertions survive python -O)."""
import hashlib
import json
import os
import plistlib
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from bundle import capture, canonical, Invalid

def check(ok, name):
    if not ok:
        raise RuntimeError(name)
    print("PASS "+name)

def denied(root, disks, required, name):
    try:
        capture(root, disks, required)
    except (ValueError, OSError):
        print("PASS "+name)
        return
    raise RuntimeError("unexpected acceptance: "+name)

def qcow(path, backing, fmt=b"raw"):
    data = bytearray(512)
    ref = backing.encode()
    struct.pack_into(">4sIQIIQI", data, 0, b"QFI\xfb", 3, 160, len(ref), 9, 4096, 0)
    struct.pack_into(">I", data, 100, 104)
    struct.pack_into(">II", data, 104, 0xe2792aca, len(fmt))
    data[112:112+len(fmt)] = fmt
    data[160:160+len(ref)] = ref
    path.write_bytes(data)

def main():
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        root = work/"vm"
        root.mkdir()
        (root/"disk.raw").write_bytes(b"raw"*100)
        (root/"config.plist").write_text("configuration")
        (root/"firmware.fd").write_bytes(b"firmware")
        (root/"empty").mkdir()
        qcow(root/"overlay.qcow2","disk.raw")
        disks = [{"path":"overlay.qcow2","format":"qcow2"}]
        required = ["config.plist","firmware.fd"]
        manifest = capture(root,disks,required)
        check(manifest["dependencies"] == [{"path":"disk.raw","format":"raw","backing":None},
             {"path":"overlay.qcow2","format":"qcow2","backing":"disk.raw"}], "bundle declared dependency closure")
        check("empty/" in manifest["directories"], "bundle empty directory inventory")
        pinned = work/"manifest.json"
        pinned.write_bytes(canonical(manifest))
        pin = hashlib.sha256(pinned.read_bytes()).hexdigest()
        copied = work/"copy"
        shutil.copytree(root,copied)
        def run(expected=pin):
            p = subprocess.run([sys.executable,"doctor.py","bundle-verify",str(copied),
                "--manifest",str(pinned),"--expected-manifest-sha256",expected],capture_output=True,text=True)
            return p.returncode,json.loads(p.stdout)
        code, report = run()
        check(code==0 and report["bundle_policy"]=="passed" and report["full_recovery_policy"]=="incomplete",
              "bundle pinned copy passed but recovery incomplete")
        (copied/"firmware.fd").write_bytes(b"damaged!")
        check(run()[0]==3,"bundle changed firmware rejected")
        (copied/"firmware.fd").unlink()
        check(run()[0]!=0,"bundle missing firmware refused")
        shutil.copy2(root/"firmware.fd",copied/"firmware.fd")
        (copied/"extra").write_text("extra")
        check(run()[0]==3,"bundle extra member rejected")
        (copied/"extra").unlink()
        check(run("0"*64)[0]!=0,"bundle wrong manifest pin refused")
        (copied/"disk.raw").unlink()
        check(run()[0]!=0,"bundle missing backing refused")
        (copied/"disk.raw").symlink_to(root/"disk.raw")
        denied(copied,disks,required,"bundle symlink refused")
        (copied/"disk.raw").unlink()
        shutil.copy2(root/"disk.raw",copied/"disk.raw")
        for target in ("../disk.raw","/disk.raw","https://example.com/file"):
            qcow(copied/"overlay.qcow2",target)
            denied(copied,disks,required,"bundle escaped or remote backing refused "+target.split(":")[0])
        qcow(copied/"overlay.qcow2","overlay.qcow2",b"qcow2")
        denied(copied,disks,required,"bundle backing cycle refused")
        qcow(copied/"overlay.qcow2","disk.raw",b"qcow2")
        denied(copied,disks,required,"bundle backing format mismatch refused")
        qcow(copied/"overlay.qcow2","disk.raw")
        data=bytearray((copied/"overlay.qcow2").read_bytes())
        struct.pack_into(">Q",data,72,4)
        (copied/"overlay.qcow2").write_bytes(data)
        denied(copied,disks,required,"bundle external data feature refused")
        check(canonical(capture(root,disks,required))==pinned.read_bytes(),"bundle original unchanged")
        from utm_preflight import inspect_utm
        utm=work/"example.utm"; utm.mkdir(); (utm/"Data").mkdir()
        (utm/"Data"/"disk.raw").write_bytes(b"raw")
        config={"ConfigurationVersion":4,"Backend":"Apple","Drive":[{"Identifier":"A","ImageName":"disk.raw"}]}
        def write_config():
            (utm/"config.plist").write_bytes(plistlib.dumps(config))
        write_config()
        r=inspect_utm(utm)
        check(r["configured_drive_presence"]=="passed" and r["full_recovery_policy"]=="incomplete","UTM drive presence separated from recovery")
        config["Drive"].append({"Identifier":"B"})
        write_config()
        check(inspect_utm(utm)["configured_drive_presence"]=="incomplete","UTM removable drive blocked")
        config["Drive"][1]["ImageName"]="missing.raw"
        write_config()
        check(inspect_utm(utm)["configured_drive_presence"]=="failed","UTM missing configured drive rejected")
        config["Drive"][1]["ImageName"]="../disk.raw"
        write_config()
        try:
            inspect_utm(utm)
        except ValueError:
            print("PASS UTM unsafe configured path refused")
        else:
            raise RuntimeError("unsafe UTM path accepted")
if __name__=="__main__":
    main()
