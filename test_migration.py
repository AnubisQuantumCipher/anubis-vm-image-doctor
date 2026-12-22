"""Physical identity and configuration-derived migration controls."""
import os
from pathlib import Path
import plistlib
import shutil
import tempfile
from migration import audit,migration_capture,verify_migration

def check(ok,label):
    if not ok: raise RuntimeError(label)
    print("PASS "+label)

def refused(fn,label):
    try:
        fn()
    except (OSError,ValueError,RuntimeError):
        print("PASS "+label)
    else:
        raise RuntimeError(label)

def config(root,names):
    cfg={"ConfigurationVersion":4,"Backend":"QEMU",
         "QEMU":{"UEFIBoot":True,"TPMDevice":False,"AdditionalArguments":[]},
         "Drive":[{"Identifier":str(i),"ImageName":n} for i,n in enumerate(names)]}
    (root/"config.plist").write_bytes(plistlib.dumps(cfg))

def main():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp).resolve(); a=root/"first.utm";b=root/"second.utm"
        (a/"Data").mkdir(parents=True)
        (a/"Data/disk.raw").write_bytes(b"raw test fixture")
        (a/"Data/efi_vars.fd").write_bytes(b"firmware")
        config(a,["disk.raw"])
        shutil.copytree(a,b)
        check(audit([a,b])["audit_policy"]=="passed","migration independent physical VM objects")
        check(migration_capture(a)==migration_capture(b),"migration identical exact copied bundle")
        report=audit([a,a])
        check(report["audit_policy"]=="failed" and report["duplicate_bundle_roots"]==[[0,1]],"migration same VM directory twice refused")
        (b/"Data/disk.raw").unlink()
        os.link(a/"Data/disk.raw",b/"Data/disk.raw")
        report=audit([a,b])
        check(report["audit_policy"]=="failed" and any(x[0]["member"]=="Data/disk.raw" for x in report["shared_physical_members"]),"migration shared hardlinked disk detected")
        os.link(a/"Data/disk.raw",a/"Data/alias.raw")
        config(a,["disk.raw","alias.raw"])
        check(audit([a])["duplicate_configured_drive_slots"]==[{"bundle":0,"slots":[0,1]}],"migration duplicate physical drive slots detected")
        refused(lambda:migration_capture(a),"migration duplicate configured identity refuses capture")
        (a/"Data/alias.raw").unlink();config(a,["disk.raw"])
        (b/"Data/efi_vars.fd").unlink()
        refused(lambda:migration_capture(b),"migration missing EFI dependency refuses capture")
        status,result=verify_migration(b,migration_capture(a))
        check(status==3 and result["differences"]["missing"]["sample"]==["Data/efi_vars.fd"],"migration reports exact missing configured member")
        check(audit([b])["audit_policy"]=="failed","migration missing configured resource audit fails")
        (b/"Data/efi_vars.fd").write_bytes(b"different firmware")
        check(migration_capture(a)!=migration_capture(b),"migration altered firmware mismatch")
        (b/"Data/disk.raw").unlink();(b/"Data/disk.raw").symlink_to(a/"Data/disk.raw")
        refused(lambda:audit([a,b]),"migration symlink refuses traversal")
        refused(lambda:audit([a]*17),"migration bounded selected roots")
if __name__=="__main__":main()
