"""Bounded multi-disk policy and fresh mounted-data evidence."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import copy
from multidisk_recovery import bundle_bind,data_profile,mount_response,seed_for,finish
from recovery_engine import SERVICE,ARM_SERVICE
from qualify_recovery import STAGE_KEYS
from assurance import PASSED,FAILED,NOT_TESTED

def check(ok,label):
    if not ok:raise RuntimeError(label)
    print("PASS "+label)

def refused(fn,label):
    try:fn()
    except (ValueError,OSError,RuntimeError):print("PASS "+label)
    else:raise RuntimeError(label)

def main():
    root=Path("/bundle")
    a=SimpleNamespace(bundle_root=root,image=root/"system.raw",ovmf_code=root/"firmware/code.fd",
         ovmf_vars=root/"firmware/vars.fd",data_member="data/disk.qcow2",expected_sha256="1"*64,
         ovmf_code_sha256="2"*64,ovmf_vars_sha256="3"*64,data_logical_sha256="4"*64,ext_copy_budget_gib=4)
    m={"files":[{"path":p,"sha256":c*64,"bytes":100} for p,c in
          (("system.raw","1"),("firmware/code.fd","2"),("firmware/vars.fd","3"),("data/disk.qcow2","5"),("data/base.raw","4"))],
       "required":["firmware/code.fd","firmware/vars.fd"],
       "disks":[{"path":"system.raw","format":"raw"},{"path":"data/disk.qcow2","format":"qcow2"}],
       "dependencies":[{"path":n} for n in ("system.raw","data/disk.qcow2","data/base.raw")]}
    m["files"][1]["bytes"]=3653632;m["files"][2]["bytes"]=540672
    check(bundle_bind(a,m)[0]=="qcow2","multidisk exact role-bound manifest")
    for desc,modify in (("third disk",lambda v:v["disks"].append({"path":"other","format":"raw"})),
        ("firmware omission",lambda v:v["required"].pop()),("role substitution",lambda v:v["files"][0].update(sha256="0"*64)),
        ("external dependency",lambda v:v["dependencies"].append({"path":"other"})),
        ("oversized data",lambda v:v["files"][-1].update(bytes=2<<30))):
        bad=copy.deepcopy(m);modify(bad)
        refused(lambda:bundle_bind(a,bad),"multidisk refuses "+desc)
    refused(lambda:data_profile([{"path":"/var/lib/unrelated.sqlite"}]),"multidisk selected mounted data required")
    data_profile([{"path":"/var/lib/image-doctor-data/ledger.sqlite"}])
    nonce="a"*48
    files=f"IMAGE-DOCTOR-FILES {nonce} PASS\n";service=f"IMAGE-DOCTOR-SERVICE {nonce} PASSED\n"
    mount=f"IMAGE-DOCTOR-DATA-MOUNT {nonce} PASSED\n"
    for payload,status,label in ((files+service+mount,"passed","ordered mount response"),(mount+files+service,"not_observed","premature mount refused"),(files+service+mount+mount,"not_observed","duplicate mount refused"),(files+service+mount.replace(nonce,"b"*48),"not_observed","stale mount refused"),(files+service+mount.replace("PASSED","FAILED"),"failed","wrong mount refused"),(files+mount,"not_observed","missing service refused")):
        check(mount_response(payload.encode(),nonce)==status,"multidisk "+label)
    for profile in (SERVICE,ARM_SERVICE):
        with patch("multidisk_recovery.create_seed") as build:
            seed_for(profile)(Path("."),nonce,[],{"checks":[]},"tool")
            source=build.call_args.args[2];compile(source,"guest","exec")
            check("/dev/disk/by-id/virtio-doctor-data" in source and "os.path.ismount" in source and "before.st_dev!=device.st_rdev" in source,"multidisk generated distinct block probe "+profile.architecture)
    states=dict.fromkeys(STAGE_KEYS,PASSED)
    check(finish({},states)[0]==0,"multidisk native final accept only full observations")
    for key in STAGE_KEYS:
        missing=dict(states);missing[key]=NOT_TESTED
        check(finish({},missing)[0]==2,"multidisk native refuses absent "+key)
    wrong=dict(states);wrong["applications_verified"]=FAILED
    check(finish({},wrong)[0]==3,"multidisk native wrong data rejected")
if __name__=="__main__":main()
