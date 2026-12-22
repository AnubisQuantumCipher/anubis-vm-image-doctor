"""Cross-profile orchestration controls (no guest execution in these unit tests)."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
import recovery_engine as engine
from normal_recovery import GUEST_CODE
from uefi_recovery import UEFI_CODE
from secureboot_recovery import SECURE_CODE
from release_spec import validate_shared_recovery

def check(ok,label):
    if not ok:
        raise RuntimeError(label)
    print("PASS "+label)

def rejected(fn,label):
    try:
        fn()
    except (ValueError, OSError, RuntimeError):
        print("PASS "+label)
    else:
        raise RuntimeError("accepted: "+label)

def evidence_gate_controls():
    sources = ("recovery_engine.py", "linux_recovery.py", "normal_recovery.py",
               "uefi_recovery.py", "secureboot_recovery.py", "app_recovery.py",
               "sqlite_guest.py", "assurance.py", "qcow_check.py", "bundle.py",
               "native_runtime.py", "release_identity.py", "doctor.py")
    by_path = {n:{"sha256":hashlib.sha256(Path(n).read_bytes()).hexdigest()} for n in sources}
    archived={"doctor.py":"evidence/doctor-v038.txt","recovery_engine.py":"evidence/recovery_engine-v038.txt","bundle.py":"evidence/bundle-v041.txt","linux_recovery.py":"evidence/linux_recovery-v041.txt"}
    by_path.update({n:{"sha256":hashlib.sha256(Path(n).read_bytes()).hexdigest()} for n in archived.values()})
    history = Path("evidence")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ev = root/"evidence"
        ev.mkdir()
        docs = ("normal-boot-smoke.json", "uefi-boot-smoke.json", "secure-boot-smoke.json",
                "sqlite-recovery-smoke.json", "real-image-build-reference.json")
        for name in docs:
            (ev/name).write_bytes((history/name).read_bytes())
        runs = {n:json.loads((ev/f).read_text()) for n,f in zip(("bios","uefi","secure"),docs)}
        app = json.loads((ev/docs[3]).read_text())
        runs.update({"sqlite-positive":app["positive"],"sqlite-negative":app["negative"]})
        native = json.loads((ev/docs[4]).read_text())["linux_native_identity"]["native_sha256"]
        fixture = {"sources":{n:by_path[archived.get(n,n)]["sha256"] for n in sources},
                   "tested_platform":"Debian 13 x86-64","native_policy_sha256":native["assurance-policy-core"],
                   "runs":runs,"exit_codes":dict.fromkeys(runs,0)}
        fixture["exit_codes"]["sqlite-negative"] = 3
        record = ev/"recovery-engine-validation.json"
        def write(value):
            record.write_text(json.dumps(value))
        write(fixture)
        validate_shared_recovery(root,by_path)
        print("PASS shared recovery evidence gate complete fixture")
        for change,label in (("source","source substitution"),("missing","missing profile"),
                             ("pin","wrong fixture pin"),("negative","false application pass")):
            bad=copy.deepcopy(fixture)
            if change=="source":
                bad["sources"]["recovery_engine.py"]="0"*64
            elif change=="missing":
                del bad["runs"]["uefi"]
            elif change=="pin":
                bad["runs"]["bios"]["source_sha256"]="0"*64
            else:
                bad["runs"]["sqlite-negative"]["sqlite_application_recovery"]="passed"
            write(bad)
            rejected(lambda:validate_shared_recovery(root,by_path),"shared recovery evidence refuses "+label)


def main():
    a=SimpleNamespace(qemu=Path("/tool/qemu"),firmware_dir=Path("/firmware"),bios=Path("/firmware/bios"),
          expected_sha256="a"*64,guest_manifest_sha256="b"*64,ovmf_code_sha256="c"*64,
          ovmf_vars_sha256="d"*64,sqlite_manifest_sha256="e"*64,service_manifest_sha256="f"*64)
    nonce="a"*48
    boot=f"IMAGE-DOCTOR-BOOT {nonce} Linux x86_64\n"
    fw=f"IMAGE-DOCTOR-FIRMWARE {nonce} UEFI\n"
    secure=f"IMAGE-DOCTOR-SECUREBOOT {nonce} ENABLED\n"
    app=f"IMAGE-DOCTOR-APP {nonce} PASS\n"
    files=f"IMAGE-DOCTOR-FILES {nonce} PASS\n"
    sqlite=f"IMAGE-DOCTOR-SQLITE {nonce} PASSED\n"
    service=f"IMAGE-DOCTOR-SERVICE {nonce} PASSED\n"
    for profile in engine.PROFILES:
        cmd=engine.command_line(a,profile)
        disk_arg="file=disk.raw,format=raw,if=none,id=root" if profile.architecture=="aarch64" else "file=disk.raw,format=raw,if=virtio"
        seed_arg="file=seed.iso,format=raw,if=none,readonly=on,id=seed" if profile.architecture=="aarch64" else "file=seed.iso,format=raw,media=cdrom,readonly=on"
        check(cmd[cmd.index("-nic")+1]=="none" and cmd[cmd.index("-monitor")+1]=="none" and
              disk_arg in cmd and seed_arg in cmd,
              "shared recovery isolation "+profile.firmware+(" sqlite" if profile.sqlite else " service" if profile.service else ""))
        check(("driver=cfi.pflash01,property=secure,value=on" in cmd)==(profile.firmware=="secure" and profile.architecture=="x86_64"),
              "shared recovery secure enforcement "+profile.command)
        expected_boot=boot.replace("x86_64","aarch64") if profile.architecture=="aarch64" else boot
        console=(expected_boot+(fw if profile.firmware!="bios" else "")+
                 (secure if profile.firmware=="secure" else "")+app+files+
                 (sqlite if profile.sqlite else "")+(service if profile.service else "")).encode()
        report=engine.initial_report(profile)
        check(engine.observe(a,profile,[{}],{"checks":[{}]},console,0,nonce,report)==0
              and report[profile.policy]=="passed" and report["full_recovery_policy"]=="incomplete",
              "shared recovery profile only "+profile.command)
        report=engine.initial_report(profile)
        check(engine.observe(a,profile,[{}],{"checks":[{}]},console,1,nonce,report)==3,
              "shared recovery nonzero exit refused "+profile.command)
        report=engine.initial_report(profile)
        check(engine.observe(a,profile,[{}],{"checks":[{}]},b"",0,nonce,report)==2,
              "shared recovery missing guest response refused "+profile.command)
    for template in (GUEST_CODE,UEFI_CODE,SECURE_CODE):
        for placeholder in ("NONCE_PLACEHOLDER","MANIFEST_PLACEHOLDER"):
            rendered=engine.render_guest(template,nonce,[{"path":"/"+placeholder}])
            check(rendered.count("/"+placeholder)==1,"shared recovery literal path preserved")
            compile(rendered,"guest","exec")
    rows=[(Path("disk"),"a"*64,1),(Path("code"),"b"*64,2),(Path("vars"),"c"*64,3)]
    report=engine.initial_report(engine.UEFI)
    with patch("recovery_engine.unchanged",side_effect=[ValueError("disk changed"),None,None]) as verify:
        rejected(lambda:engine.verify_originals(rows,report,engine.UEFI),
                 "shared recovery changed source fails closed")
        check(verify.call_count==3 and report["original_unchanged"]!="passed" and
              report["firmware_inputs_unchanged"]!="passed","shared recovery verifies all originals on error")
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        a.scratch_dir=root;a.seed_tool=Path("/seed");a.seed_tool_sha256="a"*64
        a.qemu_sha256="b"*64;a.image=Path("/image")
        report=engine.initial_report(engine.BIOS)
        with patch("recovery_engine.pinned_tool",return_value=1),patch("recovery_engine.stage",return_value=1),\
             patch("recovery_engine.unchanged") as verify,patch("recovery_engine.run_guest") as guest:
            def seed_error(*args):
                raise ValueError("seed failed")
            rejected(lambda:engine.execute_guest(a,engine.BIOS,[],None,seed_error,report),
                     "shared recovery seed failure blocked")
            check(verify.call_count==1 and not guest.called and report["original_unchanged"]=="passed",
                  "shared recovery rechecks source even on seed failure")
        check(not list(root.iterdir()),"shared recovery removes failed scratch copy")
    evidence_gate_controls()
    with patch("recovery_engine.sys.platform","darwin"):
        rejected(lambda:engine.validate_resources(a,engine.BIOS),"shared recovery wrong platform refused")

if __name__=="__main__":
    main()
