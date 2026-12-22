"""Selected two-disk Linux service recovery, pinned bundle, no original changes."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time

from assurance import PASSED, FAILED, BLOCKED, NOT_TESTED, decide, checker_status
from bundle import DIR, FILE, HEX, load_manifest, need, signature
from linux_recovery import fingerprint, run_guest, RESERVE, MAX_IMAGE
from native_runtime import identity
from normal_recovery import load_manifest as guest_manifest
from qcow_check import pinned_tool, validate_report
from bounded_bundle import verified_bundle, Mismatch
from qualify_recovery import (BoundedReceipt, STAGE_KEYS, final_decision, inspect_states,
                             inspect_backup, observe_guest)
from recovery_engine import (SERVICE, ARM_SERVICE, parser, validate_resources, initial_report,
                             execute_guest, observe, create_seed, firmware_sizes)
from service_recovery import load_service_manifest, guest_code as x86_code

MAX_DATA = 1 << 30
MOUNT = "/var/lib/image-doctor-data"

def data_profile(manifest):
    need(any(r["path"].startswith(MOUNT+"/") for r in manifest),"selected mounted application data file required")

def mount_response(console,nonce):
    lines=[line.strip() for line in console.decode("utf-8","replace").splitlines()]
    prefix="IMAGE-DOCTOR-DATA-MOUNT "+nonce+" "
    matches=[(i,l[len(prefix):]) for i,l in enumerate(lines) if l.startswith(prefix)]
    files="IMAGE-DOCTOR-FILES "+nonce+" PASS"
    service="IMAGE-DOCTOR-SERVICE "+nonce+" PASSED"
    if len(matches)!=1 or lines.count(files)!=1 or lines.count(service)!=1 or not lines.index(files)<lines.index(service)<matches[0][0]:
        return "not_observed"
    return {"PASSED":"passed","FAILED":"failed"}.get(matches[0][1],"not_observed")

def seed_for(profile):
    def seed(work,nonce,manifest,service,tool):
        if profile==ARM_SERVICE:
            from arm_recovery import guest_code
        else:
            guest_code=x86_code
        source=guest_code(nonce,manifest,service)
        marker="            before=os.fstat(child)"
        need(source.count(marker)==1,"guest file reader template changed")
        source=source.replace(marker,marker+"""
            if name.startswith("/var/lib/image-doctor-data/"):
                device=os.stat("/dev/disk/by-id/virtio-doctor-data")
                if not stat.S_ISBLK(device.st_mode) or before.st_dev!=device.st_rdev:
                    return False""")
        source += """
    try:
        mount="/var/lib/image-doctor-data"
        dev=os.stat(mount).st_dev
        distinct=(os.path.ismount(mount) and dev!=os.stat("/").st_dev
                  and os.stat("/dev/disk/by-id/virtio-doctor-data").st_rdev==dev)
    except OSError:
        distinct=False
    send("IMAGE-DOCTOR-DATA-MOUNT "+nonce+(" PASSED" if distinct else " FAILED"))
"""
        create_seed(work,nonce,source,tool)
    return seed

def bundle_bind(a,expected,profile=SERVICE):
    """Explicit bounded layout: system raw, second raw or QCOW2, two firmware files."""
    rows={r["path"]:r for r in expected["files"]}
    need(len(rows)==len(expected["files"]),"duplicate bundle manifest members")
    system="system.raw"
    data=a.data_member
    need(data in ("data/disk.raw","data/disk.qcow2"),"unsupported data disk path")
    fmt="raw" if data.endswith(".raw") else "qcow2"
    need(sorted(expected["disks"],key=lambda r:r["path"])==
         [{"path":data,"format":fmt},{"path":system,"format":"raw"}],
         "exactly two role-bound disks required")
    fw=("firmware/code.fd","firmware/vars.fd")
    need(set(fw)<=set(expected["required"]),"firmware not explicitly required")
    need({system,data,*fw}<=set(rows),"missing role-bound member")
    need(all(r["path"]==system or r["path"].startswith("data/") for r in expected["dependencies"]),
         "unexpected backing dependency")
    need(a.image==a.bundle_root/system and a.ovmf_code==a.bundle_root/fw[0] and
         a.ovmf_vars==a.bundle_root/fw[1],"system and firmware paths must identify bundle members")
    need((rows[system]["sha256"],rows[fw[0]]["sha256"],rows[fw[1]]["sha256"])==
         (a.expected_sha256,a.ovmf_code_sha256,a.ovmf_vars_sha256),"role digest differs from bundle manifest")
    need(HEX.fullmatch(a.data_logical_sha256) is not None,"invalid independent data digest")
    data_members={r["path"] for r in expected["dependencies"] if r["path"].startswith("data/")}
    need(set(rows)=={system,*fw,*data_members},"unexpected member outside selected two-disk roles")
    need(0<rows[system]["bytes"]<=MAX_IMAGE,"system disk exceeds recovery budget")
    need(tuple(rows[n]["bytes"] for n in fw)==firmware_sizes(profile),"firmware geometry differs from selected profile")
    need(all(0<r["bytes"]<=MAX_DATA for n,r in rows.items() if n.startswith("data/")),"data member exceeds budget")
    need(sum(r["bytes"] for r in rows.values())<=a.ext_copy_budget_gib<<30,"declared bundle exceeds copy budget")
    return fmt,rows

def inspect_data(a,path):
    from doctor import main
    args=[str(path),"--json","--profile","standalone-ext","--expected-sha256",a.data_logical_sha256,
          "--e2fsck",str(a.e2fsck),"--ext-copy-budget-gib",str(a.ext_copy_budget_gib),
          "--ext-timeout-seconds",str(a.ext_timeout_seconds),"--ext-scratch-dir",str(a.scratch_dir)]
    with BoundedReceipt() as stream,contextlib.redirect_stdout(stream):
        rc=main(args)
        data=json.loads(stream.getvalue())
    return rc,data

def prepare_data(a,expected,fmt,root,work,report,deadline):
    if fmt=="raw":
        target=root/a.data_member
    else:
        tool=pinned_tool(a.qemu_img,a.qemu_img_sha256)
        layers=[r["path"] for r in expected["dependencies"] if r["format"]=="qcow2"]
        need(1<=len(layers)<=64,"invalid data backing chain")
        deadline=min(deadline,time.monotonic()+a.ext_timeout_seconds)
        for layer in layers:
            need(signature(os.stat(a.qemu_img,follow_symlinks=False))==tool,"qemu-img changed")
            with (root/layer).open("rb") as f:
                header=f.read(32)
            need(len(header)==32 and 0<struct.unpack_from(">Q",header,24)[0]<=MAX_DATA,"data virtual capacity exceeds budget")
            remaining=deadline-time.monotonic()
            need(remaining>0,"QCOW2 check deadline")
            output,code=run_guest([str(a.qemu_img),"check","-f","qcow2","--output=json","./"+layer],root,remaining)
            result=validate_report(output,code)
            report["container_checks"].append({"member":layer,"status":result,"exit_code":code,
                                                "output_sha256":hashlib.sha256(output).hexdigest()})
            need(result=="passed","QCOW2 consistency check did not pass")
        target=work/"materialized-data.raw"
        need(shutil.disk_usage(work).free>=MAX_DATA+RESERVE,"data materialization scratch reserve")
        remaining=deadline-time.monotonic()
        need(remaining>0,"QCOW2 conversion deadline")
        output,code=run_guest([str(a.qemu_img),"convert","-f","qcow2","-O","raw","./"+a.data_member,str(target)],root,remaining)
        need(code==0 and pinned_tool(a.qemu_img,a.qemu_img_sha256)==tool,"QCOW2 materialization failed")
        verified_bundle(root,expected,a.ext_copy_budget_gib<<30,deadline)
    fd=os.open(target,FILE)
    try:
        info=os.fstat(fd)
        need(0<info.st_size<=MAX_DATA,"data logical capacity outside qualified profile")
        need(fingerprint(fd,info)==a.data_logical_sha256,"data logical SHA-256 mismatch")
    finally:
        os.close(fd)
    return target

def qualify(a,profile):
    report={"schema_version":1,"scope":"selected_two_disk_linux_service_recovery",
            "architecture":profile.architecture,"build_id":None,"manifest_sha256":a.bundle_manifest_sha256,
            "bundle_identity":"not_tested","source_unchanged":"not_tested",
            "data_mount":"not_tested","data_logical_sha256":a.data_logical_sha256,
            "network":"disabled","original_disposal_authorized":False,"full_recovery_policy":"incomplete",
            "guest_launch_attempted":False,"guest":None,"container_checks":[],"errors":[]}
    states=dict.fromkeys(STAGE_KEYS,NOT_TESTED)
    before=None;expected=None;deadline=time.monotonic()+getattr(a,"bundle_timeout_seconds",900)
    try:
        need(a.bundle_root.is_absolute() and a.scratch_dir.is_absolute(),"absolute bundle and scratch required")
        need(not a.scratch_dir.resolve().is_relative_to(a.bundle_root.resolve()),"scratch must be outside source bundle")
        need(1<=a.ext_copy_budget_gib<=16 and 1<=a.ext_timeout_seconds<=900,"invalid qualification filesystem budget")
        report["build_id"]=identity()["build_id"]
        report["tool_pins"]={"qemu":a.qemu_sha256,"seed_tool":a.seed_tool_sha256,"qemu_img":a.qemu_img_sha256,
                             "fsck_fat":a.fsck_fat_sha256,"e2fsck":a.e2fsck_sha256}
        report["guest_manifest_sha256"]=a.guest_manifest_sha256
        report["service_manifest_sha256"]=a.service_manifest_sha256
        expected=load_manifest(a.bundle_manifest,a.bundle_manifest_sha256)
        need(60<=a.bundle_timeout_seconds<=3600,"invalid bundle deadline")
        fmt,rows=bundle_bind(a,expected,profile)
        manifest=guest_manifest(a.guest_manifest,a.guest_manifest_sha256)
        data_profile(manifest)
        service=load_service_manifest(a.service_manifest,a.service_manifest_sha256)
        # Validate role sizes, exact inventory and the scratch budget before any hashing.
        states["identified"]=PASSED
        validate_resources(a,profile)
        try:
            before=verified_bundle(a.bundle_root,expected,a.ext_copy_budget_gib<<30,deadline)
        except Mismatch:
            states["identity_verified"]=FAILED
            report["bundle_identity"]="mismatch"
            return finish(report,states)
        report["bundle_identity"]="matched"
        checker_signatures=[(a.fsck_fat,a.fsck_fat_sha256,pinned_tool(a.fsck_fat,a.fsck_fat_sha256)),
                            (a.e2fsck,a.e2fsck_sha256,pinned_tool(a.e2fsck,a.e2fsck_sha256))]
        with tempfile.TemporaryDirectory(prefix="doctor-bundle-recover-",dir=a.scratch_dir) as tmp:
            work=Path(tmp)
            copied=work/"bundle";copied.mkdir()
            verified_bundle(a.bundle_root,expected,a.ext_copy_budget_gib<<30,deadline,copied,before)
            verified_bundle(copied,expected,a.ext_copy_budget_gib<<30,deadline)
            report["staged_bundle_verified"]="passed"
            data=prepare_data(a,expected,fmt,copied,work,report,deadline)
            # Inspect both verified copies. The host source itself remains untouched.
            import copy
            selected=copy.copy(a)
            selected.image=copied/"system.raw"
            selected.ovmf_code=copied/"firmware/code.fd";selected.ovmf_vars=copied/"firmware/vars.fd"
            rc,inspection=inspect_backup(selected)
            report["system_inspection"]=inspection
            inspect_states(inspection,states,a.expected_sha256,report["build_id"])
            ext_rc,ext=inspect_data(a,data)
            report["data_inspection"]=ext
            state=checker_status(ext["checks"]["ext_check"])
            if ext["checks"]["copy_identity"]!="matched" or ext.get("sha256")!=a.data_logical_sha256:
                states["identity_verified"]=FAILED
            if ext_rc!=0 or ext.get("verdict")!="FILESYSTEM PASS":
                state=FAILED if ext_rc==3 else BLOCKED
            if state!=PASSED:
                states["filesystem_checked"]=state
            if rc!=0 or inspection.get("verdict")!="STRUCTURAL PASS":
                if states["filesystem_checked"]==PASSED:
                    states["filesystem_checked"]=BLOCKED
            if rc==0 and inspection.get("verdict")=="STRUCTURAL PASS" and ext_rc==0 and decide(*(states[k] for k in STAGE_KEYS[:4]))=="passed":
                guest=initial_report(profile);report["guest"]=guest
                need(shutil.disk_usage(work).free>=selected.image.stat().st_size+data.stat().st_size+sum(firmware_sizes(profile))+RESERVE,
                     "insufficient scratch reserve for two-disk boot")
                console,code,nonce=execute_guest(selected,profile,manifest,service,seed_for(profile),guest,(data,a.data_logical_sha256))
                observe(selected,profile,manifest,service,console,code,nonce,guest)
                lines=[line.strip() for line in console.decode("utf-8","replace").splitlines()
                       if line.strip().startswith("IMAGE-DOCTOR-") and nonce in line]
                need(len(lines)<=16 and all(len(line)<=256 for line in lines),"protocol evidence budget exceeded")
                report["guest_protocol"]={"nonce":nonce,"lines":lines,
                    "sha256":hashlib.sha256(("\n".join(lines)+"\n").encode()).hexdigest()}
                observe_guest(guest,states)
                report["data_mount"]=mount_response(console,nonce)
                if report["data_mount"]!="passed" and states["applications_verified"]!=FAILED:
                    states["applications_verified"]=FAILED if report["data_mount"]=="failed" else BLOCKED
                if guest["original_unchanged"]=="passed" and guest["firmware_inputs_unchanged"]=="passed":
                    states["original_unchanged"]=PASSED
            verified_bundle(copied,expected,a.ext_copy_budget_gib<<30,deadline)
            for path,pin,initial in checker_signatures:
                need(pinned_tool(path,pin)==initial,"filesystem checker changed during qualification")
            report["filesystem_tools_unchanged"]="passed"
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,RecursionError,subprocess.SubprocessError) as exc:
        report["errors"].append(str(exc))
        if all(v==PASSED for v in states.values()):
            states["original_unchanged"]=BLOCKED
    finally:
        if before is not None and expected is not None and report["bundle_identity"]=="matched":
            try:
                verified_bundle(a.bundle_root,expected,a.ext_copy_budget_gib<<30,deadline,baseline=before)
                report["source_unchanged"]="passed"
            except Mismatch as exc:
                report["source_unchanged"]="failed"
                states["original_unchanged"]=FAILED
                report["errors"].append(str(exc))
            except (OSError,ValueError,RuntimeError) as exc:
                report["source_unchanged"]="not_verified"
                states["original_unchanged"]=BLOCKED
                report["errors"].append(str(exc))
        report["guest_launch_attempted"]=(report["guest"] or {}).get("guest_launch_attempted") is True
    return finish(report,states)

def finish(report,states):
    try:
        rc=final_decision(report,states)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        report["errors"].append(str(exc))
        report.update(selected_recovery_policy="incomplete",last_verified_stage="discovered")
        rc=2
    return rc,report

def cli(argv,profile=SERVICE):
    p=parser(profile)
    p.prog="doctor.py "+("linux-arm64-bundle-recovery-qualify" if profile==ARM_SERVICE else "linux-bundle-recovery-qualify")
    for arg in ("bundle-root","bundle-manifest","qemu-img","fsck-fat","e2fsck"):
        p.add_argument("--"+arg,type=Path,required=True)
    for arg in ("bundle-manifest-sha256","data-member","data-logical-sha256","qemu-img-sha256","fsck-fat-sha256","e2fsck-sha256"):
        p.add_argument("--"+arg,required=True)
    p.add_argument("--ext-copy-budget-gib",type=int,default=4)
    p.add_argument("--ext-timeout-seconds",type=int,default=180)
    p.add_argument("--bundle-timeout-seconds",type=int,default=900)
    rc,report=qualify(p.parse_args(argv),profile)
    print(json.dumps(report,sort_keys=True))
    return rc
