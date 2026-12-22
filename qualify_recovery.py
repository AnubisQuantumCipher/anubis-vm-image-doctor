"""One selected recovery qualification receipt; no original-disposal authority."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess

from assurance import advance,decide,combine,checker_status,STAGES,LABEL,NOT_TESTED,PASSED,FAILED,BLOCKED,UNAVAILABLE
from bundle import FILE,need,signature
from linux_recovery import checked_file,fingerprint,unchanged,MAX_IMAGE
from native_runtime import identity
from normal_recovery import load_manifest
from recovery_engine import SERVICE,ARM_SERVICE,parser,validate_resources,initial_report,execute_guest,observe
from service_recovery import load_service_manifest,make_seed

STAGE_KEYS=STAGES[1:-1]
MAX_RECEIPT=64 << 10
EXIT={"passed":0,"failed":3,"incomplete":2}


class BoundedReceipt(io.StringIO):
    def write(self,value):
        need(self.tell()+len(value)<=MAX_RECEIPT,"inspection receipt exceeds budget")
        return super().write(value)


def inspect_backup(a):
    from doctor import main
    args=[str(a.image),"--json","--expected-sha256",a.expected_sha256,
          "--check-efi-fat","--check-ext","--fsck-fat",str(a.fsck_fat),
          "--e2fsck",str(a.e2fsck),"--ext-copy-budget-gib",str(a.ext_copy_budget_gib),
          "--ext-timeout-seconds",str(a.ext_timeout_seconds),"--ext-scratch-dir",str(a.scratch_dir)]
    with BoundedReceipt() as stream,contextlib.redirect_stdout(stream):
        rc=main(args)
        data=json.loads(stream.getvalue())
    need(type(data) is dict,"invalid inspection receipt")
    return rc,data


def new_report(a,profile=SERVICE):
    scope="selected_linux_arm64_service_recovery_qualification" if profile.architecture=="aarch64" else "selected_linux_x86_64_service_recovery_qualification"
    return {"schema_version":1,"scope":scope,
            "source_name":a.image.name,"expected_sha256":a.expected_sha256,
            "network":"disabled","original_disposal_authorized":False,
            "full_recovery_policy":"incomplete","arbitrary_application_recovery":"not_tested",
            "guest_launch_attempted":False,"source_unchanged":"not_tested",
            "inspection":None,"guest":None,"errors":[]}


def outcome(value):
    return {"passed":PASSED,"failed":FAILED,"blocked":BLOCKED,"unavailable":UNAVAILABLE}.get(value,NOT_TESTED)


def inspect_states(receipt,observations,expected,build_id):
    """Use independently observed receipt dimensions, not a success label alone."""
    check=receipt["checks"]
    if receipt.get("build_id")!=build_id or receipt.get("profile")!="gpt" or receipt.get("original_disposal_authorized") is not False:
        raise ValueError("inspection receipt build or profile mismatch")
    observations["structure_checked"]=(PASSED if check["gpt"]=="consistent" and
        check["distinct_efi_ext_markers"]=="found" else FAILED if check["gpt"]=="rejected" else BLOCKED)
    observations["identity_verified"]=(PASSED if check["copy_identity"]=="matched" and receipt["sha256"]==expected
        else FAILED if check["copy_identity"]=="mismatch" else BLOCKED)
    observations["filesystem_checked"]=combine(checker_status(check["efi_fat_check"]),checker_status(check["ext_check"]))


def observe_guest(guest,observations):
    observations["restore_prepared"]=outcome(guest.get("disposable_copy_verified"))
    boot=decide(outcome(guest.get("guest_boot")),outcome(guest.get("guest_firmware")),
                outcome(guest.get("guest_secure_boot")),outcome(guest.get("python_known_answer")),
                PASSED if guest.get("guest_exit_code")==0 else FAILED if "guest_exit_code" in guest else BLOCKED)
    observations["guest_booted"]=outcome(boot)
    app=decide(outcome(guest.get("selected_guest_files")),outcome(guest.get("service_application_recovery")))
    observations["applications_verified"]=outcome(app)


def inspect_and_boot(a,report,observations,info,manifest,service,build_id,profile):
    rc,inspection=inspect_backup(a)
    report["inspection"]=inspection
    report["inspection_exit_code"]=rc
    inspect_states(inspection,observations,a.expected_sha256,build_id)
    need(signature(os.stat(a.image,follow_symlinks=False))==signature(info),"source changed during inspection")
    prefix=[observations[k] for k in STAGE_KEYS[:4]]
    if decide(*prefix)!="passed" or rc!=0 or inspection.get("verdict")!="STRUCTURAL PASS":
        # Never permit launch on contradictory or incomplete inspection evidence.
        if decide(*prefix)=="passed":
            observations["filesystem_checked"]=BLOCKED
        return
    guest=initial_report(profile)
    report["guest"]=guest
    seed=make_seed
    if profile.architecture=="aarch64":
        from arm_recovery import make_seed as arm_seed
        seed=arm_seed
    console,code,nonce=execute_guest(a,profile,manifest,service,seed,guest)
    observe(a,profile,manifest,service,console,code,nonce,guest)
    observe_guest(guest,observations)


def final_decision(report,observations):
    report["observations"]={key:LABEL[observations[key]] for key in STAGE_KEYS}
    result=decide(*(observations[key] for key in STAGE_KEYS))
    stage=0
    for i,key in enumerate(STAGE_KEYS,1):
        if observations[key]!=PASSED:
            break
        need(advance(stage,i,PASSED),"native transition refused")
        stage=i
    if result=="passed":
        need(stage==len(STAGE_KEYS) and advance(stage,stage+1,PASSED),"native final transition refused")
        stage+=1
    report["last_verified_stage"]=STAGES[stage]
    report["selected_recovery_policy"]=result
    return EXIT[result]


def qualify(a,profile=SERVICE):
    report=new_report(a,profile)
    observations=dict.fromkeys(STAGE_KEYS,NOT_TESTED)
    info=None
    digest=None
    try:
        validate_resources(a,profile)
        need(1<=a.ext_copy_budget_gib<=16 and 1<=a.ext_timeout_seconds<=900,"invalid qualification filesystem budget")
        build_id=identity()["build_id"]
        report["build_id"]=build_id
        manifest=load_manifest(a.guest_manifest,a.guest_manifest_sha256)
        service=load_service_manifest(a.service_manifest,a.service_manifest_sha256)
        report.update(guest_manifest_sha256=a.guest_manifest_sha256,service_manifest_sha256=a.service_manifest_sha256)
        fd=os.open(a.image,FILE)
        try:
            info=checked_file(a.image,fd,a.expected_sha256,MAX_IMAGE)
            digest=fingerprint(fd,info)
        finally:
            os.close(fd)
        observations["identified"]=PASSED
        report["observed_sha256"]=digest
        if digest!=a.expected_sha256:
            observations["identity_verified"]=FAILED
            report["errors"].append("backup fingerprint differs from trusted reference")
        else:
            inspect_and_boot(a,report,observations,info,manifest,service,build_id,profile)
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,RecursionError,subprocess.SubprocessError) as exc:
        report["errors"].append(str(exc))
    finally:
        if info is not None and digest is not None:
            try:
                unchanged(a.image,digest,info)
                report["source_unchanged"]="passed"
            except (OSError,ValueError,RuntimeError) as exc:
                report["source_unchanged"]="failed"
                report["errors"].append(str(exc))
        guest=report["guest"] or {}
        report["guest_launch_attempted"]=guest.get("guest_launch_attempted") is True
        if report["source_unchanged"]=="failed":
            observations["original_unchanged"]=FAILED
        elif (report["source_unchanged"]=="passed" and guest.get("original_unchanged")=="passed"
              and guest.get("firmware_inputs_unchanged")=="passed"):
            observations["original_unchanged"]=PASSED
        if report["errors"] and all(v==PASSED for v in observations.values()):
            observations["original_unchanged"]=BLOCKED
    try:
        rc=final_decision(report,observations)
    except (ValueError,RuntimeError,OSError,subprocess.SubprocessError) as exc:
        report["errors"].append("native decision unavailable: "+str(exc))
        report["selected_recovery_policy"]="incomplete"
        report["last_verified_stage"]="discovered"
        rc=2
    return rc,report


def cli(argv,profile=SERVICE):
    p=parser(profile)
    p.prog="doctor.py linux-arm64-recovery-qualify" if profile.architecture=="aarch64" else "doctor.py linux-recovery-qualify"
    p.description=__doc__
    p.add_argument("--fsck-fat",type=Path,required=True)
    p.add_argument("--e2fsck",type=Path,required=True)
    p.add_argument("--ext-copy-budget-gib",type=int,default=4)
    p.add_argument("--ext-timeout-seconds",type=int,default=180)
    status,report=qualify(p.parse_args(argv),profile)
    print(json.dumps(report,sort_keys=True))
    return status


def arm_cli(argv):
    return cli(argv,ARM_SERVICE)
