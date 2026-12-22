"""Portable orchestration and native state transition tests; real guests separate."""
import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
import qualify_recovery as q
from assurance import PASSED,FAILED,NOT_TESTED,BLOCKED,UNAVAILABLE

NONCE="a"*48
CONSOLE=(f"IMAGE-DOCTOR-BOOT {NONCE} Linux x86_64\nIMAGE-DOCTOR-FIRMWARE {NONCE} UEFI\n"
         f"IMAGE-DOCTOR-SECUREBOOT {NONCE} ENABLED\nIMAGE-DOCTOR-APP {NONCE} PASS\n"
         f"IMAGE-DOCTOR-FILES {NONCE} PASS\nIMAGE-DOCTOR-SERVICE {NONCE} PASSED\n").encode()


def check(ok,label):
    if not ok:
        raise RuntimeError(label)
    print("PASS "+label)


def fixture(path):
    return SimpleNamespace(image=path,expected_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        ext_copy_budget_gib=4,ext_timeout_seconds=180,guest_manifest=Path("/fixture/guest"),
        guest_manifest_sha256="a"*64,service_manifest=Path("/fixture/service"),
        service_manifest_sha256="b"*64,ovmf_code_sha256="c"*64,ovmf_vars_sha256="d"*64)


def receipt(a,**overrides):
    data={"build_id":"fixture","profile":"gpt","original_disposal_authorized":False,
          "verdict":"STRUCTURAL PASS","sha256":a.expected_sha256,
          "checks":{"gpt":"consistent","distinct_efi_ext_markers":"found","copy_identity":"matched",
                    "efi_fat_check":"checked_clean","ext_check":"checked_clean"}}
    data.update(overrides)
    return data


def run_case(a,inspection,code=0,console=CONSOLE,alter_source=False,expected_rc=0):
    def execute(a,profile,manifest,service,seed_builder,guest):
        guest.update(disposable_copy_verified="passed",guest_launch_attempted=True,
                     original_unchanged="passed",firmware_inputs_unchanged="passed")
        if alter_source:
            a.image.write_bytes(b"altered")
        return console,code,NONCE
    with patch("qualify_recovery.validate_resources"),patch("qualify_recovery.identity",return_value={"build_id":"fixture"}),\
         patch("qualify_recovery.load_manifest",return_value=[{}]),patch("qualify_recovery.load_service_manifest",return_value={"checks":[{}]}),\
         patch("qualify_recovery.inspect_backup",return_value=(expected_rc,inspection)) as inspect,\
         patch("qualify_recovery.execute_guest",side_effect=execute) as guest:
        rc,report=q.qualify(a)
        return rc,report,guest.call_count,inspect.call_count


def main():
    with tempfile.TemporaryDirectory() as tmp:
        file=Path(tmp)/"disk.raw";file.write_bytes(b"original")
        a=fixture(file)
        rc,r,attempts,_=run_case(a,receipt(a))
        check(rc==0 and r["selected_recovery_policy"]=="passed" and attempts==1
              and r["last_verified_stage"]=="recovery_verified","qualification native complete selected stage chain")
        check(r["full_recovery_policy"]=="incomplete" and r["original_disposal_authorized"] is False,
              "qualification does not claim arbitrary recovery or disposal")
        rc,r,attempts,_=run_case(a,receipt(a),console=CONSOLE.replace(b"SERVICE "+NONCE.encode()+b" PASSED",b"SERVICE "+NONCE.encode()+b" FAILED"))
        check(rc==3 and attempts==1 and r["last_verified_stage"]=="guest_booted"
              and r["observations"]["applications_verified"]=="failed","qualification failed live data cannot advance")
        bad=fixture(file);bad.expected_sha256="0"*64
        rc,r,attempts,inspections=run_case(bad,receipt(bad))
        check(rc==3 and attempts==0 and inspections==0 and r["source_unchanged"]=="passed"
              and r["observations"]["identity_verified"]=="failed","qualification wrong source pin prevents inspection and boot")
        blocked=receipt(a);blocked["checks"]["ext_check"]="not_checked_tool";blocked["verdict"]="NEEDS REVIEW"
        rc,r,attempts,_=run_case(a,blocked,expected_rc=2)
        check(rc==2 and attempts==0 and r["observations"]["filesystem_checked"]=="not_tested",
              "qualification unavailable filesystem checker prevents boot")
        bad=receipt(a);bad["checks"]["gpt"]="rejected";bad["verdict"]="REJECT"
        rc,r,attempts,_=run_case(a,bad,expected_rc=3)
        check(rc==3 and attempts==0 and r["observations"]["structure_checked"]=="failed",
              "qualification damaged geometry prevents boot")
        rc,r,attempts,_=run_case(a,receipt(a,build_id="wrong"))
        check(rc==2 and attempts==0,"qualification inconsistent build identity prevents boot")
        rc,r,attempts,_=run_case(a,receipt(a),expected_rc=2)
        check(rc==2 and attempts==0,"qualification contradictory inspection exit prevents boot")
        rc,r,attempts,_=run_case(a,receipt(a),code=1)
        check(rc==3 and attempts==1 and r["observations"]["guest_booted"]=="failed",
              "qualification nonzero guest exit prevents acceptance")
        rc,r,attempts,_=run_case(a,receipt(a),alter_source=True)
        check(rc==3 and attempts==1 and r["source_unchanged"]=="failed"
              and r["observations"]["original_unchanged"]=="failed","qualification source mutation fails closed")
    observations=dict.fromkeys(q.STAGE_KEYS,PASSED)
    report={}
    with patch("qualify_recovery.advance",return_value=False):
        try:q.final_decision(report,observations)
        except ValueError:print("PASS qualification refuses native transition rejection")
        else:raise RuntimeError("native refusal ignored")
    with q.BoundedReceipt() as stream:
        try:stream.write("x"*(q.MAX_RECEIPT+1))
        except ValueError:print("PASS qualification inspection receipt size bounded")
        else:raise RuntimeError("receipt cap not enforced")


if __name__=="__main__":
    main()
