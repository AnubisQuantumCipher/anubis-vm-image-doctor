"""ARM64 Secure Boot service guest protocol; AAVMF virt machine, ttyAMA0."""
from pathlib import Path
import re
from secureboot_recovery import SECURE_CODE
from recovery_engine import ARM_SERVICE,create_seed,cli as recovery_cli


def guest_code(nonce,manifest,profile):
    source=Path(__file__).with_name("service_guest.py").read_text()
    guest=SECURE_CODE.replace('with open("/dev/ttyS0","w")','with open("/dev/ttyAMA0","w")')
    guest=guest.replace("nonce=NONCE_PLACEHOLDER",source+"\nnonce=NONCE_PLACEHOLDER")
    guest=guest.replace('    send("IMAGE-DOCTOR-FILES "+nonce+(" PASS" if matched else " FAIL"))',
        '    send("IMAGE-DOCTOR-FILES "+nonce+(" PASS" if matched else " FAIL"))\n'
        '    state=check_service(SERVICE_PROFILE_PLACEHOLDER) if matched else "blocked"\n'
        '    send("IMAGE-DOCTOR-SERVICE "+nonce+" "+state.upper())')
    replacements={"NONCE_PLACEHOLDER":repr(nonce),"MANIFEST_PLACEHOLDER":repr(manifest),
                  "SERVICE_PROFILE_PLACEHOLDER":repr(profile)}
    return re.sub("NONCE_PLACEHOLDER|MANIFEST_PLACEHOLDER|SERVICE_PROFILE_PLACEHOLDER",
                  lambda m:replacements[m.group(0)],guest)


def arm_responses(console,nonce):
    """Exactly one nonce-matched response per stage, in strict order."""
    specs=(
        ("boot","BOOT",{"Linux aarch64":"passed"}),
        ("firmware","FIRMWARE",{"UEFI":"passed","BIOS":"failed"}),
        ("secure","SECUREBOOT",{"ENABLED":"passed","DISABLED":"failed","UNKNOWN":"not_observed"}),
        ("app","APP",{"PASS":"passed"}),
        ("files","FILES",{"PASS":"passed","FAIL":"failed"}),
        ("service","SERVICE",{"PASSED":"passed","FAILED":"failed","BLOCKED":"blocked"}),
    )
    results={name:"not_observed" for name,_,_ in specs}
    lines=[line.strip() for line in console.decode("utf-8","replace").splitlines()]
    previous=-1
    for name,marker,accepted in specs:
        prefix=f"IMAGE-DOCTOR-{marker} {nonce} "
        indices=[(i,line[len(prefix):]) for i,line in enumerate(lines) if line.startswith(prefix)]
        if len(indices)!=1 or indices[0][0]<=previous or indices[0][1] not in accepted:
            break
        previous,value=indices[0]
        results[name]=accepted[value]
    # A service response cannot compensate for earlier failed observations.
    if any(results[name]!="passed" for name in ("boot","firmware","secure","app","files")):
        results["service"]="not_observed"
    return results


def make_seed(work,nonce,manifest,profile,tool):
    create_seed(work,nonce,guest_code(nonce,manifest,profile),tool)


def cli(argv):
    return recovery_cli(argv,ARM_SERVICE,make_seed)
