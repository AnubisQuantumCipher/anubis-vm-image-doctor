"""Pinned, declarative systemd and loopback HTTP recovery profile."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from bundle import FILE,HEX,need,read_exact,signature,unique
from normal_recovery import file_response
from secureboot_recovery import SECURE_CODE,secure_response
from recovery_engine import SERVICE,create_seed,cli as recovery_cli
from service_guest import MAX_ENDPOINTS,MAX_BODY

UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\.service")
SEGMENT = re.compile(r"[A-Za-z0-9._~-]{1,64}")


def validate_service_manifest(profile):
    need(type(profile) is dict and set(profile)=={"schema","unit","port","checks"}
         and type(profile["schema"]) is int and profile["schema"]==1,"invalid service manifest")
    need(type(profile["unit"]) is str and UNIT.fullmatch(profile["unit"]) is not None,
         "invalid systemd unit")
    need(type(profile["port"]) is int and 1024<=profile["port"]<=65535,"invalid loopback port")
    checks=profile["checks"]
    need(type(checks) is list and 1<=len(checks)<=MAX_ENDPOINTS,"invalid endpoint count")
    seen=set()
    for row in checks:
        need(type(row) is dict and set(row)=={"path","bytes","sha256"},"invalid endpoint row")
        path=row["path"]
        need(type(path) is str and 1<=len(path)<=256 and path.startswith("/") and
             (path=="/" or all(SEGMENT.fullmatch(s) and s not in (".","..") for s in path.split("/")[1:])),
             "invalid loopback endpoint path")
        need(path not in seen,"duplicate endpoint path")
        seen.add(path)
        need(type(row["bytes"]) is int and 0<=row["bytes"]<=MAX_BODY and
             type(row["sha256"]) is str and HEX.fullmatch(row["sha256"]) is not None,
             "invalid endpoint response size or digest")
    return profile


def load_service_manifest(path,expected):
    need(HEX.fullmatch(expected) is not None,"invalid service manifest digest")
    fd=os.open(path,FILE)
    try:
        info=os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and 0<info.st_size<=65536,"invalid service manifest type or size")
        data=read_exact(fd,0,info.st_size,info.st_size)
        need(signature(os.fstat(fd))==signature(info),"service manifest changed")
        need(hashlib.sha256(data).hexdigest()==expected,"service manifest digest mismatch")
    finally:
        os.close(fd)
    return validate_service_manifest(json.loads(data,object_pairs_hook=unique))


def guest_code(nonce,manifest,profile):
    source=Path(__file__).with_name("service_guest.py").read_text()
    guest=SECURE_CODE.replace("nonce=NONCE_PLACEHOLDER",source+"\nnonce=NONCE_PLACEHOLDER")
    guest=guest.replace('    send("IMAGE-DOCTOR-FILES "+nonce+(" PASS" if matched else " FAIL"))',
        '    send("IMAGE-DOCTOR-FILES "+nonce+(" PASS" if matched else " FAIL"))\n'
        '    state=check_service(SERVICE_PROFILE_PLACEHOLDER) if matched else "blocked"\n'
        '    send("IMAGE-DOCTOR-SERVICE "+nonce+" "+state.upper())')
    replacements={"NONCE_PLACEHOLDER":repr(nonce),"MANIFEST_PLACEHOLDER":repr(manifest),
                  "SERVICE_PROFILE_PLACEHOLDER":repr(profile)}
    return re.sub("NONCE_PLACEHOLDER|MANIFEST_PLACEHOLDER|SERVICE_PROFILE_PLACEHOLDER",
                  lambda m:replacements[m.group(0)],guest)


def service_response(console,nonce):
    if secure_response(console,nonce)!="passed" or file_response(console,nonce)!="passed":
        return "not_observed"
    lines=[line.strip() for line in console.decode("utf-8","replace").splitlines()]
    prefix="IMAGE-DOCTOR-SERVICE "+nonce+" "
    matches=[(i,line[len(prefix):]) for i,line in enumerate(lines) if line.startswith(prefix)]
    if len(matches)!=1 or matches[0][0]<=lines.index("IMAGE-DOCTOR-FILES "+nonce+" PASS"):
        return "not_observed"
    return {"PASSED":"passed","FAILED":"failed","BLOCKED":"blocked"}.get(matches[0][1],"not_observed")


def make_seed(work,nonce,manifest,profile,tool):
    create_seed(work,nonce,guest_code(nonce,manifest,profile),tool)


def cli(argv):
    return recovery_cli(argv,SERVICE,make_seed)
