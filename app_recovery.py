"""Trusted Secure Boot Linux guest and declarative SQLite application recovery."""
from recovery_engine import SQLITE, create_seed, render_guest, cli as recovery_cli, CODE_BYTES, VARS_BYTES
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from bundle import need, FILE, HEX, unique, signature, read_exact
from normal_recovery import GUEST_CODE, load_manifest, file_response, validate_manifest

from secureboot_recovery import SECURE_CODE,secure_response,firmware_response
from sqlite_guest import NAME,MAX_DB,MAX_CHECKS,MAX_QUERY_ROWS,MAX_COLUMNS

def validate_sqlite_manifest(profile):
    need(type(profile) is dict and set(profile)=={"schema","database","checks"} and type(profile["schema"]) is int and profile["schema"]==1,
         "invalid SQLite recovery manifest")
    database=profile["database"]
    validate_manifest({"schema":1,"files":[database]})
    need(database["bytes"]>=100 and database["bytes"]<=MAX_DB,"invalid SQLite database size")
    checks=profile["checks"]
    need(type(checks) is list and 1<=len(checks)<=MAX_CHECKS,"invalid SQLite check count")
    for check in checks:
        need(type(check) is dict and set(check)=={"table","columns","expected_rows","expected_sha256"},"invalid SQLite check")
        need(type(check["table"]) is str and NAME.fullmatch(check["table"]) is not None,"invalid SQLite table identifier")
        columns=check["columns"]
        need(type(columns) is list and 1<=len(columns)<=MAX_COLUMNS and all(type(c) is str and NAME.fullmatch(c) for c in columns)
             and len(set(columns))==len(columns),"invalid SQLite columns")
        need(type(check["expected_rows"]) is int and 0<=check["expected_rows"]<=MAX_QUERY_ROWS,"invalid expected row count")
        need(type(check["expected_sha256"]) is str and HEX.fullmatch(check["expected_sha256"]) is not None,"invalid expected result digest")
    return profile

def load_sqlite_manifest(path,expected):
    need(HEX.fullmatch(expected) is not None,"invalid SQLite manifest digest")
    fd=os.open(path,FILE)
    try:
        info=os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and 0<info.st_size<=65536,"SQLite manifest size/type refused")
        data=read_exact(fd,0,info.st_size,info.st_size)
        need(signature(os.fstat(fd))==signature(info),"SQLite manifest changed")
        need(hashlib.sha256(data).hexdigest()==expected,"SQLite manifest digest mismatch")
    finally:os.close(fd)
    return validate_sqlite_manifest(json.loads(data,object_pairs_hook=unique))

def guest_code(nonce,manifest,sqlite_profile):
    check_source=Path(__file__).with_name("sqlite_guest.py").read_text()
    guest=SECURE_CODE.replace("nonce=NONCE_PLACEHOLDER",check_source+"\nnonce=NONCE_PLACEHOLDER")
    guest=guest.replace('    send("IMAGE-DOCTOR-FILES "+nonce+(" PASS" if matched else " FAIL"))',
        '    send("IMAGE-DOCTOR-FILES "+nonce+(" PASS" if matched else " FAIL"))\n    status=check_database(SQLITE_PROFILE_PLACEHOLDER)\n    send("IMAGE-DOCTOR-SQLITE "+nonce+" "+status.upper())')
    replacements={"NONCE_PLACEHOLDER":repr(nonce),"MANIFEST_PLACEHOLDER":repr(manifest),"SQLITE_PROFILE_PLACEHOLDER":repr(sqlite_profile)}
    return re.sub("NONCE_PLACEHOLDER|MANIFEST_PLACEHOLDER|SQLITE_PROFILE_PLACEHOLDER",lambda m:replacements[m.group(0)],guest)

def sqlite_response(console,nonce):
    lines=[line.strip() for line in console.decode("utf-8","replace").splitlines()]
    if secure_response(console,nonce)!="passed" or file_response(console,nonce)!="passed":return "not_observed"
    files="IMAGE-DOCTOR-FILES "+nonce+" PASS"
    prefix="IMAGE-DOCTOR-SQLITE "+nonce+" "
    matches=[(i,line[len(prefix):]) for i,line in enumerate(lines) if line.startswith(prefix)]
    if len(matches)!=1 or matches[0][0]<=lines.index(files):return "not_observed"
    return {"PASSED":"passed","FAILED":"failed","BLOCKED":"blocked"}.get(matches[0][1],"not_observed")

def make_seed(work,nonce,manifest,sqlite_profile,tool):
    create_seed(work,nonce,guest_code(nonce,manifest,sqlite_profile),tool)

def cli(argv):
    return recovery_cli(argv,SQLITE,make_seed)
