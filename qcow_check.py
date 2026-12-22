"""Explicit trusted-bundle QCOW2 internal consistency checks on a verified disposable copy."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time

from assurance import decide, PASSED, FAILED, BLOCKED, NOT_TESTED
from bundle import (DIR, FILE, HEX, capture, dependencies, inventory, load_manifest, member,
                    need, path_parts, signature, unique)
from linux_recovery import fingerprint, run_guest, RESERVE

GIB = 1 << 30
MAX_LAYERS = 64

def validate_report(output, code):
    """QAPI ImageCheck report plus documented exit status; no repair."""
    if code in (2,3):
        return "failed"
    if code != 0:
        return "blocked"
    try:
        data=json.loads(output,object_pairs_hook=unique)
        need(type(data) is dict and data.get("format")=="qcow2","wrong checker format")
        for key in ("check-errors", "corruptions", "leaks"):
            value=data.get(key,0)
            need(type(value) is int and value==0,"nonzero/invalid checker errors")
        need("check-errors" in data,"checker omitted error count")
        return "passed"
    except (ValueError, TypeError, RecursionError):
        return "blocked"

def pinned_tool(path, expected):
    need(path.is_absolute() and HEX.fullmatch(expected) is not None,"explicit tool path and digest required")
    fd=os.open(path,FILE)
    try:
        info=os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and 0<info.st_size<=128<<20 and info.st_mode&0o100,
             "tool type, size or mode refused")
        need(fingerprint(fd,info)==expected,"checker tool digest mismatch")
        need(signature(os.stat(path,follow_symlinks=False))==signature(info),"checker changed")
        return signature(info)
    finally:
        os.close(fd)

def snapshot(root_path, expected, destination, budget):
    root=os.open(root_path,DIR)
    try:
        before=inventory(root)
        rows,dirs=before
        need(sum(row[3] for row in rows.values())<=budget,"scratch copy budget exceeded")
        need(shutil.disk_usage(destination).free >= sum(row[3] for row in rows.values())+RESERVE,
             "scratch free-space reserve would be crossed")
        need(dependencies(root,rows,expected["disks"],strict=True)==expected["dependencies"],
             "strict dependency closure differs")
        need(set(rows)=={r["path"] for r in expected["files"]} and
             sorted(dirs)==expected["directories"],"source inventory differs")
        for directory in sorted(dirs,key=lambda v:v.count("/")):
            if directory:
                (destination/directory).mkdir()
        for record in expected["files"]:
            name=record["path"]
            path_parts(name)
            with member(root,name) as fd:
                info=os.fstat(fd)
                need(signature(info)==rows[name] and info.st_size==record["bytes"],"source member changed")
                out_path=destination/name
                with out_path.open("xb") as out:
                    need(fingerprint(fd,info,out)==record["sha256"],"source member digest mismatch")
                out_path.chmod(0o400)
                need(shutil.disk_usage(destination).free>=RESERVE,"scratch reserve crossed")
        need(inventory(root)==before and signature(os.stat(root_path,follow_symlinks=False))==
             signature(os.fstat(root)),"source changed during copy")
        return before
    finally:
        os.close(root)

def source_still_matches(root_path, expected, before):
    root=os.open(root_path,DIR)
    try:
        need(inventory(root)==before,"source inventory or metadata changed")
    finally:
        os.close(root)
    need(capture(root_path,expected["disks"],expected["required"])==expected,"source identity changed")
    root=os.open(root_path,DIR)
    try:
        need(inventory(root)==before,"source changed during final verification")
    finally:
        os.close(root)

def cli(argv):
    p=argparse.ArgumentParser(prog="doctor.py qcow-check",
        description="Trusted pinned bundle, disposable local copy, QEMU consistency checks only (not guest recovery).")
    p.add_argument("root",type=Path)
    p.add_argument("--manifest",required=True,type=Path)
    p.add_argument("--expected-manifest-sha256",required=True)
    p.add_argument("--qemu-img",required=True,type=Path)
    p.add_argument("--qemu-img-sha256",required=True)
    p.add_argument("--scratch-dir",required=True,type=Path)
    p.add_argument("--copy-budget-gib",type=int,default=4)
    p.add_argument("--timeout-seconds",type=int,default=120)
    p.add_argument("--trusted-bundle",action="store_true",required=True)
    a=p.parse_args(argv)
    result={"scope":"trusted_local_qcow2_consistency","manifest_identity":"not_tested",
            "source_unchanged":"not_tested","staged_copy_unchanged":"not_tested",
            "container_integrity":"incomplete","full_recovery_policy":"incomplete",
            "guest_boot":"not_tested","filesystem_health":"not_tested","application_recovery":"not_tested",
            "checks":[]}
    try:
        need(1<=a.copy_budget_gib<=16 and 5<=a.timeout_seconds<=900,"invalid copy or checker deadline")
        need(a.scratch_dir.is_absolute() and a.scratch_dir.is_dir(),"explicit scratch directory required")
        source_root=a.root.resolve(strict=True)
        scratch=a.scratch_dir.resolve(strict=True)
        need(not scratch.is_relative_to(source_root),"scratch must be outside source bundle")
        tool_signature=pinned_tool(a.qemu_img,a.qemu_img_sha256)
        expected=load_manifest(a.manifest,a.expected_manifest_sha256)
        layers=[r["path"] for r in expected["dependencies"] if r["format"]=="qcow2"]
        need(0<len(layers)<=MAX_LAYERS and len(set(layers))==len(layers),"invalid or absent QCOW2 layers")
        with tempfile.TemporaryDirectory(prefix="doctor-qcow-check-",dir=a.scratch_dir) as folder:
            work=Path(folder)
            before=snapshot(a.root,expected,work,a.copy_budget_gib*GIB)
            need(capture(work,expected["disks"],expected["required"])==expected,"staged copy digest mismatch")
            result["manifest_identity"]="matched"
            deadline=time.monotonic()+a.timeout_seconds
            try:
                for path in layers:
                    need(signature(os.stat(a.qemu_img,follow_symlinks=False))==tool_signature,"checker changed")
                    remaining=deadline-time.monotonic()
                    need(remaining>0,"checker suite deadline")
                    out,code=run_guest([str(a.qemu_img),"check","-f","qcow2","--output=json","./"+path],
                                       work,remaining)
                    status=validate_report(out,code)
                    result["checks"].append({"path":path,"status":status,"exit_code":code,
                                             "output_sha256":hashlib.sha256(out).hexdigest()})
            finally:
                source_still_matches(a.root,expected,before)
                result["source_unchanged"]="passed"
                need(capture(work,expected["disks"],expected["required"])==expected,"checker modified disposable copy")
                result["staged_copy_unchanged"]="passed"
            need(pinned_tool(a.qemu_img,a.qemu_img_sha256)==tool_signature,"checker changed during suite")
            statuses={r["status"] for r in result["checks"]}
            verdict=decide(FAILED if "failed" in statuses else BLOCKED if "blocked" in statuses else PASSED)
            result.update(container_integrity=verdict,manifest_sha256=a.expected_manifest_sha256,
                          qemu_img_sha256=a.qemu_img_sha256)
            print(json.dumps(result))
            return {"passed":0,"failed":3,"incomplete":2}[verdict]
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,RecursionError,subprocess.SubprocessError) as e:
        result["error"]=str(e)
        # Preserve an already observed inconsistency even if later work is blocked.
        failed=any(row["status"]=="failed" for row in result["checks"])
        result["container_integrity"]=decide(FAILED if failed else BLOCKED)
        print(json.dumps(result))
        return 3 if failed else 2
