"""Exact, budgeted verification of a pinned selected recovery bundle."""
import hashlib
import os
from pathlib import Path
import shutil
import time

from bundle import DIR, CHUNK, dependencies, inventory, member, need, read_exact, signature
from linux_recovery import RESERVE

class Mismatch(ValueError):
    """An observed member or fingerprint differs from the trusted manifest."""

def check_deadline(deadline):
    need(time.monotonic()<deadline,"bundle verification deadline exceeded")

def check_inventory(root,expected,budget,baseline=None):
    before=inventory(root)
    rows,dirs=before
    need(sum(v[3] for v in rows.values())<=budget,"bundle logical byte budget exceeded before hashing")
    if baseline is not None and before!=baseline:
        raise Mismatch("bundle inventory changed")
    sizes={r["path"]:r["bytes"] for r in expected["files"]}
    if set(rows)!=set(sizes) or sorted(dirs)!=expected["directories"] or any(rows[n][3]!=sizes[n] for n in rows):
        raise Mismatch("bundle member inventory or size mismatch")
    if dependencies(root,rows,expected["disks"],strict=True)!=expected["dependencies"]:
        raise Mismatch("bundle dependency declarations differ")
    return before

def verify_member(root,record,expected,deadline,destination):
    name=record["path"]
    with member(root,name) as fd:
        need(signature(os.fstat(fd))==expected,"bundle member changed before read")
        h=hashlib.sha256()
        output=None
        if destination is not None:
            output=(destination/name).open("xb")
        try:
            for off in range(0,record["bytes"],CHUNK):
                check_deadline(deadline)
                block=read_exact(fd,off,min(CHUNK,record["bytes"]-off),record["bytes"])
                h.update(block)
                if output is not None:
                    need(shutil.disk_usage(destination).free>=RESERVE+len(block),"bundle scratch reserve")
                    if block.count(0)==len(block):
                        output.seek(len(block),1)
                    else:
                        output.write(block)
            if output is not None:
                output.truncate(record["bytes"])
            check_deadline(deadline)
            need(signature(os.fstat(fd))==expected,"bundle member changed during read")
            if h.hexdigest()!=record["sha256"]:
                raise Mismatch("bundle member digest mismatch")
        finally:
            if output is not None:
                output.close()
                (destination/name).chmod(0o400)

def verified_bundle(path,expected,budget,deadline,destination=None,baseline=None):
    """Hash only an exact, bounded inventory; enforce deadline per bounded read."""
    check_deadline(deadline)
    fd=os.open(path,DIR)
    try:
        before=check_inventory(fd,expected,budget,baseline)
        check_deadline(deadline)
        rows,dirs=before
        if destination is not None:
            need(shutil.disk_usage(destination).free>=sum(v[3] for v in rows.values())+RESERVE,
                 "bundle scratch reserve would be crossed")
            for directory in sorted(dirs,key=lambda v:v.count("/")):
                if directory:
                    (destination/directory).mkdir()
        for record in expected["files"]:
            verify_member(fd,record,rows[record["path"]],deadline,destination)
        check_deadline(deadline)
        need(inventory(fd)==before and signature(os.stat(path,follow_symlinks=False))==signature(os.fstat(fd)),
             "bundle changed during bounded verification")
        check_deadline(deadline)
        return before
    finally:
        os.close(fd)
