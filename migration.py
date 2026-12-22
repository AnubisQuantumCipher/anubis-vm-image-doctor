"""Read-only selected UTM migration and shared-object audit. No deletion authority."""
import argparse
import hashlib
import json
import os
import sys

from assurance import decide, PASSED, FAILED, BLOCKED
from bundle import (DIR, inventory, signature, need, member, read_exact, capture,
                    canonical, load_manifest, MAX_MANIFEST, digest_member)
from utm_preflight import inspect_utm
from bundle_diff import differences

MAX_BUNDLES = 16
MAX_OBJECTS = 16384

def selected_snapshot(path, audit_only=False):
    fd = os.open(path, DIR)
    try:
        before = inventory(fd)
        need(signature(os.stat(path, follow_symlinks=False)) == signature(os.fstat(fd)),
             "bundle pathname changed")
        try:
            preflight = inspect_utm(path)
        except (OSError, ValueError, RuntimeError, KeyError, TypeError, RecursionError) as exc:
            if not audit_only:
                raise
            preflight={"preflight_policy":"incomplete","drive_slots":[],"error":str(exc)}
        need(inventory(fd) == before, "bundle changed during preflight")
        root_signature = signature(os.fstat(fd))
        need(signature(os.stat(path, follow_symlinks=False)) == root_signature, "bundle pathname changed")
        return before, preflight, root_signature
    finally:
        os.close(fd)

def audit(paths):
    need(1 <= len(paths) <= MAX_BUNDLES, "select 1 to 16 bundles")
    observations, objects, root_groups, snapshots = [], {}, {}, []
    slot_aliases = []
    total = 0
    for index, path in enumerate(paths):
        snap, preflight, root_signature = selected_snapshot(path, audit_only=True)
        snapshots.append((path, snap, root_signature))
        root_groups.setdefault(root_signature[:2], []).append(index)
        observations.append({"index":index,"preflight":preflight["preflight_policy"],
                             "error":preflight.get("error")})
        rows = snap[0]
        total += len(rows)
        need(total <= MAX_OBJECTS, "combined inventory limit exceeded")
        for name, sig in sorted(rows.items()):
            objects.setdefault(sig[:2], []).append({"bundle":index,"member":name})
        slots = {}
        for drive in preflight["drive_slots"]:
            name = drive["member"]
            if drive["status"] == "present":
                slots.setdefault(rows[name][:2], []).append(drive["slot"])
        for group in slots.values():
            if len(group)>1:
                slot_aliases.append({"bundle":index,"slots":group})
    for path, snap, root_signature in snapshots:
        fd = os.open(path, DIR)
        try:
            need(inventory(fd)==snap and signature(os.fstat(fd))==root_signature and
                 signature(os.stat(path, follow_symlinks=False))==root_signature,
                 "selected bundle changed during audit")
        finally:
            os.close(fd)
    shared = [group for group in objects.values() if len(group)>1]
    roots = [group for group in root_groups.values() if len(group)>1]
    if shared or roots or slot_aliases or any(x["preflight"]=="failed" for x in observations):
        state = FAILED
    elif any(x["preflight"]!="passed" for x in observations):
        state = BLOCKED
    else:
        state = PASSED
    return {"scope":"selected_local_utm_bundles","bundles":observations,
            "shared_physical_members":shared,"duplicate_bundle_roots":roots,
            "duplicate_configured_drive_slots":slot_aliases,"audit_policy":decide(state),
            "unselected_bundles_and_registry":"not_tested","original_disposal_authorized":False,
            "guest_boot":"not_tested"}

def migration_capture(path):
    snap, preflight, root_signature = selected_snapshot(path)
    need(preflight["preflight_policy"]=="passed","UTM declared dependencies not complete")
    rows = snap[0]
    disks = []
    seen = set()
    for row in preflight["drive_slots"]:
        name = row["member"]
        sig = rows[name]
        need(sig[:2] not in seen,"duplicate configured drive physical identity")
        seen.add(sig[:2])
        fmt = "qcow2" if row["reason"]=="QCOW2 header recognized" else "raw"
        disks.append({"path":name,"format":fmt})
    required = ["config.plist"] + [x["member"] for x in preflight["boot_resources"]
                 if x.get("member") in rows]
    data = capture(path,disks,required)
    fd = os.open(path,DIR)
    try:
        need(inventory(fd)==snap and signature(os.fstat(fd))==root_signature and
             signature(os.stat(path,follow_symlinks=False))==root_signature,
             "source changed during migration capture")
    finally:
        os.close(fd)
    return data

def inventory_only(path):
    """Report inventory differences even when a declared backing file is absent."""
    fd=os.open(path,DIR)
    try:
        before=inventory(fd)
        rows,dirs=before
        files=[digest_member(fd,name,rows[name]) for name in sorted(rows)]
        need(inventory(fd)==before and signature(os.stat(path,follow_symlinks=False))==signature(os.fstat(fd)),
             "destination changed during inventory")
        return {"files":files,"directories":sorted(dirs)}
    finally:
        os.close(fd)

def verify_migration(root,expected):
    try:
        actual=migration_capture(root)
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,RecursionError) as exc:
        actual=inventory_only(root)
        diff=differences(expected,actual)
        mismatch=any(v["count"] for v in diff.values())
        return (3 if mismatch else 2),{"migration_policy":decide(FAILED if mismatch else BLOCKED),
            "manifest_identity":"mismatch" if mismatch else "not_established","differences":diff,
            "error":str(exc),"dependency_declarations_match":False}
    match=expected==actual
    return (0 if match else 3),{"migration_policy":decide(PASSED if match else FAILED),
        "manifest_identity":"matched" if match else "mismatch","differences":differences(expected,actual),
        "dependency_declarations_match":expected["dependencies"]==actual["dependencies"]}

def cli(command,argv):
    p=argparse.ArgumentParser(prog="doctor.py "+command)
    if command=="utm-audit":
        p.add_argument("roots",nargs="+")
    else:
        p.add_argument("root")
        if command=="utm-migration-verify":
            p.add_argument("--manifest",required=True)
            p.add_argument("--expected-manifest-sha256",required=True)
    a=p.parse_args(argv)
    try:
        if command=="utm-audit":
            result=audit(a.roots)
            print(json.dumps(result,sort_keys=True))
            return {"passed":0,"failed":3,"incomplete":2}[result["audit_policy"]]
        if command=="utm-migration-manifest":
            raw=canonical(migration_capture(a.root))
            need(len(raw)<=MAX_MANIFEST,"manifest budget exceeded")
            sys.stdout.buffer.write(raw)
            return 0
        expected=load_manifest(a.manifest,a.expected_manifest_sha256)
        rc,result=verify_migration(a.root,expected)
        result.update(manifest_sha256=a.expected_manifest_sha256,original_disposal_authorized=False,guest_boot="not_tested")
        print(json.dumps(result,sort_keys=True))
        return rc
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,RecursionError) as exc:
        print(json.dumps({"audit_policy":"incomplete","migration_policy":"incomplete",
                          "error":str(exc),"original_disposal_authorized":False,"guest_boot":"not_tested"}))
        return 2
