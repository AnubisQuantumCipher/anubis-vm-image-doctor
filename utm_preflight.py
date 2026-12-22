"""Read-only UTM v4 configured-drive inventory; not a full UTM restore validator."""
import argparse
import json
import os
import plistlib
from bundle import DIR, inventory, member, path_parts, read_exact, signature, need, dependencies
from assurance import decide, PASSED, BLOCKED, FAILED, NOT_TESTED

MAX_CONFIG = 1 << 20

def inspect_utm(path):
    root = os.open(path, DIR)
    try:
        before = inventory(root)
        rows = before[0]
        need("config.plist" in rows, "missing UTM config.plist")
        with member(root, "config.plist") as fd:
            size = rows["config.plist"][3]
            need(0 < size <= MAX_CONFIG and signature(os.fstat(fd)) == rows["config.plist"],
                 "configuration size or identity refused")
            config = plistlib.loads(read_exact(fd,0,size,size))
            need(signature(os.fstat(fd)) == rows["config.plist"], "configuration changed")
        need(type(config) is dict and config.get("ConfigurationVersion") == 4 and
             config.get("Backend") in ("Apple","QEMU"), "unsupported UTM configuration")
        drives = config.get("Drive")
        need(type(drives) is list and 0 < len(drives) <= 64,"invalid or empty drive list")
        reports, declared, identifiers = [], [], set()
        for index, drive in enumerate(drives):
            need(type(drive) is dict, "invalid drive entry")
            ident = drive.get("Identifier")
            need(type(ident) is str and ident and ident not in identifiers, "missing or duplicate drive ID")
            identifiers.add(ident)
            name = drive.get("ImageName")
            report = {"slot":index,"status":"blocked","member":None}
            if name is None or drive.get("Bookmark") is not None or drive.get("External") is True:
                report["reason"] = "external, removable or unresolved drive; host registry not inspected"
            else:
                need(len(path_parts(name))==1, "unsafe UTM drive name")
                relative = "Data/"+name
                report["member"] = relative
                if relative not in rows or rows[relative][3] == 0:
                    report.update(status="failed",reason="missing or empty configured drive")
                else:
                    with member(root,relative) as fd:
                        size = rows[relative][3]
                        need(signature(os.fstat(fd)) == rows[relative], "drive changed")
                        magic = read_exact(fd,0,min(4,size),size)
                    suffix = name.rsplit(".",1)[-1].lower()
                    if magic == b"QFI\xfb" and config["Backend"]=="QEMU":
                        declared.append({"path":relative,"format":"qcow2"})
                        report.update(status="present",reason="QCOW2 header recognized")
                    elif suffix in ("img","raw","iso","ext4") and magic != b"QFI\xfb":
                        report.update(status="present",reason="member exists; raw encoding is not inferred")
                    else:
                        report["reason"] = "encoding not qualified"
            reports.append(report)
        dep_result = "not_tested"
        if declared:
            dependencies(root, rows, declared)
            dep_result = "passed_for_recognized_qcow2"
        need(inventory(root)==before and signature(os.stat(path,follow_symlinks=False))==
             signature(os.fstat(root)), "bundle changed during UTM preflight")
        drive_policy=decide(*([FAILED] if any(r["status"]=="failed" for r in reports) else
                              [BLOCKED] if any(r["status"]!="present" for r in reports) else [PASSED]))
        return {"backend":config["Backend"],"configuration_version":4,"drive_slots":reports,
                "configured_drive_presence":drive_policy,"qcow2_dependencies":dep_result,
                "firmware_and_snapshot_semantics":"not_tested","host_registry":"not_tested",
                "full_recovery_policy":decide(FAILED if drive_policy=="failed" else NOT_TESTED),
                "never_booted":True}
    finally:
        os.close(root)

def cli(argv):
    p=argparse.ArgumentParser(prog="doctor.py utm-preflight")
    p.add_argument("bundle")
    a=p.parse_args(argv)
    try:
        result=inspect_utm(a.bundle)
        print(json.dumps(result))
        return {"passed":0,"failed":3,"incomplete":2}[result["configured_drive_presence"]]
    except (OSError, ValueError, TypeError, RuntimeError, RecursionError, plistlib.InvalidFileException) as e:
        print(json.dumps({"configured_drive_presence":"incomplete","full_recovery_policy":"incomplete",
                          "error":str(e)}))
        return 2
