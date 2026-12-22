"""Read-only UTM v4 configured-drive inventory; not a full UTM restore validator."""
import argparse
import json
import os
import plistlib
from bundle import DIR, inventory, member, path_parts, read_exact, signature, need, dependencies
from assurance import decide, PASSED, BLOCKED, FAILED, NOT_TESTED

MAX_CONFIG = 1 << 20

def boot_dependencies(config, rows, dirs):
    """Presence of supported configured boot resources, not firmware semantics."""
    reports=[]
    def item(label,status,reason,member_name=None):
        reports.append({"kind":label,"status":status,"reason":reason,"member":member_name})
    def file(label,name,required=True):
        if name is None:
            if required:
                item(label,"blocked","required path not declared")
            return
        need(len(path_parts(name))==1,"unsafe UTM boot resource name")
        rel="Data/"+name
        present=rel in rows and rows[rel][3]>0
        item(label,"present" if present else "failed",
             "configured member present" if present else "missing or empty configured member",rel)
    if config["Backend"]=="Apple":
        system=config.get("System")
        boot=system.get("Boot") if type(system) is dict else None
        if type(boot) is not dict:
            item("boot_config","blocked","Apple boot configuration not available")
        elif boot.get("OperatingSystem")=="Linux":
            uefi=boot.get("UEFIBoot",False)
            need(type(uefi) is bool,"invalid Apple UEFI flag")
            if uefi:
                file("efi_variables",boot.get("EfiVariableStoragePath"))
            else:
                file("linux_kernel",boot.get("LinuxKernelPath"))
            file("linux_initrd",boot.get("LinuxInitialRamdiskPath"),False)
        elif boot.get("OperatingSystem")=="macOS":
            mac=system.get("MacPlatform")
            if type(mac) is not dict:
                item("mac_platform","blocked","Apple platform identity not declared")
            else:
                for key in ("HardwareModel","MachineIdentifier"):
                    known=type(mac.get(key)) is bytes and bool(mac[key])
                    item(key,"present" if known else "failed","embedded identity present" if known else "missing embedded identity")
                file("auxiliary_storage",mac.get("AuxiliaryStoragePath"))
        else:
            item("boot_config","blocked","unsupported or absent Apple guest boot type")
    else:
        qemu=config.get("QEMU")
        if type(qemu) is not dict or type(qemu.get("UEFIBoot")) is not bool or type(qemu.get("TPMDevice")) is not bool:
            item("qemu_config","blocked","QEMU firmware flags not available")
        else:
            if qemu["UEFIBoot"]:
                file("efi_variables","efi_vars.fd")
            if qemu["TPMDevice"]:
                rel="Data/tpmdata"
                present=(rel in rows and rows[rel][3]>0) or (rel+"/" in dirs and any(n.startswith(rel+"/") and rows[n][3]>0 for n in rows))
                item("tpm_state","present" if present else "failed",
                     "TPM state member present" if present else "missing or empty TPM state",rel)
            args=qemu.get("AdditionalArguments")
            if type(args) is not list or args or qemu.get("MachinePropertyOverride"):
                item("custom_qemu_config","blocked","custom or unresolved machine arguments not interpreted")
    if not reports:
        item("declared_boot_resources","present","no additional resources required by supported flags")
    outcome=decide(FAILED if any(r["status"]=="failed" for r in reports) else
                   BLOCKED if any(r["status"]!="present" for r in reports) else PASSED)
    return reports,outcome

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
        need(type(config) is dict and type(config.get("ConfigurationVersion")) is int and config.get("ConfigurationVersion") == 4 and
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
        boot_resources,boot_policy=boot_dependencies(config,rows,before[1])
        drive_policy=decide(*([FAILED] if any(r["status"]=="failed" for r in reports) else
                              [BLOCKED] if any(r["status"]!="present" for r in reports) else [PASSED]))
        preflight=decide(FAILED if "failed" in (drive_policy,boot_policy) else
                         BLOCKED if "incomplete" in (drive_policy,boot_policy) else PASSED)
        return {"backend":config["Backend"],"configuration_version":4,"drive_slots":reports,
                "configured_drive_presence":drive_policy,"qcow2_dependencies":dep_result,
                "boot_resource_presence":boot_policy,"boot_resources":boot_resources,
                "preflight_policy":preflight,
                "firmware_and_snapshot_semantics":"not_tested","host_registry":"not_tested",
                "full_recovery_policy":decide(FAILED if preflight=="failed" else NOT_TESTED),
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
        return {"passed":0,"failed":3,"incomplete":2}[result["preflight_policy"]]
    except (OSError, ValueError, TypeError, RuntimeError, RecursionError, plistlib.InvalidFileException) as e:
        print(json.dumps({"configured_drive_presence":"incomplete","full_recovery_policy":"incomplete",
                          "error":str(e)}))
        return 2
