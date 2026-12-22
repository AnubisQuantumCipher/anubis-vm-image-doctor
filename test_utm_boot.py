import plistlib
from pathlib import Path
import tempfile
from utm_preflight import inspect_utm

def check(ok,label):
    if not ok: raise RuntimeError(label)
    print("PASS "+label)

def main():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp);data=root/"Data";data.mkdir();(data/"disk.raw").write_bytes(b"fixture")
        cfg={"ConfigurationVersion":4,"Backend":"Apple","Drive":[{"Identifier":"x","ImageName":"disk.raw"}],
             "System":{"Boot":{"OperatingSystem":"Linux","UEFIBoot":True,"EfiVariableStoragePath":"vars.fd"}}}
        def report():
            (root/"config.plist").write_bytes(plistlib.dumps(cfg))
            return inspect_utm(root)
        check(report()["preflight_policy"]=="failed","UTM Apple missing EFI state fails preflight")
        (data/"vars.fd").write_bytes(b"firmware")
        check(report()["preflight_policy"]=="passed" and report()["full_recovery_policy"]=="incomplete",
              "UTM Apple EFI member presence not recovery")
        cfg["System"]["Boot"]={"OperatingSystem":"Linux","UEFIBoot":False,"LinuxKernelPath":"kernel","LinuxInitialRamdiskPath":"initrd"}
        (data/"kernel").write_bytes(b"kernel")
        check(report()["boot_resource_presence"]=="failed","UTM declared missing initrd refused")
        (data/"initrd").write_bytes(b"initrd")
        check(report()["preflight_policy"]=="passed","UTM Apple direct kernel and initrd present")
        cfg["System"]={"Boot":{"OperatingSystem":"macOS"},"MacPlatform":{"HardwareModel":b"model","MachineIdentifier":b"id","AuxiliaryStoragePath":"AuxiliaryStorage"}}
        check(report()["boot_resource_presence"]=="failed","UTM macOS missing auxiliary storage refused")
        (data/"AuxiliaryStorage").write_bytes(b"state")
        check(report()["preflight_policy"]=="passed","UTM macOS declared boot identity and storage present")
        cfg["Backend"]="QEMU"
        cfg["QEMU"]={"UEFIBoot":True,"TPMDevice":True,"AdditionalArguments":[]}
        (data/"efi_vars.fd").write_bytes(b"state")
        check(report()["boot_resource_presence"]=="failed","UTM QEMU missing TPM state refused")
        (data/"tpmdata").mkdir();(data/"tpmdata"/"state").write_bytes(b"state")
        check(report()["preflight_policy"]=="passed","UTM QEMU EFI and nonempty TPM state present")
        cfg["QEMU"]["AdditionalArguments"]=["-drive"]
        check(report()["preflight_policy"]=="incomplete","UTM QEMU custom arguments blocked")
if __name__=="__main__":
    main()
