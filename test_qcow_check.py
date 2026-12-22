"""Portable checker protocol, staging and fail-closed tests; no real QEMU assumption."""
import hashlib
import os
from pathlib import Path
import struct
import tempfile
from bundle import capture, dependencies, inventory, DIR
from qcow_check import validate_report, snapshot, source_still_matches, pinned_tool
from test_bundle import qcow

def check(ok,label):
    if not ok: raise RuntimeError(label)
    print("PASS "+label)

def refused(action,label):
    try: action()
    except (ValueError,OSError,RuntimeError):
        print("PASS "+label)
    else: raise RuntimeError("unexpected pass "+label)

def main():
    good=b'{"format":"qcow2","check-errors":0}'
    check(validate_report(good,0)=="passed","QCOW checker clean exit and exact report")
    for code in (2,3):
        check(validate_report(good,code)=="failed","QCOW checker corruption or leaked clusters "+str(code))
    for code in (1,63,9,-9):
        check(validate_report(good,code)=="blocked","QCOW checker incomplete exit "+str(code))
    for bad in (b'{}',b'not json',b'{"format":"qcow2","check-errors":1}',
                b'{"format":"qcow2","check-errors":true}',b'{"format":"raw","check-errors":0}',
                b'{"format":"qcow2","check-errors":0,"check-errors":0}'):
        check(validate_report(bad,0)=="blocked","QCOW checker malformed or contradictory report")
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)/"source";root.mkdir()
        stage=Path(temp)/"stage";stage.mkdir()
        (root/"disk.raw").write_bytes(b"base")
        qcow(root/"overlay.qcow2","disk.raw")
        expected=capture(root,[{"path":"overlay.qcow2","format":"qcow2"}],[])
        prior=snapshot(root,expected,stage,1<<20)
        check(capture(stage,expected["disks"],[])==expected,"QCOW exact staged inventory and hashes")
        source_still_matches(root,expected,prior)
        (root/"disk.raw").write_bytes(b"changed")
        refused(lambda:source_still_matches(root,expected,prior),"QCOW changed source detected")
        (root/"disk.raw").write_bytes(b"base")
        small=Path(temp)/"small";small.mkdir()
        refused(lambda:snapshot(root,expected,small,1),"QCOW scratch budget refused")
        data=bytearray((root/"overlay.qcow2").read_bytes())
        # Unknown extension at free area before the backing reference.
        struct.pack_into(">II",data,120,0x12345678,0)
        (root/"overlay.qcow2").write_bytes(data)
        fd=os.open(root,DIR)
        try:
            rows=inventory(fd)[0]
            refused(lambda:dependencies(fd,rows,expected["disks"],strict=True),"QCOW strict external checker unknown extension refused")
        finally:
            os.close(fd)
        tool=Path(temp)/"tool";tool.write_bytes(b"trusted-tool");tool.chmod(0o700)
        check(bool(pinned_tool(tool,hashlib.sha256(tool.read_bytes()).hexdigest())),"QCOW checker explicit fingerprint")
        refused(lambda:pinned_tool(tool,"0"*64),"QCOW checker wrong tool fingerprint refused")
if __name__=="__main__":
    main()
