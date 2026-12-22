"""Adversarial controls reproduced in independent model review."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import bundle
from bundle import canonical,load_manifest
from bounded_bundle import verified_bundle
from linux_recovery import run_guest

def check(ok,label):
    if not ok:raise RuntimeError(label)
    print("PASS "+label)

def refused(fn,label):
    try:fn()
    except (ValueError,OSError,RuntimeError):print("PASS "+label)
    else:raise RuntimeError(label)

def main():
    with tempfile.TemporaryDirectory() as td:
        root=Path(td).resolve()
        (root/"raw").write_bytes(b"x")
        # Exact JSON type checks must reject booleans which compare equal to integers.
        manifest=bundle.capture(root,[{"path":"raw","format":"raw"}],[])
        file=root.parent/(root.name+"-manifest.json")
        try:
            for label,mutator in (("schema true",lambda m:m.update(schema=True)),
                                  ("bytes true",lambda m:m["files"][0].update(bytes=True))):
                m=json.loads(json.dumps(manifest));mutator(m);raw=canonical(m);file.write_bytes(raw)
                refused(lambda:load_manifest(file,hashlib.sha256(raw).hexdigest()),"stable manifest rejects "+label)
        finally:
            file.unlink(missing_ok=True)
        # Before hashing, reject an oversized actual member even if the manifest was correct previously.
        (root/"raw").write_bytes(b"xx")
        with patch("bounded_bundle.verify_member") as read:
            refused(lambda:verified_bundle(root,manifest,1,time.monotonic()+1),"stable actual inventory budget before hashing")
            check(not read.called,"stable oversized member never hashed")
        with patch("bounded_bundle.verify_member") as read:
            refused(lambda:verified_bundle(root,manifest,256,time.monotonic()-1),"stable expired verification deadline")
            check(not read.called,"stable expired deadline never hashed")
        (root/"raw").write_bytes(b"x")
        # Deadline can expire during the final inventory walk, after last read.
        real_inventory=bundle.inventory
        late=[False]
        calls=[0]
        def inventory_then_late(fd):
            calls[0]+=1
            result=real_inventory(fd)
            if calls[0]>=2:late[0]=True
            return result
        with patch("bounded_bundle.inventory",side_effect=inventory_then_late),patch("bounded_bundle.time.monotonic",side_effect=lambda:3 if late[0] else 1):
            refused(lambda:verified_bundle(root,manifest,256,2),"stable deadline after final inventory refused")
        # Cache suffix length must be counted regardless of declaration order.
        for name in ("a","b","c","d"):(root/name).write_bytes(b"QFI\xfb")
        refs={"a":("b","qcow2"),"b":("c","qcow2"),"c":("d","qcow2"),"d":None}
        fd=os.open(root,bundle.DIR)
        try:
            rows=bundle.inventory(fd)[0]
            def fake_ref(member_fd,size,strict=False):
                ino=os.fstat(member_fd).st_ino
                name=next(k for k,v in rows.items() if v[1]==ino)
                return refs[name]
            with patch("bundle.MAX_CHAIN",3),patch("bundle.qcow_reference",side_effect=fake_ref):
                for names in (("a","b"),("b","a")):
                    refused(lambda:bundle.dependencies(fd,rows,[{"path":n,"format":"qcow2"} for n in names]),
                            "stable chain depth limit order "+",".join(names))
                check(len(bundle.dependencies(fd,rows,[{"path":"b","format":"qcow2"}]))==3,"stable exact chain limit accepted")
        finally:os.close(fd)
        # Leader exits while a benign child holds the output pipe. Child creates
        # a sentinel after its sleep only if left alive. Run in isolated scratch.
        script="import subprocess,sys;subprocess.Popen([sys.executable,'-c',\"import time,pathlib;time.sleep(1.3);pathlib.Path('late').write_text('escaped')\"])"
        refused(lambda:run_guest([sys.executable,"-c",script],root,0.2),"stable exited leader timeout refused")
        time.sleep(1.5)
        check(not (root/"late").exists(),"stable process group child terminated")
if __name__=="__main__":main()
