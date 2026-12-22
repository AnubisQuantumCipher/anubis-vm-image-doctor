"""Non-destructive platform integration checks against small disposable fixtures."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from platform_profile import host,check_binary
from native_runtime import identity

ROOT=Path(__file__).resolve().parent

def require(ok,label):
    if not ok: raise AssertionError(label)

def main():
    current=host(); record=identity()
    require(record["platform"]==current,"platform-bound release identity")
    for path in record["native_sha256"]:
        data=(ROOT/path).read_bytes(); check_binary(data)
        require(hashlib.sha256(data).hexdigest()==record["native_sha256"][path],"native digest mismatch")
    try: check_binary(b"not a native executable")
    except ValueError: pass
    else: raise AssertionError("accepted invalid executable format")
    print("PASS exact host and native executable identity")
    if not current.startswith("linux-"):
        print("NOT TESTED: real Linux ext fixtures on this platform")
        return
    e2fsck=Path(os.environ.get("IMAGE_DOCTOR_TEST_E2FSCK","/usr/sbin/e2fsck"))
    formatter=e2fsck.with_name("mke2fs")
    with tempfile.TemporaryDirectory(prefix="doctor-real-ext-") as tmp:
        clean=Path(tmp)/"ext-clean.img"
        with clean.open("xb") as f: f.truncate(24<<20)
        subprocess.run([str(formatter),"-q","-t","ext4","-b","4096","-F",str(clean)],check=True,timeout=30)
        bad=Path(tmp)/"ext-damaged.img"; bad.write_bytes(clean.read_bytes())
        with bad.open("r+b") as f:
            # Corrupt the first group block-bitmap pointer, keeping the superblock intact.
            f.seek(4096); f.write(b"\xff"*4)
        for image, verdict, expected in ((clean,"FILESYSTEM PASS","checked_clean"),(bad,"REJECT","checker_failed")):
            before=hashlib.sha256(image.read_bytes()).hexdigest()
            args=[sys.executable,"-B",str(ROOT/"doctor.py"),str(image),"--profile","standalone-ext","--e2fsck",str(e2fsck),"--json"]
            result=subprocess.run(args,text=True,capture_output=True,timeout=75)
            data=json.loads(result.stdout)
            require(data["verdict"]==verdict and data["checks"]["ext_check"]==expected,data)
            require(hashlib.sha256(image.read_bytes()).hexdigest()==before,"source changed")
            print("PASS actual Debian ext checker",verdict,expected)

if __name__=="__main__": main()
