"""Reproduce and regress independent review findings."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from recovery_smoke import check_source_pin
from ext_health import check_ext_file
from fat_health import check_fat_file
from test_doctor import synthetic
from bundle import capture
from bundle_diff import differences
from proof_gate import COMPONENTS
from release_spec import BINARIES,validate_real_image_build

def check(ok,label):
    if not ok:raise RuntimeError(label)
    print("PASS "+label)

def refused(action,label):
    try:action()
    except (ValueError,OSError):print("PASS "+label)
    else:raise RuntimeError("accepted: "+label)

def main():
    pin="a"*64
    check_source_pin(pin,pin)
    refused(lambda:check_source_pin(pin,""),"review independent PureDarwin pin required")
    refused(lambda:check_source_pin(pin,"b"*64),"review altered PureDarwin hash refused")
    with patch("ext_health.os.access",return_value=True):
        for code,status in [(0,"checked_clean"),(4,"checker_failed"),(12,"not_checked_operational_error"),(8,"not_checked_operational_error")]:
            with patch("ext_health.subprocess.run",return_value=SimpleNamespace(returncode=code)):
                check(check_ext_file("fixture","/test/e2fsck")==status,"review e2fsck exit bit classification "+str(code))
    with patch("fat_health.checker",return_value=Path("/test/fsck.fat")),patch("fat_health.subprocess.run",side_effect=subprocess.TimeoutExpired("fsck",1)):
        check(check_fat_file("fixture")=="not_checked_timeout","review FAT timeout distinct from missing tool")
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp);img=root/"no-ext.img"
        raw=synthetic();raw[80*512+1024+56:80*512+1024+58]=b"\0\0";img.write_bytes(raw)
        def inspect(*args):
            p=subprocess.run([sys.executable,"doctor.py",str(img),"--json",*args],capture_output=True,text=True,timeout=10)
            return p.returncode,json.loads(p.stdout)
        rc,r=inspect()
        check(rc==2 and r["verdict"]=="NEEDS REVIEW","review default EFI-ext profile unchanged")
        rc,r=inspect("--profile","gpt-geometry")
        check(rc==0 and r["verdict"]=="GPT GEOMETRY PASS" and not r["original_disposal_authorized"],"review geometry-only profile supports non-ext GPT")
        img.write_bytes(raw[:-512])
        rc,r=inspect("--profile","gpt-geometry")
        check(rc==3 and not r["original_disposal_authorized"] and "possible truncation or padding" in " ".join(r["notes"]),"review profile failure cautions on observed length")
        bundle=root/"bundle";bundle.mkdir();(bundle/"disk.raw").write_bytes(b"raw")
        expected=capture(bundle,[{"path":"disk.raw","format":"raw"}],[])
        (bundle/".DS_Store").write_bytes(b"finder")
        actual=capture(bundle,expected["disks"],[])
        d=differences(expected,actual)
        check(d["extra"]["count"]==1 and d["extra"]["sample"]==[".DS_Store"],"review exact bundle reports extra metadata")
        for n in BINARIES|{"release_identity.py","platform_profile.py","compiler-pins.json"}:shutil.copy2(n,root/n)
        subprocess.run([sys.executable,"release_identity.py"],cwd=root,env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1"),check=True,preexec_fn=lambda:os.umask(0o002),timeout=10)
        check(stat.S_IMODE((root/"release-identity.json").stat().st_mode)==0o644,"review generated identity mode normalized under umask 002")
    here=Path(".")
    source={f"{c}.anb":{"sha256":hashlib.sha256(Path(f"{c}.anb").read_bytes()).hexdigest()} for c in COMPONENTS}
    evidence=json.loads(Path("evidence/real-image-validation.json").read_text())
    validate_real_image_build(here,source,evidence)
    invalid=copy.deepcopy(evidence)
    invalid["inspection_receipts"]["debian"]["build_id"]="0"*64
    refused(lambda:validate_real_image_build(here,source,invalid),"review receipt build substitution rejected")
if __name__=="__main__":main()
