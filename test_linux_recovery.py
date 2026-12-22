import os
from pathlib import Path
import sys
import tempfile
from linux_recovery import responses, stage, unchanged, run_guest
import hashlib

def check(ok,label):
    if not ok:
        raise RuntimeError(label)
    print("PASS "+label)

def main():
    nonce="a"*48
    b=("IMAGE-DOCTOR-BOOT "+nonce+" Linux x86_64\n").encode()
    a=("IMAGE-DOCTOR-APP "+nonce+" PASS\n").encode()
    check(responses(b+a,nonce)==(True,True),"Linux smoke ordered fresh guest and Python response")
    for bad in (a+b,b+b+a,b+a+a,b.replace(b"x86_64",b"arm64")+a,b+a.replace(nonce.encode(),b"0"*48)):
        check(responses(bad,nonce)[1] is False,"Linux smoke refused invalid or duplicate response")
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        source=root/"source.raw"; target=root/"copy.raw"
        source.write_bytes(b"image"*2000)
        pin=hashlib.sha256(source.read_bytes()).hexdigest()
        info=stage(source,pin,target,1<<20)
        check(source.read_bytes()==target.read_bytes(),"Linux smoke exact disposable copy")
        unchanged(source,pin,info)
        try:
            stage(source,"0"*64,root/"bad-copy.raw",1<<20)
        except ValueError:
            print("PASS Linux smoke wrong digest refused")
        else:
            raise RuntimeError("wrong digest accepted")
        source.write_bytes(b"changed")
        try:
            unchanged(source,pin,info)
        except ValueError:
            print("PASS Linux smoke changed original refused")
        else:
            raise RuntimeError("changed original accepted")
        data,code=run_guest([sys.executable,"-c","print('fixture')"],root,10)
        check(code==0 and data==b"fixture\n","Linux smoke bounded console capture")
        try:
            run_guest([sys.executable,"-c","import sys;sys.stdout.write('x'*5000000)"],root,10)
        except ValueError:
            print("PASS Linux smoke console cap")
        else:
            raise RuntimeError("oversized console accepted")
        try:
            run_guest([sys.executable,"-c","import time;time.sleep(30)"],root,1)
        except ValueError:
            print("PASS Linux smoke guest deadline")
        else:
            raise RuntimeError("guest deadline not enforced")
if __name__=="__main__":
    main()
