import hashlib,json
from pathlib import Path
import tempfile
from normal_recovery import validate_manifest,load_manifest,file_response,GUEST_CODE

def check(ok,label):
    if not ok:raise RuntimeError(label)
    print("PASS "+label)

def refused(action,label):
    try:action()
    except (ValueError,TypeError,KeyError):print("PASS "+label)
    else:raise RuntimeError("unexpected pass "+label)

def main():
    row={"path":"/usr/lib/os-release","bytes":3,"sha256":hashlib.sha256(b"abc").hexdigest()}
    base={"schema":1,"files":[row]}
    check(validate_manifest(base)==[row],"normal recovery guest manifest validated")
    for p in ("../etc/passwd","/../tmp/x","/a//b","/a/./b","a","/a\n"):
        refused(lambda:validate_manifest({"schema":1,"files":[dict(row,path=p)]}),"normal recovery unsafe guest path refused")
    refused(lambda:validate_manifest({"schema":1,"files":[row,row]}),"normal recovery duplicate guest path refused")
    refused(lambda:validate_manifest({"schema":1,"files":[dict(row,bytes=(32<<20)+1)]}),"normal recovery excessive file size refused")
    refused(lambda:validate_manifest({"schema":1,"files":[dict(row,sha256="x"*64)]}),"normal recovery invalid file digest refused")
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp)/"manifest.json";p.write_text(json.dumps(base))
        check(load_manifest(p,hashlib.sha256(p.read_bytes()).hexdigest())==[row],"normal recovery guest manifest pinned")
        refused(lambda:load_manifest(p,"0"*64),"normal recovery wrong manifest digest refused")
    nonce="a"*48
    boot=("IMAGE-DOCTOR-BOOT "+nonce+" Linux x86_64\n").encode()
    app=("IMAGE-DOCTOR-APP "+nonce+" PASS\n").encode()
    files=("IMAGE-DOCTOR-FILES "+nonce+" PASS\n").encode()
    check(file_response(boot+app+files,nonce)=="passed","normal recovery ordered fresh file response")
    check(file_response(boot+app+files.replace(b"PASS",b"FAIL"),nonce)=="failed","normal recovery explicit guest content mismatch")
    for bad in (files+boot+app,boot+app+files+files,boot+app+files.replace(nonce.encode(),b"0"*48),boot+files):
        check(file_response(bad,nonce)=="not_observed","normal recovery stale, repeated or incomplete response refused")
    # Execute only the generated read-only member function against test-owned files.
    namespace={}
    exec(GUEST_CODE.split("nonce=NONCE_PLACEHOLDER",1)[0],namespace)
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp).resolve()/"fixture";p.write_bytes(b"abc")
        expected=dict(row,path=str(p))
        check(namespace["read_member"](str(p),expected),"normal recovery guest verifier reads exact bytes")
        p.write_bytes(b"abd")
        check(not namespace["read_member"](str(p),expected),"normal recovery guest verifier detects same-size corruption")
        link=Path(tmp).resolve()/"link";link.symlink_to(p)
        try:
            namespace["read_member"](str(link),expected)
        except OSError:
            print("PASS normal recovery guest verifier refuses symlinks")
        else:
            raise RuntimeError("symlink followed")
    compile(GUEST_CODE.replace("NONCE_PLACEHOLDER",repr(nonce)).replace("MANIFEST_PLACEHOLDER",repr([row])),"guest","exec")
    print("PASS normal recovery generated guest verifier parses")
if __name__=="__main__":main()
