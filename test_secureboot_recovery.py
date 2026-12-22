"""Portable secure boot response checks, not simulated firmware enforcement."""
from secureboot_recovery import secure_response,SECURE_CODE

def check(ok,label):
    if not ok:raise RuntimeError(label)
    print("PASS "+label)

def main():
    nonce="a"*48
    boot=("IMAGE-DOCTOR-BOOT "+nonce+" Linux x86_64\n").encode()
    fw=("IMAGE-DOCTOR-FIRMWARE "+nonce+" UEFI\n").encode()
    sb=("IMAGE-DOCTOR-SECUREBOOT "+nonce+" ENABLED\n").encode()
    app=("IMAGE-DOCTOR-APP "+nonce+" PASS\n").encode()
    check(secure_response(boot+fw+sb+app,nonce)=="passed","Secure Boot fresh enabled firmware response")
    check(secure_response(boot+fw+sb.replace(b"ENABLED",b"DISABLED")+app,nonce)=="failed","Secure Boot disabled refused")
    check(secure_response(boot+fw+sb.replace(b"ENABLED",b"UNKNOWN")+app,nonce)=="not_observed","Secure Boot unreadable state refused")
    for bad in (boot+fw+app,boot+sb+fw+app,boot+fw+app+sb,boot+fw+sb+sb+app,boot+fw+sb.replace(nonce.encode(),b"0"*48)+app,boot+fw.replace(b"UEFI",b"BIOS")+sb+app):
        check(secure_response(bad,nonce)=="not_observed","Secure Boot stale missing duplicate or non-UEFI response refused")
    check('value[4]' in SECURE_CODE and 'len(value)==5' in SECURE_CODE and '(sb,setup)==(1,0)' in SECURE_CODE,"Secure Boot exact enabled and enrolled flag observations")
    compile(SECURE_CODE.replace("NONCE_PLACEHOLDER",repr(nonce)).replace("MANIFEST_PLACEHOLDER","[]"),"guest","exec")
    print("PASS Secure Boot generated guest verifier parses")
if __name__=="__main__":main()
