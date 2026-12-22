"""Portable UEFI challenge protocol tests, not firmware emulation."""
from uefi_recovery import firmware_response,UEFI_CODE,CODE_BYTES,VARS_BYTES

def check(ok,label):
    if not ok: raise RuntimeError(label)
    print("PASS "+label)

def main():
    nonce="a"*48
    boot=("IMAGE-DOCTOR-BOOT "+nonce+" Linux x86_64\n").encode()
    app=("IMAGE-DOCTOR-APP "+nonce+" PASS\n").encode()
    fw=("IMAGE-DOCTOR-FIRMWARE "+nonce+" UEFI\n").encode()
    check(firmware_response(boot+fw+app,nonce)=="passed","UEFI fresh firmware attestation")
    check(firmware_response(boot+fw.replace(b"UEFI",b"BIOS")+app,nonce)=="failed","UEFI rejects BIOS fallback")
    for bad in (fw+boot+app,boot+app+fw,boot+fw+fw+app,boot+app,boot+fw.replace(nonce.encode(),b"0"*48)+app,boot+fw+app+app,boot.replace(b"x86_64",b"arm64")+fw+app):
        check(firmware_response(bad,nonce)=="not_observed","UEFI refuses stale duplicate incomplete or unordered response")
    check(CODE_BYTES+VARS_BYTES==4<<20,"UEFI fixed paired flash geometry")
    check('/sys/firmware/efi' in UEFI_CODE and UEFI_CODE.count("IMAGE-DOCTOR-FIRMWARE")==1,"UEFI guest observes firmware instead of assuming it")
    compile(UEFI_CODE.replace("NONCE_PLACEHOLDER",repr(nonce)).replace("MANIFEST_PLACEHOLDER","[]"),"guest","exec")
    print("PASS UEFI generated guest verifier parses")
if __name__=="__main__":main()
