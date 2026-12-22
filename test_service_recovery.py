"""Portable manifest, guest probe and ordered service-receipt regressions."""
import copy
import hashlib
import io
import json
from email.message import Message
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import patch,MagicMock
import service_guest as probe
from service_recovery import validate_service_manifest,load_service_manifest,guest_code,service_response


def check(ok,label):
    if not ok:
        raise RuntimeError(label)
    print("PASS "+label)


def refuse(fn,label):
    try:
        fn()
    except (ValueError,TypeError,KeyError,OSError):
        print("PASS "+label)
    else:
        raise RuntimeError("accepted "+label)


def fixture():
    return {"schema":1,"unit":"fixture.service","port":18672,
            "checks":[{"path":"/ledger","bytes":3,"sha256":hashlib.sha256(b"abc").hexdigest()}]}


def http_case(profile,body=b"abc",status=200,headers=None):
    h=Message()
    for k,v in (headers if headers is not None else [("Content-Length",str(len(body)))]):
        h[k]=v
    response=SimpleNamespace(status=status,headers=h,getheader=lambda k,default:h.get(k,default),
                             read=io.BytesIO(body).read)
    conn=MagicMock()
    conn.getresponse.return_value=response
    with patch("service_guest.http.client.HTTPConnection",return_value=conn) as factory:
        result=probe.endpoint_result(profile["port"],profile["checks"][0])
        factory.assert_called_once_with("127.0.0.1",profile["port"],timeout=probe.HTTP_TIMEOUT)
        conn.close.assert_called_once()
        return result


def test_manifest():
    p=fixture()
    check(validate_service_manifest(p)==p,"service manifest validated")
    for unit in ("--help","../../x.service","bad unit.service","name.socket"):
        refuse(lambda:validate_service_manifest(dict(p,unit=unit)),"service arbitrary unit selector refused")
    for port in (True,22,65536,-1):
        refuse(lambda:validate_service_manifest(dict(p,port=port)),"service invalid port refused")
    for path in ("https://host/x","//host/x","/../x","/x?token=1","/x\r\nHost:host","/%2e%2e/x"):
        refuse(lambda:validate_service_manifest(dict(p,checks=[dict(p["checks"][0],path=path)])),
               "service external or unsafe path refused")
    for field,value in (("bytes",65537),("sha256","x"*64),("bytes",True)):
        refuse(lambda:validate_service_manifest(dict(p,checks=[dict(p["checks"][0],**{field:value})])),
               "service resource or digest limit enforced")
    refuse(lambda:validate_service_manifest(dict(p,checks=p["checks"]*2)),"service duplicate endpoint refused")
    with tempfile.TemporaryDirectory() as tmp:
        f=Path(tmp)/"manifest.json";f.write_text(json.dumps(p))
        pin=hashlib.sha256(f.read_bytes()).hexdigest()
        check(load_service_manifest(f,pin)==p,"service manifest independently pinned")
        refuse(lambda:load_service_manifest(f,"0"*64),"service wrong manifest digest refused")


def test_http():
    p=fixture()
    check(http_case(p)=="passed","service exact body digest")
    check(http_case(p,body=b"abd")=="failed","service same-length wrong data rejected")
    check(http_case(p,status=302)=="failed","service redirect refused")
    check(http_case(p,body=b"a",headers=[("Content-Length","3")])=="failed","service truncated body rejected")
    for headers in ([("Content-Length","3"),("Content-Length","3")],
                    [("Transfer-Encoding","chunked")],[("Content-Length","70000")],
                    [("Content-Length","3"),("Content-Encoding","gzip")],
                    [("Content-Length","+3")],[]):
        check(http_case(p,headers=headers)=="blocked","service ambiguous or over-budget response blocked")
    conn=MagicMock();conn.request.side_effect=TimeoutError("timeout")
    with patch("service_guest.http.client.HTTPConnection",return_value=conn):
        check(probe.endpoint_result(18672,p["checks"][0])=="blocked","service connection timeout blocked")


def test_unit_and_ownership():
    reply=b"MainPID=42\nLoadState=loaded\nActiveState=active\nSubState=running\n"
    with patch("service_guest.subprocess.run",return_value=SimpleNamespace(stdout=reply,returncode=0)) as run:
        check(probe.unit_state("fixture.service")==("passed",42),"service running unit and PID observed")
        check(run.call_args.args[0][0]=="/usr/bin/systemctl" and "show" in run.call_args.args[0]
              and run.call_args.args[0][-1]=="fixture.service","service probe never starts or restarts unit")
    for reply in (b"MainPID=0\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n",
                  b"MainPID=0\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n"):
        with patch("service_guest.subprocess.run",return_value=SimpleNamespace(stdout=reply,returncode=0)):
            check(probe.unit_state("fixture.service")[0]=="failed","service inactive or missing unit refused")
    with patch("service_guest.subprocess.run",return_value=SimpleNamespace(stdout=b"x"*5000,returncode=0)):
        check(probe.unit_state("fixture.service")[0]=="blocked","service unit output budget")
    tcp=b"header\n 0: 0100007F:48F0 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 12345\n"
    class Scanner:
        def __enter__(self): return iter([SimpleNamespace(path="/proc/42/fd/3")])
        def __exit__(self,*args): pass
    # 0x48f0 = 18672
    with patch("builtins.open",return_value=io.BytesIO(tcp)),patch("service_guest.os.scandir",return_value=Scanner()),patch("service_guest.os.readlink",return_value="socket:[12345]"):
        check(probe.listener_owned(42,18672),"service loopback listener owned by MainPID")
    with patch("builtins.open",return_value=io.BytesIO(tcp)),patch("service_guest.os.scandir",return_value=Scanner()),patch("service_guest.os.readlink",return_value="socket:[999]"):
        check(not probe.listener_owned(42,18672),"service probe refuses unrelated listener")
    with patch("builtins.open",return_value=io.BytesIO(tcp.replace(b"0100007F",b"00000000"))):
        check(not probe.listener_owned(42,18672),"service wildcard listener refused")
    p=fixture()
    with patch("service_guest.unit_state",side_effect=[("passed",42),("passed",43)]),patch("service_guest.listener_owned",return_value=True),patch("service_guest.endpoint_result",return_value="passed"):
        check(probe.observe_service(p)=="blocked","service restarted PID cannot pass")
    with patch("service_guest.unit_state",return_value=("passed",42)),patch("service_guest.listener_owned",return_value=True),patch("service_guest.endpoint_result",return_value="passed"):
        check(probe.check_service(p)=="passed","service bounded stable live observation")


def test_protocol():
    nonce="a"*48
    pre=(f"IMAGE-DOCTOR-BOOT {nonce} Linux x86_64\nIMAGE-DOCTOR-FIRMWARE {nonce} UEFI\n"
         f"IMAGE-DOCTOR-SECUREBOOT {nonce} ENABLED\nIMAGE-DOCTOR-APP {nonce} PASS\n"
         f"IMAGE-DOCTOR-FILES {nonce} PASS\n").encode()
    msg=f"IMAGE-DOCTOR-SERVICE {nonce} PASSED\n".encode()
    check(service_response(pre+msg,nonce)=="passed","service ordered fresh response")
    check(service_response(pre+msg.replace(b"PASSED",b"FAILED"),nonce)=="failed","service distinct negative reply")
    check(service_response(pre+msg.replace(b"PASSED",b"BLOCKED"),nonce)=="blocked","service blocked not passed")
    for bad in (msg+pre,pre+msg+msg,pre+msg.replace(nonce.encode(),b"0"*48),pre.replace(b"ENABLED",b"DISABLED")+msg):
        check(service_response(bad,nonce)=="not_observed","service stale duplicate premature or insecure reply refused")
    p=fixture()
    p["checks"][0]["path"]="/SERVICE_PROFILE_PLACEHOLDER"
    script=guest_code(nonce,[{"path":"/SERVICE_PROFILE_PLACEHOLDER","bytes":1,"sha256":"a"*64}],p)
    check(script.count("/SERVICE_PROFILE_PLACEHOLDER")==2,"service template inserts literal paths once")
    compile(script,"guest","exec")
    print("PASS service generated guest code parses")


if __name__=="__main__":
    test_manifest()
    test_http()
    test_unit_and_ownership()
    test_protocol()
