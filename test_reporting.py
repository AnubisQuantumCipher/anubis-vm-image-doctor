"""Exhaustive reporting matrix and bounded QCOW2 header checks."""
import itertools
import struct
from doctor import filesystem_summary
from qcow2_header import observe
from ext_health import check_ext_candidates,check_ext,MAX_EXT_BYTES,MIN_FREE_AFTER_COPY,ExtBudget
from unittest.mock import patch


def require(value, label):
    if not value: raise AssertionError(label)


def main():
    states=("not_requested","checked_clean","checker_failed","not_checked_budget","not_checked_tool","requested_blocked")
    for fat,ext in itertools.product(states,repeat=2):
        r=filesystem_summary("gpt",fat,ext)
        req=[s for s in (fat,ext) if s!="not_requested"]
        require((r=="not_tested")== (not req),(fat,ext,r))
        require((r=="selected_filesystem_checks_failed")== ("checker_failed" in req),(fat,ext,r))
        require((r=="both_requested_checks_clean")== (fat==ext=="checked_clean"),(fat,ext,r))
        require((r=="one_requested_check_clean")== (req==["checked_clean"]),(fat,ext,r))
        require((r=="selected_filesystem_checks_incomplete")== (bool(req) and "checker_failed" not in req and any(s!="checked_clean" for s in req)),(fat,ext,r))
    print("PASS all 36 selected-filesystem summary combinations")
    header=bytearray(65536); header[:4]=b"QFI\xfb";struct.pack_into(">I",header,4,3);struct.pack_into(">I",header,20,16);struct.pack_into(">Q",header,24,1<<30);struct.pack_into(">I",header,100,104)
    def run(data):
        reads=[]
        def read(fd,offset,count,total):
            reads.append((offset,count)); require(offset==0 and count<=104,"unexpected header read"); return data[offset:offset+count]
        result=observe(0,len(data),read);require(len(reads)<=2,"unbounded read count");return result
    for field, offset, value, fmt, status in (("version",4,4,">I","unsupported_version"),("cluster bits",20,31,">I","unsupported_cluster_geometry"),("header length",100,70000,">I","invalid_header_bounds"),("dirty",72,1,">Q","dirty_flag_set"),("corrupt",72,2,">Q","corrupt_flag_set"),("external",72,4,">Q","external_or_encrypted_dependency"),("encrypt",32,1,">I","external_or_encrypted_dependency"),("unknown feature",72,1<<63,">Q","unsupported_incompatible_features")):
        b=bytearray(header);struct.pack_into(fmt,b,offset,value); x=run(b);require(x["header_status"]==status,(field,x));require(x["internal_structure"]=="not_checked",field)
    b=bytearray(header);struct.pack_into(">QI",b,8,200,8);require(run(b)["header_status"]=="external_or_encrypted_dependency","backing file must not be opened")
    require(run(header[:50])["header_status"]=="truncated","short header")
    require(run(header)["virtual_bytes"]==1<<30 and run(header)["header_status"]=="observed","valid observed header")
    print("PASS bounded QCOW2 header observations, missing/unknown fields, dependencies and flags")
    with patch("ext_health.check_ext",return_value="checked_clean") as checker:
        value,rows,overflow=check_ext_candidates(0,[(0,1024),(2048,MAX_EXT_BYTES+1)],None,MAX_EXT_BYTES+4096,None)
        require(value=="not_checked_budget" and len(rows)==2 and not overflow and checker.call_count==1,(value,rows))
    with patch("ext_health.check_ext",return_value="checker_failed"):
        value,rows,overflow=check_ext_candidates(0,[(0,1024),(2048,MAX_EXT_BYTES+1)],None,MAX_EXT_BYTES+4096,None)
        require(value=="checker_failed",value)
    with patch("ext_health.check_ext",return_value="checked_clean") as checker:
        value,rows,overflow=check_ext_candidates(0,[(i*1024,1024) for i in range(9)],None,10240,None)
        require(value=="not_checked_budget" and overflow and len(rows)==8 and checker.call_count==8,(value,rows))
    print("PASS multi-volume budget, failure precedence and bounded count")
    with patch("ext_health.check_ext",return_value="checked_clean") as checker:
        value,rows,overflow=check_ext_candidates(0,[(0,3<<30),(3<<30,1<<30)],None,4<<30,None,ExtBudget(4<<30,4<<30,300))
        require(value=="checked_clean" and checker.call_count==2,(value,rows))
    for limits in ((0,0,60), (2<<30,1<<30,60), (17<<40,17<<40,60), (1<<30,2<<30,86401)):
        try: ExtBudget(*limits)
        except ValueError: pass
        else: raise AssertionError("invalid budget accepted")
    print("PASS explicit larger scratch budget and rejected unbounded requests")
    from types import SimpleNamespace
    def forbidden(*args): raise AssertionError("reader was called without sufficient space or time")
    with patch("ext_health.shutil.disk_usage",return_value=SimpleNamespace(free=MIN_FREE_AFTER_COPY)):
        require(check_ext(0,0,1024,forbidden,1024,"/unused",ExtBudget())=="not_checked_space","reserve not enforced")
    with patch("ext_health.shutil.disk_usage",return_value=SimpleNamespace(free=MIN_FREE_AFTER_COPY+4096)), patch("ext_health.time.monotonic",side_effect=(0,61)):
        require(check_ext(0,0,1024,forbidden,1024,"/unused",ExtBudget())=="not_checked_timeout","deadline not enforced")
    print("PASS scratch reserve and copy deadline prevent reads")

if __name__=="__main__": main()
