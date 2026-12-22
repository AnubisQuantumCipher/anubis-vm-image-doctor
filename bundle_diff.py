"""Bounded exact inventory difference report; never ignores or deletes extra metadata."""
import argparse,json
from bundle import load_manifest,capture
from assurance import decide,PASSED,FAILED,BLOCKED

MAX_REPORTED=32
def differences(expected,actual):
    left={r["path"]:r for r in expected["files"]}
    right={r["path"]:r for r in actual["files"]}
    groups={"missing":sorted(left.keys()-right.keys()),"extra":sorted(right.keys()-left.keys()),
            "changed":sorted(n for n in left.keys()&right.keys() if left[n]!=right[n]),
            "missing_directories":sorted(set(expected["directories"])-set(actual["directories"])),
            "extra_directories":sorted(set(actual["directories"])-set(expected["directories"]))}
    return {k:{"count":len(v),"sample":v[:MAX_REPORTED]} for k,v in groups.items()}

def cli(argv):
    p=argparse.ArgumentParser(prog="doctor.py bundle-diff")
    p.add_argument("root");p.add_argument("--manifest",required=True);p.add_argument("--expected-manifest-sha256",required=True)
    a=p.parse_args(argv)
    try:
        expected=load_manifest(a.manifest,a.expected_manifest_sha256)
        actual=capture(a.root,expected["disks"],expected["required"])
        equal=actual==expected
        print(json.dumps({"manifest_identity":"matched" if equal else "mismatch",
              "bundle_policy":decide(PASSED if equal else FAILED),"differences":differences(expected,actual),
              "dependency_declarations_match":expected["dependencies"]==actual["dependencies"],
              "metadata_policy":"exact; no files silently ignored","original_disposal_authorized":False}))
        return 0 if equal else 3
    except (OSError,ValueError,RuntimeError,TypeError,KeyError,RecursionError) as e:
        print(json.dumps({"bundle_policy":"incomplete","error":str(e),"original_disposal_authorized":False}))
        return 2
