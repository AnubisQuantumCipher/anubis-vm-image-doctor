"""Portable SQLite recovery query and fresh guest response checks."""
import hashlib
import sqlite3
from pathlib import Path
import tempfile
from app_recovery import validate_sqlite_manifest,guest_code,sqlite_response
from sqlite_guest import canonical_rows,check_connection,read_database

def check(ok,label):
    if not ok:raise RuntimeError(label)
    print("PASS "+label)

def refuse(fn,label):
    try:fn()
    except (ValueError,TypeError,KeyError):print("PASS "+label)
    else:raise RuntimeError("unexpected pass "+label)

def make_query():
    rows=[(1,"alpha",125),(2,"beta",250),(3,"gamma",500)]
    return {"table":"ledger","columns":["id","name","amount"],"expected_rows":3,
            "expected_sha256":hashlib.sha256(canonical_rows(rows)).hexdigest()}

def database():
    conn=sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE ledger(id INTEGER PRIMARY KEY,name TEXT,amount INTEGER)")
    conn.executemany("INSERT INTO ledger VALUES (?,?,?)",[(3,"gamma",500),(1,"alpha",125),(2,"beta",250)])
    return conn

def main():
    q=make_query();profile={"schema":1,"database":{"path":"/var/lib/demo.sqlite","bytes":4096,"sha256":"a"*64},"checks":[q]}
    check(validate_sqlite_manifest(profile)==profile,"SQLite recovery declarative manifest accepted")
    for bad in ('ledger;DROP TABLE ledger','a"b','x y'):
        refuse(lambda:validate_sqlite_manifest(dict(profile,checks=[dict(q,table=bad)])),"SQLite recovery SQL identifier injection refused")
    refuse(lambda:validate_sqlite_manifest(dict(profile,checks=[dict(q,columns=["id","id"])])),"SQLite recovery duplicate columns refused")
    refuse(lambda:validate_sqlite_manifest(dict(profile,checks=[dict(q,expected_rows=129)])),"SQLite recovery over-budget rows refused")
    for cols in (["not_present"],["id","not_present"]):
        c=database()
        try:check(check_connection(c,[dict(q,columns=cols)])=="failed","SQLite recovery missing column rejected")
        finally:c.close()
    for qry,expected,label in ((q,"passed","SQLite recovery exact query result"),
                               (dict(q,expected_sha256="0"*64),"failed","SQLite recovery wrong expected query digest rejected"),
                               (dict(q,expected_rows=2),"failed","SQLite recovery wrong row count rejected")):
        c=database()
        try:check(check_connection(c,[qry])==expected,label)
        finally:c.close()
    c=database()
    try:
        c.execute("CREATE VIEW alias AS SELECT * FROM ledger")
        check(check_connection(c,[dict(q,table="alias")])=="failed","SQLite recovery view not accepted as table")
    finally:c.close()
    refuse(lambda:canonical_rows([(b"blob",)]),"SQLite recovery unsupported cell type refused")
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp).resolve();db=root/"db.sqlite"
        c=sqlite3.connect(str(db));c.execute("CREATE TABLE sample(id INTEGER)");c.commit();c.close()
        expected={"path":str(db),"bytes":db.stat().st_size,"sha256":hashlib.sha256(db.read_bytes()).hexdigest()}
        status,data=read_database(expected)
        check(status=="passed" and data==db.read_bytes(),"SQLite recovery pinned database bytes read")
        (root/"db.sqlite-wal").write_bytes(b"fixture")
        check(read_database(expected)[0]=="blocked","SQLite recovery uncheckpointed sidecar blocked")
        (root/"db.sqlite-wal").unlink()
        check(read_database(dict(expected,sha256="0"*64))[0]=="failed","SQLite recovery wrong database hash refused")
        link=root/"alias.sqlite";link.symlink_to(db)
        check(read_database(dict(expected,path=str(link)))[0]!="passed","SQLite recovery symlink refused")
    nonce="a"*48
    pre=("IMAGE-DOCTOR-BOOT "+nonce+" Linux x86_64\nIMAGE-DOCTOR-FIRMWARE "+nonce+" UEFI\nIMAGE-DOCTOR-SECUREBOOT "+nonce+" ENABLED\nIMAGE-DOCTOR-APP "+nonce+" PASS\nIMAGE-DOCTOR-FILES "+nonce+" PASS\n").encode()
    result=("IMAGE-DOCTOR-SQLITE "+nonce+" PASSED\n").encode()
    check(sqlite_response(pre+result,nonce)=="passed","SQLite recovery ordered fresh true query result")
    check(sqlite_response(pre+result.replace(b"PASSED",b"FAILED"),nonce)=="failed","SQLite recovery explicit wrong result")
    check(sqlite_response(pre+result+result,nonce)=="not_observed","SQLite recovery repeated response refused")
    check(sqlite_response(result+pre,nonce)=="not_observed","SQLite recovery premature response refused")
    check(sqlite_response(pre+result.replace(nonce.encode(),b"0"*48),nonce)=="not_observed","SQLite recovery stale nonce refused")
    unusual=dict(profile,database=dict(profile["database"],path="/var/lib/SQLITE_PROFILE_PLACEHOLDER"))
    generated=guest_code(nonce,[{"path":"/var/lib/SQLITE_PROFILE_PLACEHOLDER","bytes":1,"sha256":"a"*64}],unusual)
    check(generated.count("/var/lib/SQLITE_PROFILE_PLACEHOLDER")==2,"SQLite guest template inserts literal paths once")
    compile(generated,"guest","exec")
    compile(guest_code(nonce,[],profile),"guest","exec")
    print("PASS SQLite generated guest verifier parses")
if __name__=="__main__":main()
