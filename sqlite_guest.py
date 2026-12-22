"""Bounded declarative SQLite recovery checks; imported as source into trusted guest."""
import hashlib
import json
import os
import re
import sqlite3
import stat

MAX_DB=32<<20
MAX_QUERY_ROWS=128
MAX_COLUMNS=16
MAX_CHECKS=8
MAX_RESULT=64<<10
NAME=re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")

def canonical_rows(rows):
    total=0
    for row in rows:
        for value in row:
            if type(value) is str:
                if len(value)>4096:raise ValueError("cell too large")
                total+=len(value.encode("utf-8"))
            elif value is None or type(value) is int:total+=24
            else:raise ValueError("unsupported cell type")
            if total>MAX_RESULT:raise ValueError("result budget exceeded")
    encoded=json.dumps(rows,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()
    if len(encoded)>MAX_RESULT:raise ValueError("encoded result budget exceeded")
    return encoded

def ident(value):
    if type(value) is not str or NAME.fullmatch(value) is None:raise ValueError("invalid SQL identifier")
    return '"'+value+'"'

def check_connection(connection, checks):
    """No caller-provided SQL. Query only ordinary tables, deterministic all-column ordering."""
    connection.execute("PRAGMA trusted_schema=OFF")
    connection.execute("PRAGMA query_only=ON")
    if connection.execute("PRAGMA query_only").fetchone()!=(1,):return "blocked"
    if connection.execute("PRAGMA trusted_schema").fetchone()!=(0,):return "blocked"
    budget=[2000]
    def progress():
        budget[0]-=1
        return int(budget[0]<0)
    connection.set_progress_handler(progress,1000)
    try:
        if connection.execute("PRAGMA integrity_check(1)").fetchone()!=("ok",):return "failed"
        for check in checks:
            table=check["table"];cols=check["columns"]
            record=connection.execute("SELECT type,sql FROM main.sqlite_schema WHERE name=?",(table,)).fetchall()
            if len(record)!=1 or record[0][0]!="table" or not isinstance(record[0][1],str) or not record[0][1].upper().startswith("CREATE TABLE"):
                return "failed"
            # Confirm columns really exist; SQLite may otherwise interpret a double-quoted absent name as a string.
            actual=connection.execute("PRAGMA main.table_info("+ident(table)+")").fetchall()
            if any(column not in {row[1] for row in actual} for column in cols):return "failed"
            fields=",".join(ident(c) for c in cols)
            order=",".join(ident(c)+" COLLATE BINARY" for c in cols)
            query="SELECT "+fields+" FROM main."+ident(table)+" ORDER BY "+order+" LIMIT "+str(MAX_QUERY_ROWS+1)
            rows=[]; result_bytes=0
            for row in connection.execute(query):
                if len(rows)>=MAX_QUERY_ROWS:return "failed"
                result_bytes+=len(canonical_rows([row]))
                if result_bytes>MAX_RESULT:return "blocked"
                rows.append(row)
            if len(rows)!=check["expected_rows"]:return "failed"
            if hashlib.sha256(canonical_rows(rows)).hexdigest()!=check["expected_sha256"]:return "failed"
        return "passed"
    except (sqlite3.Error,ValueError,UnicodeError):
        return "blocked"
    finally:
        connection.set_progress_handler(None,0)

def read_database(database):
    path=database["path"]
    components=path.split("/")[1:]
    parent=os.open("/",os.O_RDONLY|os.O_DIRECTORY)
    try:
        for part in components[:-1]:
            new=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
            os.close(parent);parent=new
        name=components[-1]
        def sidecars():
            for suffix in ("-wal","-shm","-journal"):
                try:os.stat(name+suffix,dir_fd=parent,follow_symlinks=False)
                except FileNotFoundError:continue
                return True
            return False
        if sidecars():return "blocked",None
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        try:
            before=os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_size!=database["bytes"] or before.st_size>MAX_DB:
                return "failed",None
            data=bytearray()
            while len(data)<before.st_size:
                block=os.read(fd,min(1<<20,before.st_size-len(data)))
                if not block:return "failed",None
                data.extend(block)
            after=os.fstat(fd)
            if (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns) or sidecars():
                return "blocked",None
            if hashlib.sha256(data).hexdigest()!=database["sha256"]:return "failed",None
            if data[:16]!=b"SQLite format 3\x00" or data[18:20]!=b"\x01\x01":
                return "blocked",None
            return "passed",bytes(data)
        finally:os.close(fd)
    except FileNotFoundError:return "failed",None
    except OSError:return "blocked",None
    finally:os.close(parent)

def check_database(profile):
    status,data=read_database(profile["database"])
    if status!="passed":return status
    con=sqlite3.connect(":memory:")
    try:
        if not hasattr(con,"deserialize"):return "blocked"
        con.deserialize(data)
        con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH,1<<20)
        return check_connection(con,profile["checks"])
    except (sqlite3.Error,ValueError,AttributeError):return "blocked"
    finally:con.close()
