"""Bounded guest-only observation of a pre-existing systemd loopback HTTP service."""
import hashlib
import http.client
import subprocess
import time
import os
import re
import signal

MAX_ENDPOINTS = 4
MAX_BODY = 64 << 10
MAX_UNIT_REPLY = 4096
HTTP_TIMEOUT = 3
MAX_TCP = 64 << 10
MAX_FDS = 256
SERVICE_DEADLINE = 25


def unit_state(unit):
    """No start/restart, shell, arbitrary executable, or mutation authority."""
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl","show","--no-pager",
             "--property=LoadState,ActiveState,SubState,MainPID","--",unit],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            timeout=5,check=False)
    except (OSError,subprocess.SubprocessError):
        return "blocked",None
    if len(result.stdout)>MAX_UNIT_REPLY:
        return "blocked",None
    try:
        pairs=[line.split("=",1) for line in result.stdout.decode("ascii").splitlines()]
        if len(pairs)!=4 or len(dict(pairs))!=4:
            return "blocked",None
        state=dict(pairs)
        if set(state)!={"LoadState","ActiveState","SubState","MainPID"}:
            return "blocked",None
        if state["LoadState"]=="not-found":
            return "failed",None
        if result.returncode!=0:
            return "blocked",None
        pid=int(state["MainPID"])
        if (state["LoadState"],state["ActiveState"],state["SubState"])!=("loaded","active","running") or pid<=0:
            return "failed",None
        return "passed",pid
    except (UnicodeError,ValueError,TypeError):
        return "blocked",None


def listener_owned(pid, port):
    """Require the exact IPv4 loopback LISTEN socket to be owned by MainPID."""
    try:
        with open("/proc/net/tcp","rb") as stream:
            data=stream.read(MAX_TCP+1)
        if len(data)>MAX_TCP:
            return False
        expected=f"0100007F:{port:04X}"
        candidates=[]
        for line in data.decode("ascii").splitlines()[1:]:
            fields=line.split()
            if len(fields)<10:
                return False
            if fields[3]=="0A" and fields[1].endswith(f":{port:04X}"):
                if fields[1]!=expected or not fields[9].isdigit():
                    return False
                candidates.append(fields[9])
        if len(candidates)!=1:
            return False
        desired="socket:["+candidates[0]+"]"
        found=False
        with os.scandir(f"/proc/{pid}/fd") as entries:
            for i,entry in enumerate(entries):
                if i>=MAX_FDS:
                    return False
                try:
                    if os.readlink(entry.path)==desired:
                        found=True
                except FileNotFoundError:
                    return False
        return found
    except (OSError,UnicodeError,ValueError):
        return False


def endpoint_result(port, check):
    """Read-only GET of a fixed loopback endpoint; no proxy, redirects, or credentials."""
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=HTTP_TIMEOUT)
    deadline=time.monotonic()+HTTP_TIMEOUT
    try:
        conn.request("GET",check["path"],headers={"Accept-Encoding":"identity","Connection":"close"})
        response=conn.getresponse()
        if response.status!=200:
            return "failed"
        if response.getheader("Content-Encoding","identity")!="identity":
            return "blocked"
        # Require one exact content length; no ambiguous transfer coding.
        lengths=response.headers.get_all("Content-Length",[])
        if response.headers.get_all("Transfer-Encoding",[]) or len(lengths)!=1:
            return "blocked"
        if re.fullmatch(r"[0-9]{1,6}",lengths[0]) is None:
            return "blocked"
        try:
            length=int(lengths[0])
        except (ValueError,TypeError):
            return "blocked"
        if not 0<=length<=MAX_BODY:
            return "blocked"
        if length!=check["bytes"]:
            return "failed"
        h=hashlib.sha256()
        remaining=length
        while remaining:
            if time.monotonic()>deadline:
                return "blocked"
            block=response.read(min(4096,remaining))
            if not block:
                return "failed"
            h.update(block)
            remaining-=len(block)
        if time.monotonic()>deadline:
            return "blocked"
        return "passed" if h.hexdigest()==check["sha256"] else "failed"
    except (OSError,http.client.HTTPException,ValueError):
        return "blocked"
    finally:
        conn.close()


def observe_service(profile):
    initial,pid=unit_state(profile["unit"])
    if initial!="passed":
        return initial
    if not listener_owned(pid,profile["port"]):
        return "blocked"
    results=[endpoint_result(profile["port"],row) for row in profile["checks"]]
    after,next_pid=unit_state(profile["unit"])
    if after!="passed":
        return after
    if pid!=next_pid or not listener_owned(next_pid,profile["port"]):
        return "blocked"
    if "failed" in results:
        return "failed"
    return "passed" if all(r=="passed" for r in results) else "blocked"


class DeadlineExceeded(Exception):
    pass


def check_service(profile):
    """Bound the entire guest probe even if a response dribbles bytes."""
    def expired(_signum,_frame):
        raise DeadlineExceeded()
    old=signal.signal(signal.SIGALRM,expired)
    try:
        signal.setitimer(signal.ITIMER_REAL,SERVICE_DEADLINE)
        return observe_service(profile)
    except DeadlineExceeded:
        return "blocked"
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        signal.signal(signal.SIGALRM,old)
