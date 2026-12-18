"""Read-only QMP observer for the regular virtio shutdown. Never issues quit/stop."""
import hashlib
import json
from pathlib import Path
import socket
import time

class Observer:
    def __init__(self,path,deadline=6):
        end=time.monotonic()+deadline;self.sock=socket.socket(socket.AF_UNIX)
        try:
            while True:
                try:self.sock.connect(str(path));break
                except (FileNotFoundError,ConnectionRefusedError):
                    if time.monotonic()>=end:raise TimeoutError("no QMP socket")
                    time.sleep(.025)
            self.reader=self.sock.makefile("rb")
            greeting=self._get(end)
            if not isinstance(greeting.get("QMP"),dict):raise ValueError("no QMP greeting")
            self.sock.sendall(b'{"execute":"qmp_capabilities","id":"wp86"}\n')
            while True:
                r=self._get(end)
                if "error" in r or r.get("event")=="SHUTDOWN":raise ValueError("unexpected QMP during handshake")
                if r.get("id")=="wp86" and "return" in r:break
        except BaseException:
            self.close()
            raise
    def _get(self,end):
        t=end-time.monotonic()
        if t<=0:raise TimeoutError("QMP deadline expired")
        self.sock.settimeout(t);line=self.reader.readline(131073)
        if not line:raise ValueError("QMP disconnected without required event")
        if len(line)>131072:raise ValueError("oversized QMP line")
        r=json.loads(line)
        if not isinstance(r,dict):raise ValueError("bad QMP message")
        return r
    def finish(self,proc,serial_path,result_path,deadline=15):
        # Called before the enclosing harness can force a stop. A printed S5 message alone is insufficient.
        end=time.monotonic()+deadline
        while True:
            event=self._get(end)
            if event.get("event")=="RESET":raise ValueError("unexpected reset")
            if event.get("event")=="SHUTDOWN":break
        if not (event.get("data",{}).get("guest") is True and event["data"].get("reason")=="guest-shutdown"):
            raise ValueError("not guest-initiated shutdown: "+str(event.get("data")))
        rc=proc.wait(timeout=max(0,end-time.monotonic()))
        if rc!=0:raise ValueError("nonzero QEMU exit: "+str(rc))
        payload={"format":"wp86.virtio-poweroff.v1","events":[event],"returncode":rc,"before_monitor_stop":True,"serial_sha256":hashlib.sha256(Path(serial_path).read_bytes()).hexdigest()}
        with Path(result_path).open("x") as f:json.dump(payload,f);f.write("\n")
    def close(self):
        if hasattr(self,"reader"):self.reader.close()
        self.sock.close()
