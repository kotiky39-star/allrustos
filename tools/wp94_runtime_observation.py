"""Opt-in observation of stock local QEMU process / COM1. Never launches any process.
One HMP info command per boot, no guest input, no reading or opening device files.
The parent launcher separately owns the fixed source, OVMF/FAT, lease and resources.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import time
import wp94_peer_binding as peer

PHASES=("main","crash-panic","crash-dumpcat","crash-exception","virtio","nvme","tcp","virtio-net")
BIN=Path("/usr/bin/qemu-system-x86_64")
PIN="a2250f5e2b3b07c754473c0817df1cccf6c3c2443fc616dc474c4c311fa6ef1c"
LIMIT=16*1024*1024
GREETING=b"QEMU 11.1.2 monitor - type 'help' for more information"
PROMPT=b"(qemu) "
QUERY=b"info kvm"
REDRAW=b"".join(b"\x1b[D"*i+QUERY[:i+1]+b"\x1b[K" for i in range(len(QUERY)))

def need(ok,msg):
    if not ok: raise ValueError(msg)

def hx(b): return hashlib.sha256(b).hexdigest()

def inode(s): return (s.st_dev,s.st_ino)
def stable(s): return (*inode(s),s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_nlink)
def one_reg(s):
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1,"expected one ordinary, unaliased file")

def pin_binary():
    fd=os.open(BIN,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        pre=os.fstat(f.fileno())
        need(stat.S_ISREG(pre.st_mode) and 0<pre.st_size<=64*1024*1024,"wrong QEMU regular file")
        need(hashlib.file_digest(f,"sha256").hexdigest()==PIN,"wrong QEMU binary")
        need(stable(pre)==stable(os.fstat(f.fileno()))==stable(BIN.lstat()),"QEMU changed during pin")
        return stable(pre)

def parsed_banner(raw):
    need(raw in (GREETING+b"\n"+PROMPT,GREETING+b"\r\n"+PROMPT),"HMP initial greeting is not a single pinned, clean prompt")

def parsed_kvm(raw):
    # QEMU util/readline.c redraws the partial command for each byte. Do not remove
    # arbitrary terminal controls. Only exact expansion or a plain command echo
    # and precisely one complete enabled result, followed by the idle prompt.
    ok=any(raw==echo+nl+b"kvm support: enabled"+nl+PROMPT
           for echo in (REDRAW,QUERY) for nl in (b"\r\n",b"\n"))
    need(ok,"missing, extraneous or disabled HMP KVM reply")
    return True

def read_prompt(sock,seconds=4):
    stop=time.monotonic()+seconds
    data=bytearray()
    while not data.endswith(PROMPT):
        now=time.monotonic()
        need(now<stop and len(data)<4096,"HMP frame exceeds time/size bound")
        sock.settimeout(stop-now)
        part=sock.recv(4096-len(data))
        need(part,"HMP closed before complete prompt")
        data.extend(part)
    return bytes(data)

def image_ready_enabled(args):
    """Proposed startup barrier for opt-in ordinary2 only; never launches QEMU."""
    value=os.environ.get("QAH_WP94_IMAGE_READY_HMP","")
    need(value in ("","1"),"invalid WP9.4 HMP ready switch")
    if not value:
        return False
    need(args.smp==2 and not args.only and not args.volume_inventory and not args.kvm and
         not args.wp94_module_heap and not args.wp94_heap_witness and
         args.qemu==str(BIN) and args.image=="build/test.img" and
         args.extra=="-enable-kvm -cpu host" and
         os.environ.get("QAH_WP94_MONITOR_PEER","")=="" and
         all(os.environ.get(k)==v for k,v in (
             ("QAH_WP94_RUNTIME_AUDIT","1"), ("QAH_WP94_IMAGE_BIND","1"),
             ("QAH_WP94_ORDINARY2_PIN_V3","1"), ("QAH_WP94_BOOT_EFI_REPRO","1"),
             ("QAH_WP94_IMAGE_LANE","ordinary-off-smp2"))) and
         not any(os.environ.get(k) for k in (
             "QAH_WP86_WORK_SEED","QAH_WP86_OBSERVE_POWEROFF","QAH_WP87_MATRIX")),
         "WP9.4 HMP ready requires the exact proposed V3 ordinary-off-smp2 image audit")
    return True


def same_peer(before,after):
    for k in ("pid","start_ticks","peer_uid","peer_gid","socket_dev","socket_ino"):
        need(before[k]==after[k],"monitor or child rebound during WP9.4 observation")


def ready_prompt(sock,proc,birth,before,phase):
    """A connected AF_UNIX socket alone does not mean QEMU has its final drive FD."""
    timeout=sock.gettimeout()
    try:
        start=time.monotonic_ns()
        greeting=read_prompt(sock)
        parsed_banner(greeting)
        received=time.monotonic_ns()
    finally:
        sock.settimeout(timeout)
    ready=peer.check_connected_peer(sock,proc,birth)
    same_peer(before,ready)
    need(before["after_ns"]<=start<received<=ready["before_ns"],"ready prompt outside owned peer interval")
    return greeting,{"format":"wp94-same-peer-hmp-ready-1","phase":phase,"read_started_ns":start,
                     "read_completed_ns":received,"banner_sha256":hx(greeting),"peer":ready}


def validate_selector(args,requested):
    need(args.smp in (2,4) and not args.only and not args.volume_inventory,"not the full SMP2/4 profile")
    need(requested in ("0","1"),"invalid independent witness switch")
    win=bool(args.wp94_module_heap and args.wp94_heap_witness)
    need(bool(args.wp94_module_heap)==bool(args.wp94_heap_witness),"incomplete witness features")
    need((win and args.kvm and not args.extra and requested=="1") or
         (not win and not args.kvm and args.extra=="-enable-kvm -cpu host" and requested=="0"),
         "expected native typed witness, or unmodified ordinary KVM selection")
    need(not any(os.environ.get(k) for k in ("QAH_WP86_WORK_SEED","QAH_WP86_OBSERVE_POWEROFF","QAH_WP87_MATRIX")),
         "unrelated experimental profile present")
    return "witness" if win else "ordinary-off"

def check_argv(args,proc,log,monitor):
    # The stock v3 Make/smoke source and environment are pinned separately. Here
    # verify actual child argv, not just Make's rendering or an accelerator flag.
    argv=proc.args
    need(type(argv) is list and all(type(x) is str for x in argv),"expected stock argv array")
    raw=Path(f"/proc/{proc.pid}/cmdline").read_bytes()
    need(raw==b"".join(os.fsencode(x)+b"\0" for x in argv),"child exec argv differ")
    def values(k):return [argv[i+1] if i+1<len(argv) else None for i,x in enumerate(argv) if x==k]
    need(values("-smp")==[str(args.smp)] and argv.count("-enable-kvm")==1 and
         values("-cpu")==["qemu64,+smep,+smap","host"] and argv[-3:]==["-enable-kvm","-cpu","host"],
         "unexpected CPU shape or effective accelerator argv")
    need(values("-machine")==["pc"] and not any(x in argv for x in ("-accel","-readconfig","-incoming","-qmp","-mon")),
         "alternate accelerator, state, config or monitor")
    need(values("-serial")==["file:"+log] and values("-monitor")==["unix:"+monitor+",server,nowait"],"wrong COM1/HMP argv")
    return hx(raw)

def serial_writer(proc,raw_file):
    want=inode(os.fstat(raw_file.fileno()))
    root=Path(f"/proc/{proc.pid}/fd")
    writers=[]
    for p in root.iterdir():
        if not p.name.isdigit():continue
        try:
            st=p.stat()
            if inode(st)!=want:continue
            fields=(p.parent.parent/"fdinfo"/p.name).read_text().splitlines()
            flags=[line.split(":",1)[1].strip() for line in fields if line.startswith("flags:")]
            need(len(flags)==1 and (int(flags[0],8)&os.O_ACCMODE) in (os.O_WRONLY,os.O_RDWR),
                 "COM1 child descriptor is not writable")
            need(inode(p.stat())==want,"COM1 descriptor rebound")
            writers.append(int(p.name))
        except FileNotFoundError:continue # unrelated transient FD, not the matched one
    need(len(writers)==1,"no unique live writer FD for this COM1")
    return writers[0]

def new_file(path,data):
    with open(path,"xb") as f:
        f.write(data); f.flush(); os.fsync(f.fileno())

def get_archive(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(fd); one_reg(st)
        need(0<st.st_size<=LIMIT,"missing/overlength raw COM1 archive")
        b=f.read(LIMIT+1)
        need(len(b)==st.st_size and stable(st)==stable(os.fstat(fd))==stable(path.lstat()),"unstable COM1 archive")
        return hx(b)

def phase_name(workdir,disk,net,port):
    name=Path(workdir).name
    m=re.fullmatch(r"cos-(test|crash-panic|crash-dumpcat|crash-exception|virtio|nvme|tcp|virtio-net)-[A-Za-z0-9_]{8}",name)
    need(m,"unexpected phase directory")
    phase=m[1] if m[1]!="test" else "main"
    need(disk==({"virtio":"virtio","nvme":"nvme"}.get(phase,"ahci")) and
         net==("virtio" if phase=="virtio-net" else "e1000") and
         (type(port) is int and 0<port<=65535 if phase=="tcp" else port is None),
         "phase/controller/loopback mismatch")
    return phase

class Audit:
    def __init__(self,args):
        self.mode=validate_selector(args,"1" if os.environ.get("QAH_WP94_MONITOR_PEER")=="1" else "0")
        need(os.environ.get("QAH_WP94_MONITOR_PEER","") in ("","1"),"unrecognized peer switch")
        self.args=args
        self.ready_from_hmp=image_ready_enabled(args)
        self.id=pin_binary()
        self.rows=[]
        self.dir=Path(args.report).parent/"wp94-runtime"
        self.archive=Path(args.keep_log)
        need(self.archive.name.count(".log")==1 and self.archive.name.endswith(".log") and self.archive.parent==self.dir.parent,
             "expected fresh same-directory stock report/archives")
        need(not any(os.path.lexists(p) for p in (Path(args.report),*[self.ap(n) for n in PHASES])),
             "refusing stale phase or report archive")
        self.dir.mkdir(mode=0o700,parents=False,exist_ok=False)
        self.image = None
        if os.environ.get("QAH_WP94_IMAGE_BIND")=="1":
            from wp94_image_gate import ImageGate
            self.image=ImageGate(args,self.mode,self.dir)
        if self.ready_from_hmp:
            need(self.image is not None and self.image.data["payload_pin_policy"]=="proposed-v3-ordinary2",
                 "ready policy did not bind the exact preflight")
    def ap(self,phase):
        return self.archive if phase=="main" else self.archive.with_name(self.archive.stem+"-"+phase+".log")
    def begin(self,m,birth,phase):
        phase_index=len(self.rows)
        need(phase_index<len(PHASES) and phase==PHASES[phase_index],"phase missing/repeated/out of order")
        need(all(r["sealed"] for r in self.rows),"overlapping or unsealed phase")
        proc=m.proc
        need(stable(os.stat(f"/proc/{proc.pid}/exe"))==self.id,"actual process is not the pinned QEMU")
        args_hash=check_argv(self.args,proc,m.log_path,m.sock_path)
        before=peer.check_connected_peer(m.mon,proc,birth)
        greeting=None
        hmp_ready=None
        if self.ready_from_hmp:
            greeting,hmp_ready=ready_prompt(m.mon,proc,birth,before,phase)
            # Retain exact timing/peer/banner digest, not a second raw HMP sink.
            new_file(self.dir/(phase+".hmp-ready.json"),json.dumps(hmp_ready,sort_keys=True).encode()+b"\n")
        if self.image is not None:
            m.wp94_image_open=self.image.observed(proc,birth,phase,m.wp94_image_pre,ready=hmp_ready)
            if hmp_ready is not None:
                need(hmp_ready["peer"]["after_ns"]<=m.wp94_image_open["observed_ns"],
                     "strict disk observation did not follow the owned HMP prompt")
        raw=os.fdopen(os.open(m.log_path,os.O_RDONLY|os.O_NOFOLLOW),"rb")
        try:
            serial=os.fstat(raw.fileno()); one_reg(serial)
            need(inode(serial)==inode(os.lstat(m.log_path)),"COM1 changed on open")
            fd=serial_writer(proc,raw)
            sock=m.mon; timeout=sock.gettimeout()
            try:
                if greeting is None:
                    greeting=read_prompt(sock); parsed_banner(greeting)
                started=time.monotonic_ns()
                sock.settimeout(4); sock.sendall(QUERY+b"\n")
                answer=read_prompt(sock); parsed_kvm(answer)
                ended=time.monotonic_ns()
            finally:
                sock.settimeout(timeout)
            after=peer.check_connected_peer(sock,proc,birth)
            same_peer(before,after)
            need(before["after_ns"]<=started<ended<=after["before_ns"],"HMP outside peer interval")
            if hmp_ready is not None:
                same_peer(hmp_ready["peer"],after)
                need(hmp_ready["peer"]["after_ns"]<=m.wp94_image_open["observed_ns"]<=started,
                     "image-open/KVM request is outside the ready peer's interval")
            if self.image is not None:
                self.image.confirm_open(proc,m.wp94_image_open,started)
            need(stable(os.stat(f"/proc/{proc.pid}/exe"))==self.id and serial_writer(proc,raw)==fd
                 and inode(os.lstat(m.log_path))==inode(serial),"QEMU executable or COM1 changed")
            row={"phase":phase,"mode":self.mode,"smp":self.args.smp,"pid":proc.pid,"start_ticks":birth.start_ticks,
                 "qemu_sha256":PIN,"qemu_argv_sha256":args_hash,"peer_before":before,"peer_after":after,
                 "command":"info kvm","submit_ns":started,"reply_ns":ended,"com1_fd":fd,
                 "serial_dev":serial.st_dev,"serial_ino":serial.st_ino,"sealed":False,
                 "banner_sha256":hx(greeting),"hmp_sha256":hx(answer)}
            if hmp_ready is not None:
                row["hmp_ready"]=hmp_ready
            new_file(self.dir/(phase+".banner"),greeting); new_file(self.dir/(phase+".hmp"),answer)
            self.rows.append(row); m.wp94_raw_fd=raw
        except BaseException:
            raw.close()
            raise
    def seal(self,m):
        row=self.rows[-1]
        need(not row["sealed"] and m.proc.pid==row["pid"],"invalid phase end")
        # Ordinary stock stop may kill on timeout without reaping; wait only the very same child.
        m.proc.wait(timeout=5)
        with m.wp94_raw_fd as raw:
            st=os.fstat(raw.fileno()); one_reg(st)
            need(inode(st)==(row["serial_dev"],row["serial_ino"]) and 0<st.st_size<=LIMIT,"empty/changed phase raw COM1")
            data=raw.read(LIMIT+1)
            need(len(data)==st.st_size and stable(st)==stable(os.fstat(raw.fileno()))==stable(os.lstat(m.log_path)),
                 "unstable guest bytes while sealing")
        row.update(serial_bytes=len(data),serial_sha256=hx(data),sealed=True)
        if self.image is not None:
            self.image.after_exit(m.wp94_image_open)
        new_file(self.dir/(row["phase"]+".json"),json.dumps(row,sort_keys=True).encode()+b"\n")
    def review(self,summary):
        need(tuple(r["phase"] for r in self.rows)==PHASES and all(r["sealed"] for r in self.rows),"8 exact boot phases required")
        birth={(r["pid"],r["start_ticks"]) for r in self.rows}
        logs={(r["serial_dev"],r["serial_ino"]) for r in self.rows}
        need(len(birth)==len(logs)==8,"cross-phase replay of raw serial/process")
        for r in self.rows:
            p=r["phase"]
            need(get_archive(self.ap(p))==r["serial_sha256"],"stock archive differs from same-child COM1")
            greeting=(self.dir/(p+".banner")).read_bytes(); answer=(self.dir/(p+".hmp")).read_bytes()
            parsed_banner(greeting); parsed_kvm(answer)
            need(hx(greeting)==r["banner_sha256"] and hx(answer)==r["hmp_sha256"],"saved HMP evidence changed")
            if self.ready_from_hmp:
                h=r["hmp_ready"]
                stored=json.dumps(h,sort_keys=True).encode()+b"\n"
                need(len(stored)<=4096 and
                     (self.dir/(p+".hmp-ready.json")).read_bytes()==stored and
                     h["phase"]==p and h["banner_sha256"]==hx(greeting),
                     "saved ready prompt proof changed")
                same_peer(r["peer_before"],h["peer"]); same_peer(h["peer"],r["peer_after"])
                opened=next(x for x in self.image.rows if x["phase"]==p)
                need(opened["pre_ns"]<r["peer_before"]["before_ns"]<=r["peer_before"]["after_ns"]<=
                     h["read_started_ns"]<h["read_completed_ns"]<=h["peer"]["before_ns"]<=h["peer"]["after_ns"]<=
                     opened["observed_ns"]<=r["submit_ns"]<r["reply_ns"]<=r["peer_after"]["before_ns"],
                     "retained ready prompt is not before exact disk/KVM admission")
        if self.mode=="witness":
            w=summary.get("wp94_module_heap") or {}
            identity=w.get("main_serial_identity")
            r=self.rows[0]
            need(w.get("serial_sha256")==r["serial_sha256"] and identity==
                 {"smoke_child_pid":r["pid"],"device":r["serial_dev"],"inode":r["serial_ino"]},
                 "stock witness is not on the bound main child and raw COM1")
        else:
            need("wp94_module_heap" not in summary,"unexpected witness in ordinary lane")
        result={"format":"wp94-stock-boot-observation-1","phase_count":8,"phase_records":self.rows,
                "claim":"runtime associations only; separately check complete guest results and outer source/lease"}
        if self.image is not None:
            result["image_open_binding"]=self.image.done()
        return result

