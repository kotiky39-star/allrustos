"""Bind a stock WP9.4 test FAT to its own QEMU; observation only, no QEMU launches.
The operator must build from separately pinned sources in their private namespace and
hold the approved existing exclusive lease. The helpers here cannot acquire it.
"""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import subprocess
import time
from wp94_runtime_observation import hx,inode,need,one_reg,stable,new_file

LEASE=(30,4326056)   # existing exact QAH shared lease; never create or replace
SIZE=64*1024*1024
BIOS=Path("/usr/share/edk2/x64/OVMF.4m.fd")
BIOS_SHA="2a489a243844bc210f46c6d2093766830a97763ee1456ef83f8b3ae033f41f4c"
REFERENCE="27b60040884fddcd34ff7ca3cbb46a8cd89ca65e60a2fc0ea4a385eb48705416"
PIN="ce4a9ab3318d2c78a1474319090d51caa5423bc9cccb9c2c6b8a6f6881458969"
HELPERS={
    "/usr/bin/fsck.fat":"ad18ed36c1b265db08e873fd56f0203ad860f9c2417ceaf97e7c862375932ff5",
    "/usr/lib/7zip/7z":"cb3707b6f2312c824694deada013929a8bf18d53d08f05c1026849113831385b",
}
IFS=re.compile(r"[a-zA-Z0-9._ +(),-]+(?:/[a-zA-Z0-9._ +(),-]+)*\Z")

def fd_shape(st): return dict(dev=st.st_dev,ino=st.st_ino,bytes=st.st_size,mode=stat.S_IMODE(st.st_mode),
                               mtime_ns=st.st_mtime_ns,ctime_ns=st.st_ctime_ns)

def strict_load(raw):
    def unique(rows):
        out={}
        for k,v in rows:
            need(k not in out,"duplicate JSON key");out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=unique)

def locked_fd(fd, exact=LEASE):
    """The actual inherited open file description must already own whole-file FLOCK."""
    need(type(fd) is int and 3<=fd<=64,"no inherited lease descriptor")
    st=os.fstat(fd); one_reg(st)
    need(inode(st)==exact and stat.S_IMODE(st.st_mode)==0o600 and st.st_size==0,"wrong original lease identity")
    need(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY,"lease descriptor must be read only")
    labels=[x.split() for x in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines() if x.startswith("lock:")]
    need(len(labels)==1,"inherited descriptor does not own one lock")
    w=labels[0]; need(len(w)==9 and w[2:5]==["FLOCK","ADVISORY","WRITE"] and w[7:]==["0","EOF"],"not an exclusive whole-file FLOCK")
    # fdinfo is for this exact held descriptor. Btrfs's lock device names the
    # filesystem superblock; st_dev can name its subvolume instead. Compare the
    # lock's inode here, after the stronger independent fstat dev+ino check.
    parts=re.fullmatch(r"[a-fA-F0-9]+:[a-fA-F0-9]+:([0-9]+)",w[6])
    need(parts and int(parts[1])==st.st_ino,"lease fdinfo is not same inode")
    return [*exact]

def open_file(p):
    p=Path(p)
    need(p.is_absolute() and p==p.resolve(),"noncanonical path or symlink")
    prior=p.lstat(); one_reg(prior)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        verify(fd,p,prior)
        need(fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY,"observer FD not read-only")
        return fd,prior
    except BaseException:
        os.close(fd);raise

def verify(fd,path,before):
    need(stable(os.fstat(fd))==stable(before)==stable(path.lstat()),"image path/inode/bytes metadata changed")

def body(fd,sz,cap):
    need(0<=sz<=cap,"unbounded host file")
    data=bytearray()
    for pos in range(0,sz,1024*1024):
        n=min(1024*1024,sz-pos); piece=os.pread(fd,n,pos)
        need(len(piece)==n,"short read from held descriptor");data.extend(piece)
    return bytes(data)

def bytes_file(path,cap=8*1024*1024):
    fd,st=open_file(path)
    try:
        r=body(fd,st.st_size,cap);verify(fd,path,st)
        return r
    finally:
        os.close(fd)

def hash_file(path,cap=8*1024*1024):return hx(bytes_file(path,cap))

def snapshot(fd,path):
    st=os.fstat(fd); one_reg(st)
    need(st.st_size==SIZE and stat.S_IMODE(st.st_mode)==0o600,"wrong fixed private FAT geometry/mode")
    verify(fd,path,st)
    b=body(fd,SIZE,SIZE)
    verify(fd,path,st)
    return {**fd_shape(st),"sha256":hx(b)}

def bpb(fd):
    b=os.pread(fd,512,0)
    need(len(b)==512 and b[510:]==b"\x55\xaa" and b[82:90]==b"FAT32   " and
         struct.unpack_from("<H",b,11)[0]==512 and struct.unpack_from("<I",b,32)[0]*512==SIZE,
         "unexpected FAT32 superblock")
    return hx(b)

def canon(name):
    need(type(name) is str and IFS.fullmatch(name) is not None,"unsafe member spelling")
    p=PurePosixPath(name)
    need(not p.is_absolute() and name==p.as_posix() and all(x not in (".","..") and not x.startswith("-") for x in p.parts),
         "unsafe FAT member path")
    return name.lower()

def tool(argv,fd):
    # Trusted pinned local helpers operate on this descriptor, not a fresh path.
    need(argv[0] in HELPERS,"unexpected helper")
    r=subprocess.run(argv,stdin=subprocess.DEVNULL,pass_fds=(fd,),capture_output=True,timeout=20,check=False,
                     env={"PATH":"/usr/bin","LC_ALL":"C.UTF-8","TZ":"UTC"})
    need(r.returncode==0 and len(r.stdout)<=8*1024*1024,"FAT read-only utility failed")
    return r.stdout

def profiles():
    p=Path(__file__).with_name("wp94_payload_pin.json")
    raw=bytes_file(p,1024*1024); need(hx(raw)==PIN,"wrong independent expected payload pin")
    doc=strict_load(raw)
    need(doc.get("host_reference_sha256")==REFERENCE and set(doc["payloads"])=={"ordinary-off","witness"},
         "wrong reference contract")
    return doc["payloads"]

V3_PROPOSED_ORDINARY2="3b8293d8ee24c7058ebb773fe4d9bd570d15bb31bddd00ade6bb958737dd6478"
_V3_NEW_EFI="81a6445372f54bef276a66ccec412700ca8903db27fc5ac726209853a758abad"

def proposed_ordinary2():
    """Separate reviewed host evidence for exactly one proposed native lane."""
    raw=bytes_file(Path(__file__).with_name("wp94_ordinary2_v3.proposal.json"),1024*1024)
    need(hx(raw)==V3_PROPOSED_ORDINARY2,"foreign ordinary2 proposed payload seal")
    p=strict_load(raw)
    need(p["format"]=="WP94_PROPOSED_ORDINARY2_FAT_MEMBER_PIN_NOT_APPROVED" and
         p["published"] is False and p["profile"]=="ordinary-off-smp2" and
         p["reference_input_pin_sha256"]==PIN and p["witness_new_pin"] is None,
         "proposal is not independently scoped ordinary-SMP2 host evidence")
    key="efi/boot/bootx64.efi"
    original=profiles()["ordinary-off"]
    actual=p["exact_actual_members"]
    need(len(actual)==len(original)==78 and actual.keys()==original.keys() and
         {k for k in actual if actual[k]!=original[k]}=={key} and
         p["changed_members"]==[key] and
         original[key]["sha256"]==p["old_efi_sha256"] and
         actual[key]=={"bytes":22528,"sha256":_V3_NEW_EFI} and p["new_efi_sha256"]==_V3_NEW_EFI,
         "proposed gate altered payload other than exact verified EFI")
    return actual

def select_payload(mode,smp):
    value=os.environ.get("QAH_WP94_ORDINARY2_PIN_V3","")
    need(value in ("","1"),"unrecognized ordinary2 payload-policy switch")
    if not value:
        return profiles()[mode],PIN,"historical-v2"
    need(mode=="ordinary-off" and type(smp) is int and smp==2 and
         os.environ.get("QAH_WP94_IMAGE_LANE")=="ordinary-off-smp2" and
         os.environ.get("QAH_WP94_BOOT_EFI_REPRO")=="1",
         "V3 proposed pin is only for ordinary2 with the exact no-PDB release recipe")
    return proposed_ordinary2(),V3_PROPOSED_ORDINARY2,"proposed-v3-ordinary2"



def list_exact(fd):
    p=f"/proc/self/fd/{fd}"
    raw=tool(["/usr/lib/7zip/7z","l","-ba","-slt","-tFAT",p],fd)
    got={}
    for part in raw.decode("utf-8","strict").strip().split("\n\n"):
        pairs={}
        for row in part.splitlines():
            if " = " not in row:continue
            k,v=row.split(" = ",1)
            need(k not in pairs,"ambiguous FAT inventory field");pairs[k]=v
        path=pairs.get("Path"); key=canon(path)
        need(key not in got and pairs.get("Folder") in ("+","-"),"ambiguous FAT member or alias")
        if pairs["Folder"]=="+":
            got[key]=(path,None)
        else:
            size=pairs.get("Size","")
            need(re.fullmatch(r"[0-9]{1,8}",size) is not None,"bad FAT member size")
            got[key]=(path,int(size))
    return got

def extract_exact(fd,all_names,key,entry):
    path,bs=all_names[key]
    need(bs==entry["bytes"],"FAT member length mismatch: "+key)
    got=tool(["/usr/lib/7zip/7z","x","-so","-spd","-tFAT",f"/proc/self/fd/{fd}",path],fd)
    need(len(got)==bs and hx(got)==entry["sha256"],"FAT member hash mismatch: "+key)
    return got

def inspect_fd(fd,path,mode,expected):
    pre=snapshot(fd,path); boot=bpb(fd)
    for name,pin in HELPERS.items():
        need(hash_file(Path(name))==pin,"host FAT tool mismatched")
    fsck=tool(["/usr/bin/fsck.fat","-n",f"/proc/self/fd/{fd}"],fd)
    found=list_exact(fd)
    members={key for key,(_,n) in found.items() if n is not None}
    dirs={key for key,(_,n) in found.items() if n is None}
    expected_dirs={p.as_posix() for key in expected for p in PurePosixPath(key).parents if str(p)!="."}
    need(members==expected.keys() and dirs==expected_dirs,"unexpected/missing FAT member or directory")
    for key in sorted(expected):
        got=extract_exact(fd,found,key,expected[key])
        if key=="kernel.elf":
            want=mode=="witness"
            need(got.startswith(b"\x7fELF") and (b"WP94 backing:" in got)==want and
                 (b"HEAP_BYTES" in got)==want,"wrong packaged kernel producer mode")
        if key=="efi/boot/bootx64.efi":need(got.startswith(b"MZ"),"wrong packaged EFI")
    need(snapshot(fd,path)==pre,"FAT changed during read-only inventory")
    return {"pre":pre,"bpb_sha256":boot,"fsck_exit":0,"fsck_output_sha256":hx(fsck),
            "fat_members":expected,"fat_member_count":len(members)}

def compiled_efi_bytes(root):
    """Pinned Cargo's only legitimate linked target pair; no general alias waiver."""
    p=root/"target/x86_64-unknown-uefi/release/uefi-stub.efi"
    need(p.is_absolute() and p==p.resolve(),"noncanonical target EFI")
    before=p.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink==2 and 1024<before.st_size<=1024*1024,
         "unexpected Cargo EFI output type/link-count")
    candidates=[]
    base=p.parent/"build/uefi-stub"
    need(base.is_dir() and base==base.resolve(),"Cargo EFI artifact directory is not canonical")
    for d in base.iterdir():
        need(d.is_dir() and not d.is_symlink() and re.fullmatch(r"[a-f0-9]{16}",d.name),
             "unexpected Cargo EFI artifact group")
        a=d/"out/uefi_stub.efi"
        if not a.exists() and not a.is_symlink():continue
        need(a==a.resolve() and stat.S_ISREG(a.lstat().st_mode),"linked or special Cargo EFI alias")
        if inode(a.lstat())==inode(before):candidates.append(a)
    need(len(candidates)==1,"missing/duplicate expected Cargo EFI alias")
    alias=candidates[0]; a0=alias.lstat()
    need(stable(a0)==stable(before),"Cargo EFI alias stat differs")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        verify(fd,p,before)
        got=body(fd,before.st_size,1024*1024)
        verify(fd,p,before)
        need(stable(alias.lstat())==stable(before),"Cargo EFI alias changed during read")
        return got,{"dev":before.st_dev,"ino":before.st_ino,"links":before.st_nlink,
                    "canonical_release":p.relative_to(root).as_posix(),"known_alias":alias.relative_to(root).as_posix(),
                    "complete_sha256":hx(got)}
    finally:os.close(fd)



def current_staging(root,mode,expected):
    observed={}
    for sub in ("build/root","tools/fixtures"):
        base=root/sub
        need(base.is_dir() and base==base.resolve(),"invalid stage")
        for p in base.rglob("*"):
            need(not p.is_symlink(),"symlink in staging")
            if p.is_dir():continue
            key=canon(p.relative_to(base).as_posix())
            need(key not in observed,"overlapping root/fixture member")
            b=bytes_file(p)
            observed[key]={"bytes":len(b),"sha256":hx(b)}
    need(observed==expected,"packaged bytes differ from fresh staged root/fixtures")
    stamp=bytes_file(root/"build/.wp94-heap-mode",30)
    need(stamp==(b"witness\n" if mode=="witness" else b"off\n"),"wrong build feature stamp")
    need(bytes_file(root/"build/.volume-inventory-mode",30)==b"off\n","unrelated volume inventory mode")
    gen={"kernel.elf":"build/kernel.elf"}
    gen.update((k,"build/modules/"+k.split("/")[-1]) for k in expected if k.startswith("lib/modules/"))
    fresh={key:hash_file(root/file) for key,file in gen.items()}
    efi,proof=compiled_efi_bytes(root)
    fresh["efi/boot/bootx64.efi"]=proof["complete_sha256"]
    need(all(fresh[k]==expected[k]["sha256"] for k in fresh),"FAT EFI/kernel/module differs from build output")
    return fresh

def writable_fds(proc,held_inode,*,samples=None):
    root=Path(f"/proc/{proc.pid}/fd"); out=[]
    for p in root.iterdir():
        if not p.name.isdigit():continue
        try: st=p.stat()
        except FileNotFoundError:continue
        if inode(st)!=held_inode:continue
        fdinfo=(root.parent/"fdinfo"/p.name).read_text().splitlines()
        flags=[int(x.split(":",1)[1],8) for x in fdinfo if x.startswith("flags:")]
        if samples is not None and len(samples)<16:
            # Expose only matched inode numbers and kernel octal flag fields;
            # never paths. This ordered prefix is sampled at the *unchanged*
            # assertion below, not a complete FD inventory or an alternative.
            samples.append({"fd":int(p.name),"dev":st.st_dev,"ino":st.st_ino,
                            "regular":stat.S_ISREG(st.st_mode),"flags_octal":[oct(f) for f in flags[:4]],
                            "flag_fields":len(flags)})
        need(len(flags)==1 and flags[0]&os.O_ACCMODE==os.O_RDWR and stat.S_ISREG(st.st_mode)
             and inode(p.stat())==held_inode,"selected QEMU image FD is foreign/read-only/rebound")
        out.append(int(p.name))
    need(len(out)==1,"exactly one writable same-inode QEMU disk FD is required")
    return out[0]


def qemu_image_argv(args,proc,phase):
    argv=proc.args
    def vals(opt):return [argv[i+1] if i+1<len(argv) else None for i,x in enumerate(argv) if x==opt]
    d={"virtio":"virtio0","nvme":"nvme0"}.get(phase,"sata0")
    device={"virtio":["virtio-blk-pci,drive=virtio0,bootindex=1"],
            "nvme":["nvme,drive=nvme0,serial=cos0,bootindex=1"]}.get(phase,
            ["ich9-ahci,id=ahci","ide-hd,bus=ahci.0,drive=sata0,bootindex=1"])
    net="virtio-net-pci,netdev=net0" if phase=="virtio-net" else "e1000,netdev=net0"
    need(args.image=="build/test.img" and vals("-drive")==[f"file=build/test.img,format=raw,if=none,id={d}"] and
         vals("-bios")==[str(BIOS)] and vals("-device")==[*device,net],"unexpected child disk/firmware argv")
    need(not any(x in argv for x in ("-snapshot","-blockdev","-cdrom","-hda","-hdb","-add-fd","-global","-loadvm")),
         "alternate QEMU image source")
    return d

def same_pre_fd(fd,p,w):
    st=os.fstat(fd);verify(fd,p,st)
    need(fd_shape(st)=={k:w[k] for k in fd_shape(st)},"changed FAT between precheck and QEMU spawn")

class ImageGate:
    def __init__(self,args,mode,out):
        self.args=args; self.d=out; self.root=Path.cwd()
        need(args.image=="build/test.img" and args.firmware=="-bios "+str(BIOS),
             "expected literal stock FAT+single read-only OVMF recipe")
        self.path=self.root/args.image; self.rows=[]
        self.profile=f"{mode}-smp{args.smp}"
        selected=os.environ.get("QAH_WP94_IMAGE_LANE","")
        need(selected==self.profile,"unapproved image lane")
        d=os.environ.get("QAH_WP94_IMAGE_LEASE_FD","")
        need(re.fullmatch(r"[0-9]{1,2}",d),"no authorized inherited lease descriptor")
        self.lease=int(d); self.lock()
        e,payload_pin,payload_policy=select_payload(mode,args.smp)
        self.fd,_=open_file(self.path)
        try:
            self.data=inspect_fd(self.fd,self.path,mode,e)
            self.data.update(mode=mode,smp=args.smp,reference_sha256=REFERENCE,payload_pin_sha256=payload_pin,
                 base_payload_pin_sha256=PIN,payload_pin_policy=payload_policy,
                 firmware_bios_sha256=hash_file(BIOS),staged_core_sha256=current_staging(self.root,mode,e))
            need(self.data["firmware_bios_sha256"]==BIOS_SHA,"wrong immutable BIOS firmware")
            self.lock(); same_pre_fd(self.fd,self.path,self.data["pre"])
            new_file(out/"IMAGE-PRE.json",json.dumps(self.data,sort_keys=True).encode()+b"\n")
        except BaseException:
            os.close(self.fd);raise
    def lock(self):return locked_fd(self.lease)
    def before_spawn(self,phase):
        self.lock()
        before=snapshot(self.fd,self.path)
        want=self.data["pre"] if not self.rows else self.rows[-1]["after"]
        need(before==want,"image mutated/replaced outside admitted phase")
        start={"phase":phase,"pre":before,"lease":self.lock(),"pre_ns":time.monotonic_ns()}
        new_file(self.d/(phase+".image-pre.json"),json.dumps(start,sort_keys=True).encode()+b"\n")
        same_pre_fd(self.fd,self.path,before)
        return start
    def observed(self,proc,birth,phase,start,*,ready=None):
        self.lock(); st=os.fstat(self.fd); one_reg(st)
        need(st.st_size==SIZE and stat.S_IMODE(st.st_mode)==0o600 and
             inode(st)==inode(self.path.lstat())==(start["pre"]["dev"],start["pre"]["ino"]),
             "guest open differs from held preboot image")
        c=qemu_image_argv(self.args,proc,phase)
        samples=[] if ready is not None else None
        try:
            fd=writable_fds(proc,inode(st),samples=samples)
        except (ValueError,OSError) as exc:
            if samples is not None:
                failure={"format":"wp94-strict-fd-rejection-1","phase":phase,"pid":birth.pid,
                         "start_ticks":birth.start_ticks,"ready_banner_sha256":ready["banner_sha256"],
                         "observation_failed_ns":time.monotonic_ns(),
                         "sample_scope":"ordered same-inode prefix at the original assertion, not a full inventory",
                         "failure_type":type(exc).__name__,"matching_fd_samples":samples}
                new_file(self.d/(phase+".image-fd-rejected.json"),json.dumps(failure,sort_keys=True).encode()+b"\n")
            raise
        need(proc.poll() is None and proc.pid==birth.pid,"wrong/dead QEMU for disk open")
        item={**start,"observed_ns":time.monotonic_ns(),"qemu_fd":fd,"drive":c,
              "pid":birth.pid,"start_ticks":birth.start_ticks}
        new_file(self.d/(phase+".image-open.json"),json.dumps(item,sort_keys=True).encode()+b"\n")
        return item
    def confirm_open(self,proc,item,submit_ns):
        self.lock()
        st=os.fstat(self.fd); one_reg(st)
        need(item["pre_ns"]<item["observed_ns"]<=submit_ns and
             inode(st)==inode(self.path.lstat())==(item["pre"]["dev"],item["pre"]["ino"])
             and writable_fds(proc,inode(st))==item["qemu_fd"],"guest disk open changed during HMP")
    def after_exit(self,item):
        self.lock(); s=snapshot(self.fd,self.path)
        need(all(s[k]==item["pre"][k] for k in ("dev","ino","bytes","mode")),"same image not held across guest exit")
        row={**item,"after":s,"after_ns":time.monotonic_ns()}
        new_file(self.d/(row["phase"]+".image-end.json"),json.dumps(row,sort_keys=True).encode()+b"\n")
        self.rows.append(row)
        return row
    def done(self):
        try:
            self.lock()
            check=snapshot(self.fd,self.path)
            need(bool(self.rows) and self.rows[-1]["after"]==check,"ending FAT diverged")
            return {"format":"wp94-stock-fat-open-1","lane":self.profile,"preflight":self.data,
                    "phase_images":self.rows,"final":check}
        finally:
            os.close(self.fd)

