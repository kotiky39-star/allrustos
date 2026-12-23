"""Independent offline verifier for the WP8.6 pinned CPU work and phase bindings."""
import re
MASK=(1<<64)-1
WORK=re.compile(r"WP86 WORK seed=(\d+) slot=(\d+) before=(\d+) after=(\d+) hw_before=(\d+) hw_after=(\d+) pid=(\d+) result=([0-9a-f]{16})")
REAP=re.compile(r"WP86 REAP seed=(\d+) slot=(\d+) pid=(\d+) status=0")
def expected(seed,slot):
    v=seed<<32|slot
    for r in range(2):
        for k in range(128):
            v ^= k+r*131
            v=((v<<17)|(v>>47))&MASK
            v=(v*0x9E3779B97F4A7C15+0xD1B54A32D192ED03)&MASK
    return v
def work_receipt(serial, n, seed, modes):
    if n not in (4,33,256) or not 1<=seed<2**32:raise ValueError("bad expected count/seed")
    if set(modes)!=set(range(n)) or len(set(modes.values()))!=n:raise ValueError("unsafe APIC map")
    rows=[line.strip() for line in serial.splitlines() if line.strip().startswith(("WP86 WORK ","WP86 REAP "))]
    if not rows:raise ValueError("no per-slot pinned work")
    edge=lambda name: f"WP86 WORK {name} seed={seed} slots={n}"
    if len(rows)!=2*n+2 or rows[0]!=edge("BEGIN") or rows[-1]!=edge("END"):
        raise ValueError("work receipt is missized, partial, duplicated, stale, or interleaved")
    pids=set()
    for slot in range(n):
        a,b=WORK.fullmatch(rows[2*slot+1]),REAP.fullmatch(rows[2*slot+2])
        if not a or not b:raise ValueError(f"slot {slot}: malformed work or reap")
        s,w,first,second,hw1,hw2,pid=map(int,a.groups()[:7])
        result=int(a[8],16)
        reaped=tuple(map(int,b.groups()))
        if (s,w,first,second,hw1,hw2)!=(seed,slot,slot,slot,modes[slot],modes[slot]):
            raise ValueError(f"slot {slot}: wrong CPU/ID before or after yield")
        if pid<1 or pid>=2**32 or pid in pids or reaped!=(seed,slot,pid):
            raise ValueError(f"slot {slot}: non-unique or unconfirmed PID")
        if result!=expected(seed,slot):
            raise ValueError(f"slot {slot}: checksum mismatch")
        pids.add(pid)
    return n

def quiesce(panic, n, mode_map):
    if n not in (33,256) or not mode_map or n-1 not in mode_map:raise ValueError("bad target")
    rows=[x.strip() for x in panic.splitlines() if "WP86 QUIESCE" in x]
    if rows!=[f"[WP86 QUIESCE slot={n-1} if=0]"]:
        raise ValueError("targeted high-slot IF=0 stop receipt missing or wrong")
    # Base checker separately verifies actual panic dump flush and N-1 halted,
    # and matches the read-back dump against the sealed kernel build ID.
    return n-1
