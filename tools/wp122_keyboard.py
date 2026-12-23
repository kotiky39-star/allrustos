"""WP12.2: PS/2 input -> TTY -> guest disk -> independent host FAT read-back."""
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess

STEP = "keyboard: RU/EN TTY UTF-8 file roundtrip"
READY = "filetest tty: ready for PS/2 input"
# These are physical US key names on HMP, never Unicode text injection.
RU_KEYS = ("a", "ctrl-u", "shift-g", "h", "b", "d", "t", "n", "shift-3",
           "backspace", "semicolon", "backspace", "shift-grave_accent")


def expected(nonce):
    if not re.fullmatch(r"[0-9a-f]{8}", nonce):
        raise ValueError("bad WP12.2 nonce")
    return ("ПриветЁ OK " + nonce + "\n").encode("utf-8")


def scratch(nonce):
    return f"/wp122-{nonce}.txt"


def ps2_count(machine):
    marker = r"^\s*irq\s+1 -> apic \d+ vector 0x21 cpu \d+ handled (\d+)\s*$"
    machine.mark()
    machine.type("irq\n")
    if not machine.wait_for("re:" + marker, 10):
        raise ValueError("no fresh PS/2 IRQ1 counter")
    matches = re.findall(marker, machine.text()[machine.offset:], re.M)
    if len(matches) != 1:
        raise ValueError("ambiguous PS/2 IRQ1 receipt")
    return int(matches[0])


def exercise(machine):
    nonce = secrets.token_hex(4)
    file_id = secrets.token_hex(4)
    path = scratch(file_id)
    receipt = {"nonce": nonce, "file_id": file_id, "path": path, "guest_ok": False}
    try:
        irq_before = ps2_count(machine)
        machine.mark()
        machine.type(f"filetest tty {path}\n")
        if not machine.wait_for(READY, 15):
            raise ValueError("no fresh readiness from actual tty program")
        machine.mark()
        machine.chord("alt-shift")
        for raw in RU_KEYS:
            machine.chord(raw)
        machine.chord("alt-shift")
        machine.type(f" OK {nonce}\n")
        claimed = f"filetest tty: persisted {len(expected(nonce))} bytes plus EOF in {path}"
        if not machine.wait_for("re:^" + re.escape(claimed) + "$", 15):
            raise ValueError("guest did not read back a full typed line")
        if not machine.wait_for("cos:/$", 10):
            raise ValueError("user process did not return to the shell")
        irq_after = ps2_count(machine)
        receipt.update(ps2_irq1_before=irq_before, ps2_irq1_after=irq_after)
        if irq_after - irq_before < 20:
            raise ValueError("PS/2 IRQ1 did not advance through the typed case")
        machine.mark()
        machine.type("sync\n")
        if not machine.wait_for("sync: done", 15):
            raise ValueError("no fresh VFS flush acknowledgement")
        receipt["guest_ok"] = True
    except (OSError, ValueError) as error:
        receipt["error"] = str(error)
    return receipt


def finish(receipt, mkimage, image, report, guest_exit):
    evidence = Path(report).with_name("wp122-keyboard.json")
    raw_out = evidence.with_name("wp122-keyboard-readback.bin")
    record = dict(receipt or {}, guest_exit=guest_exit, ok=False)
    raw_out.unlink(missing_ok=True)
    try:
        if not record.get("guest_ok"):
            raise ValueError(record.get("error", "typed test did not reach independent disk read-back"))
        if record["ps2_irq1_after"] - record["ps2_irq1_before"] < 20:
            raise ValueError("independent read-back lacks the PS/2 IRQ1 receipt")
        if guest_exit != 0:
            raise ValueError(f"primary guest did not exit cleanly before host disk read: {guest_exit}")
        want = expected(record["nonce"])
        if not re.fullmatch(r"[0-9a-f]{8}", record["file_id"]):
            raise ValueError("bad WP12.2 file ID")
        path = scratch(record["file_id"])
        if record.get("path") != path:
            raise ValueError("scratch path does not match the typed nonce")
        result = subprocess.run([mkimage, "cat", image, path], capture_output=True, timeout=10)
        got = result.stdout
        if result.returncode:
            raise ValueError(f"independent FAT read failed (exit {result.returncode}): {result.stderr[:200]!r}")
        raw_out.write_bytes(got)
        record.update(payload_sha256=hashlib.sha256(got).hexdigest(), bytes=len(got),
                      expected_sha256=hashlib.sha256(want).hexdigest())
        if got != want:
            raise ValueError(f"actual FAT contents are not the typed RU/EN challenge: {got[:64]!r}")
        record["ok"] = True
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        record["error"] = str(error)
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(json.dumps(record, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
    return record["ok"], str(evidence) if record["ok"] else record["error"]
