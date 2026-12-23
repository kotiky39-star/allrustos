"""WP9.4 host diagnostic: identify the peer of an existing Unix monitor stream.

The launcher must own both its Popen object and the connection. Call record_child
immediately after spawning the child. No command, byte of monitor traffic, socket
creation or VM operation is performed here. Linux on one local boot/namespace.
"""
from __future__ import annotations

import os
import socket
import struct
import subprocess
import time
from dataclasses import dataclass

_UCRED = struct.Struct("=iII")  # Linux pid_t, uid_t, gid_t


class PeerMismatch(ValueError):
    """The available OS evidence does not establish the requested identity."""


@dataclass(frozen=True)
class ChildBirth:
    pid: int
    start_ticks: int  # Linux /proc/<pid>/stat field 22, clock ticks since boot


def _need(condition, reason):
    if not condition:
        raise PeerMismatch(reason)


def record_child(proc: subprocess.Popen) -> ChildBirth:
    """Snapshot only the caller-supplied, still-live, direct Popen child."""
    _need(isinstance(proc, subprocess.Popen) and type(proc.pid) is int and proc.pid > 0,
          "expected the launcher's Popen child")
    _need(proc.poll() is None, "bound child is no longer live")
    # Read only proc.pid. Never look up a PID supplied by a socket or receipt.
    with open(f"/proc/{proc.pid}/stat", "rb") as stream:
        raw = stream.read(16385)
    _need(len(raw) <= 16384 and raw.startswith(f"{proc.pid} (".encode()), "bad child stat")
    # Linux comm may itself contain spaces, right parentheses and newlines.
    end = raw.rfind(b") ")
    fields = raw[end + 2:].split()
    _need(end >= 0 and len(fields) >= 20, "incomplete child stat")
    _need(fields[0] not in (b"Z", b"X", b"x") and int(fields[1]) == os.getpid(),
          "expected a live direct child")
    start = int(fields[19])
    _need(start > 0 and proc.poll() is None, "child exited during birth check")
    return ChildBirth(proc.pid, start)


def check_connected_peer(sock: socket.socket, proc: subprocess.Popen, birth: ChildBirth) -> dict:
    """Sample connection and child identity. Raises on any mismatch or OS error.

    No close/recv/send/timeout changes. Expects the owner not to replace or share
    its descriptor concurrently. This is connection-time peer evidence: not a
    guarantee of future liveness, KVM, command execution or a COM1 association.
    """
    t0 = time.monotonic_ns()
    _need(type(birth) is ChildBirth and record_child(proc) == birth,
          "expected child birth is not current")
    _need(isinstance(sock, socket.socket) and
          sock.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) == socket.AF_UNIX and
          sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM and
          not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN),
          "expected connected Unix stream")
    sock.getpeername()  # raises for a stream without a peer; unnamed peers are valid
    descriptor = os.fstat(sock.fileno())
    peer = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size)
    _need(len(peer) == _UCRED.size, "invalid OS credential record")
    pid, uid, gid = _UCRED.unpack(peer)
    _need(pid == birth.pid, "socket peer is not the bound child")
    _need(record_child(proc) == birth, "child identity changed during peer check")
    return {"scope": "connected-local-peer-only", "pid": pid, "start_ticks": birth.start_ticks,
            "peer_uid": uid, "peer_gid": gid, "socket_dev": descriptor.st_dev,
            "socket_ino": descriptor.st_ino, "before_ns": t0, "after_ns": time.monotonic_ns()}
