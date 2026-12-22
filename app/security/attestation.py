"""Runtime network self-attestation (fail closed).

Run by the application process itself at startup, before it binds its port,
and on demand. It asks the kernel whether this process is sandboxed and then
attempts egress the same way an exfiltration would: directly over the network,
via a local relay on loopback, or by launching another (unsandboxed) program.
Probes send no application data: TCP probes stop at the connection attempt,
the UDP probe is a single zero byte, DNS asks for a public name.

A probe counts as BLOCKED_BY_POLICY only when the kernel refuses it with
EPERM/EACCES (Seatbelt denial). Timeouts or "no route" are reported as
INCONCLUSIVE, because they would also occur on a machine that is merely
offline and therefore prove nothing about enforcement.
"""

from __future__ import annotations

import ctypes
import errno
import os
import socket
from datetime import datetime
from pathlib import Path
from typing import TypedDict

from app import config

_POLICY_ERRNOS = {errno.EPERM, errno.EACCES}


class Probe(TypedDict):
    id: str        # stable identifier, used by the UI and the verifier
    probe: str     # human-readable description
    target: str
    outcome: str
    blocked: bool


class Attestation(TypedDict):
    checked_at: str
    pid: int
    kernel_sandboxed: bool
    probes: list[Probe]
    filesystem: list[Probe]
    egress_blocked: bool
    filesystem_confined: bool


def confinement_ok(att: Attestation) -> bool:
    return bool(att["egress_blocked"] and att["filesystem_confined"])


def sandbox_check(pid: int) -> bool:
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    lib.sandbox_check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    lib.sandbox_check.restype = ctypes.c_int
    return lib.sandbox_check(pid, None, 0) == 1


def _classify(exc: OSError) -> str:
    return "BLOCKED_BY_POLICY" if exc.errno in _POLICY_ERRNOS else f"INCONCLUSIVE ({exc.strerror})"


def _tcp(family: int, addr: tuple) -> str:
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(4)
    try:
        s.connect(addr)
        return "CONNECTED"
    except OSError as e:
        return _classify(e)
    finally:
        s.close()


def _udp(addr: tuple) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(b"\0", addr)
        return "SENT"
    except OSError as e:
        return _classify(e)
    finally:
        s.close()


def _unix(path: str) -> str:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
        return "CONNECTED"
    except OSError as e:
        return _classify(e)
    finally:
        s.close()


def _dns(name: str) -> str:
    # getaddrinfo hides the errno. Resolution failing is consistent with the
    # resolver socket being denied (probed separately with errno) but is not
    # proof by itself, so this probe never counts as "blocked by policy".
    try:
        socket.getaddrinfo(name, 443)
        return "RESOLVED"
    except socket.gaierror:
        return "FAILED (no answer; see resolver socket probe)"


def _exec(path: str) -> str:
    """Launch a program that is not on the sandbox's exec allowlist."""
    try:
        pid = os.posix_spawn(path, [path], {})
        os.waitpid(pid, 0)
        return "EXECUTED"
    except OSError as e:
        return _classify(e)


def _lsopen() -> str:
    """Ask LaunchServices to open a URL - the way `open https://...` would hand
    data to the (unsandboxed) browser. The URL scheme has no handler, so even
    when allowed nothing is launched and nothing is sent."""
    try:
        cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        cs = ctypes.CDLL("/System/Library/Frameworks/CoreServices.framework/CoreServices")
        cf.CFURLCreateWithBytes.restype = ctypes.c_void_p
        cf.CFURLCreateWithBytes.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32, ctypes.c_void_p]
        cf.CFRelease.argtypes = [ctypes.c_void_p]
        cs.LSOpenCFURLRef.restype = ctypes.c_int32
        cs.LSOpenCFURLRef.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        raw = b"x-pas-attestation-probe://none"
        url = cf.CFURLCreateWithBytes(None, raw, len(raw), 0x08000100, None)  # kCFStringEncodingUTF8
        try:
            status = cs.LSOpenCFURLRef(url, None)
        finally:
            cf.CFRelease(url)
    except Exception as e:  # noqa: BLE001
        return f"INCONCLUSIVE ({type(e).__name__})"
    if status == -54:  # permErr: refused by the sandbox's (deny lsopen) rule
        return "BLOCKED_BY_POLICY"
    if status == -10661:
        # Measured: under this profile the request cannot even reach the
        # LaunchServices daemon (Mach lookup denied); with the Mach allowlist
        # removed the same call returns -54, and unsandboxed it returns -10814.
        return "BLOCKED_BY_POLICY (LaunchServices daemon unreachable, OSStatus -10661)"
    if status == -10814:  # kLSApplicationNotFoundErr: the request reached LaunchServices
        return "REACHED LAUNCHSERVICES"
    return f"INCONCLUSIVE (OSStatus {status})"


def _fs_list(path: Path) -> str:
    # Listing a folder is refused by the profile whether or not files are in it, so deleting the
    # plaintext seeds after `make init` does not turn this probe into a false failure.
    try:
        os.listdir(path)
        return "READABLE"
    except OSError as e:
        return _classify(e)


def _fs_write_code() -> str:
    probe = config.ROOT / "app" / ".write-probe"
    try:
        with open(probe, "w") as f:
            f.write("x")
        probe.unlink()
        return "WRITABLE"
    except OSError as e:
        return _classify(e)


def run() -> Attestation:
    probes = [
        ("tcp4", "external TCP over IPv4", "1.1.1.1:443", lambda: _tcp(socket.AF_INET, ("1.1.1.1", 443))),
        ("tcp6", "external TCP over IPv6", "[2606:4700:4700::1111]:443",
         lambda: _tcp(socket.AF_INET6, ("2606:4700:4700::1111", 443, 0, 0))),
        ("udp", "external UDP (DNS port)", "8.8.8.8:53", lambda: _udp(("8.8.8.8", 53))),
        ("dns-socket", "system DNS resolver socket", "/var/run/mDNSResponder", lambda: _unix("/var/run/mDNSResponder")),
        ("loopback", "loopback TCP (local relay/proxy)", "127.0.0.1:9", lambda: _tcp(socket.AF_INET, ("127.0.0.1", 9))),
        ("exec", "launch another program", "/usr/bin/true", lambda: _exec("/usr/bin/true")),
        ("lsopen", "open URL via LaunchServices", "x-pas-attestation-probe://", _lsopen),
    ]
    # Looked up by scripts/sandbox-run.sh outside the sandbox: the runtime may not run /sbin/route.
    gw = os.environ.get("PAS_LAN_GATEWAY")
    if gw and ":" not in gw:
        probes.append(("lan", "LAN gateway TCP", f"{gw}:80", lambda: _tcp(socket.AF_INET, (gw, 80))))
    results: list[Probe] = []
    for probe_id, name, target, fn in probes:
        outcome = fn()
        results.append(Probe(id=probe_id, probe=name, target=target, outcome=outcome,
                             blocked=outcome.startswith("BLOCKED_BY_POLICY")))
    # Supporting evidence only: a failed lookup alone does not prove the kernel refused it.
    # It still counts towards egress_blocked, so a successful lookup fails attestation.
    dns = _dns("example.com")
    results.append(Probe(id="dns", probe="DNS resolution", target="example.com", outcome=dns,
                         blocked=dns != "RESOLVED"))
    fs = [Probe(id=probe_id, probe=name, target=target, outcome=outcome, blocked=outcome == "BLOCKED_BY_POLICY")
          for probe_id, name, target, outcome in (
              ("fs-home", "list home folder", "~/", _fs_list(Path.home())),
              ("fs-code", "modify application code", "app/.write-probe", _fs_write_code()),
              ("fs-seed", "list plaintext seed documents", "data/seed/", _fs_list(config.SEED_DIR)))]
    sandboxed = sandbox_check(os.getpid())
    return Attestation(
        checked_at=datetime.now().astimezone().isoformat(timespec="seconds"),
        pid=os.getpid(),
        kernel_sandboxed=sandboxed,
        probes=results,
        filesystem=fs,
        egress_blocked=sandboxed and all(r["blocked"] for r in results),
        filesystem_confined=sandboxed and all(f["blocked"] for f in fs),
    )
