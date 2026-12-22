"""How probe results become the confinement verdict (no real network access: every probe is stubbed)."""

import errno

import pytest

from app import config
from app.security import attestation

BLOCKED = "BLOCKED_BY_POLICY"
PROBES = ("_tcp", "_udp", "_unix", "_exec", "_lsopen", "_fs_list", "_fs_write_code")


@pytest.fixture()
def all_refused(monkeypatch):
    """Every probe refused by the kernel, in a sandboxed process."""
    for name in PROBES:
        monkeypatch.setattr(attestation, name, lambda *_args: BLOCKED)
    monkeypatch.setattr(attestation, "_dns", lambda _name: "FAILED (no answer; see resolver socket probe)")
    monkeypatch.setattr(attestation, "sandbox_check", lambda _pid: True)
    monkeypatch.setenv("PAS_LAN_GATEWAY", "192.0.2.1")
    return monkeypatch


def test_only_a_kernel_refusal_counts_as_blocked():
    assert attestation._classify(OSError(errno.EPERM, "Operation not permitted")) == BLOCKED
    assert attestation._classify(OSError(errno.EACCES, "Permission denied")) == BLOCKED
    # an offline machine also times out: that proves nothing about enforcement
    assert attestation._classify(OSError(errno.ETIMEDOUT, "timed out")).startswith("INCONCLUSIVE")


def test_all_probes_refused_means_confined(all_refused):
    att = attestation.run()
    assert attestation.confinement_ok(att)
    ids = {p["id"] for p in att["probes"] + att["filesystem"]}
    assert {"tcp4", "tcp6", "udp", "dns-socket", "loopback", "exec", "lsopen", "lan", "dns",
            "fs-home", "fs-code", "fs-seed"} == ids


@pytest.mark.parametrize("probe,outcome", [
    ("_tcp", "INCONCLUSIVE (timed out)"),
    ("_tcp", "CONNECTED"),
    ("_exec", "EXECUTED"),
])
def test_any_probe_not_refused_breaks_egress(all_refused, probe, outcome):
    all_refused.setattr(attestation, probe, lambda *_args: outcome)
    att = attestation.run()
    assert not att["egress_blocked"] and not attestation.confinement_ok(att)


def test_successful_name_lookup_breaks_egress(all_refused):
    all_refused.setattr(attestation, "_dns", lambda _name: "RESOLVED")
    assert not attestation.run()["egress_blocked"]


def test_readable_files_break_confinement(all_refused):
    all_refused.setattr(attestation, "_fs_list", lambda path: "READABLE" if path == config.SEED_DIR else BLOCKED)
    att = attestation.run()
    assert att["egress_blocked"] and not att["filesystem_confined"]


def test_unsandboxed_process_is_never_confined(all_refused):
    all_refused.setattr(attestation, "sandbox_check", lambda _pid: False)
    att = attestation.run()
    assert not att["egress_blocked"] and not att["filesystem_confined"]


def test_folder_probe_outside_the_sandbox(tmp_path):
    assert attestation._fs_list(tmp_path) == "READABLE"  # nothing refuses it here; the sandbox does
    assert attestation._fs_list(tmp_path / "missing").startswith("INCONCLUSIVE")
