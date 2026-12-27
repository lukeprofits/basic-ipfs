"""
Pure unit tests — no daemon, no network. Fast.

Cover everything that can be tested without spinning up Kubo:
platform detection, helpers, key validation, checksum lookup, etc.
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import threading
from unittest import mock

import pytest
import requests

import basic_ipfs
from basic_ipfs import (
    IPFSBinaryNotFound,
    StatusDict,
    _addr_score,
    _as_str_list,
    _chunked,
    _is_port_in_use,
    _safe_member_name,
    kubo_checksums,
)

# ---------------------------------------------------------------------------
# _as_str_list
# ---------------------------------------------------------------------------


def test_as_str_list_single_string():
    assert _as_str_list("Qm123") == ["Qm123"]


def test_as_str_list_iterable():
    assert _as_str_list(["a", "b", "c"]) == ["a", "b", "c"]
    assert _as_str_list(("a", "b")) == ["a", "b"]
    assert _as_str_list(iter(["a", "b"])) == ["a", "b"]


def test_as_str_list_empty():
    assert _as_str_list([]) == []


def test_as_str_list_rejects_bytes():
    with pytest.raises(TypeError):
        _as_str_list(b"abc")


def test_as_str_list_rejects_int():
    with pytest.raises(TypeError):
        _as_str_list(42)


def test_as_str_list_rejects_mixed_types():
    with pytest.raises(TypeError):
        _as_str_list(["abc", 42])


# ---------------------------------------------------------------------------
# _chunked
# ---------------------------------------------------------------------------


def test_chunked_exact_multiple():
    assert list(_chunked(["a", "b", "c", "d"], 2)) == [["a", "b"], ["c", "d"]]


def test_chunked_remainder():
    assert list(_chunked(["a", "b", "c"], 2)) == [["a", "b"], ["c"]]


def test_chunked_empty():
    assert list(_chunked([], 10)) == []


def test_chunked_single_chunk():
    assert list(_chunked(["a", "b"], 100)) == [["a", "b"]]


# ---------------------------------------------------------------------------
# _addr_score
# ---------------------------------------------------------------------------


def test_addr_score_loopback_excluded():
    assert _addr_score("/ip4/127.0.0.1/tcp/4001") == -1
    assert _addr_score("/ip6/::1/tcp/4001") == -1


def test_addr_score_link_local_excluded():
    assert _addr_score("/ip6/fe80::1/tcp/4001") == -1


def test_addr_score_public_ip_preferred():
    public = _addr_score("/ip4/8.8.8.8/tcp/4001")
    private = _addr_score("/ip4/192.168.1.5/tcp/4001")
    assert public > private
    assert private >= 0


def test_addr_score_malformed():
    assert _addr_score("garbage") == -1
    assert _addr_score("/ip4/not-an-ip/tcp/4001") == -1


# ---------------------------------------------------------------------------
# _is_port_in_use
# ---------------------------------------------------------------------------


def test_port_in_use_detects_bound_socket():
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    try:
        assert _is_port_in_use("127.0.0.1", port) is True
    finally:
        s.close()


def test_port_in_use_false_for_unbound():
    # 1 is reserved and almost never has a listener.
    assert _is_port_in_use("127.0.0.1", 1) is False


# ---------------------------------------------------------------------------
# _safe_member_name
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", [
    "kubo/ipfs",
    "kubo/bin/ipfs",
    "ipfs.exe",
])
def test_safe_member_name_accepts_normal(name):
    assert _safe_member_name(name) is True


@pytest.mark.parametrize("name", [
    "",
    "/etc/passwd",
    "\\Windows\\System32\\evil.exe",
    "../../../etc/passwd",
    "kubo/../../etc/passwd",
    "a/b/c/d/e/f",  # exceeds depth cap
])
def test_safe_member_name_rejects_hostile(name):
    assert _safe_member_name(name) is False


# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------


def test_platform_key_returns_known_triple():
    key = basic_ipfs._platform_key()
    assert key in (
        "linux-amd64", "linux-arm64", "linux-riscv64",
        "darwin-amd64", "darwin-arm64",
        "windows-amd64",
    )


def test_unsupported_platform_message_helpful(monkeypatch):
    monkeypatch.setattr(basic_ipfs.platform, "system", lambda: "Plan9")
    monkeypatch.setattr(basic_ipfs.platform, "machine", lambda: "weirdarch")
    with pytest.raises(IPFSBinaryNotFound) as excinfo:
        basic_ipfs._platform_key()
    msg = str(excinfo.value)
    assert "plan9/weirdarch" in msg.lower()
    assert "supported" in msg.lower()
    # Includes a fallback path so users know where to drop a manual binary.
    assert "bin/" in msg or "bin\\" in msg


def test_armv7_explicit_unsupported_message(monkeypatch):
    monkeypatch.setattr(basic_ipfs.platform, "system", lambda: "Linux")
    monkeypatch.setattr(basic_ipfs.platform, "machine", lambda: "armv7l")
    monkeypatch.setattr(basic_ipfs, "_is_musl", lambda: False)
    with pytest.raises(IPFSBinaryNotFound) as excinfo:
        basic_ipfs._platform_key()
    assert "32-bit ARM" in str(excinfo.value)
    assert "64-bit" in str(excinfo.value).lower() or "aarch64" in str(excinfo.value)


def test_musl_detection_blocks_install(monkeypatch):
    monkeypatch.setattr(basic_ipfs.platform, "system", lambda: "Linux")
    monkeypatch.setattr(basic_ipfs.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(basic_ipfs, "_is_musl", lambda: True)
    with pytest.raises(IPFSBinaryNotFound) as excinfo:
        basic_ipfs._platform_key()
    assert "musl" in str(excinfo.value).lower()


# ---------------------------------------------------------------------------
# Checksum table
# ---------------------------------------------------------------------------


def test_known_checksum_returns_baked_in():
    sha = kubo_checksums.known_checksum("v0.40.1", "linux-amd64")
    assert sha is not None
    assert len(sha) == 128
    assert all(c in "0123456789abcdef" for c in sha)


def test_known_checksum_unknown_version():
    assert kubo_checksums.known_checksum("v999.999.999", "linux-amd64") is None


def test_known_checksum_unknown_platform():
    assert kubo_checksums.known_checksum("v0.40.1", "haiku-amd64") is None


def test_all_supported_triples_have_checksums():
    """Every supported triple must be in the table for the pinned version."""
    table = kubo_checksums.CHECKSUMS[basic_ipfs.KUBO_VERSION]
    expected = {
        "linux-amd64", "linux-arm64", "linux-riscv64",
        "darwin-amd64", "darwin-arm64",
        "windows-amd64",
    }
    assert expected.issubset(set(table.keys())), (
        f"kubo_checksums.py is missing entries for {expected - set(table.keys())} "
        f"in version {basic_ipfs.KUBO_VERSION}"
    )


def test_baked_checksums_are_well_formed():
    for version, plats in kubo_checksums.CHECKSUMS.items():
        for plat, sha in plats.items():
            assert len(sha) == 128, f"{version}/{plat}: not 128 hex chars"
            assert all(c in "0123456789abcdef" for c in sha), f"{version}/{plat}: not lowercase hex"


# ---------------------------------------------------------------------------
# Private network key validation (no daemon required)
# ---------------------------------------------------------------------------


def test_join_private_network_rejects_short_key(monkeypatch):
    monkeypatch.setattr(basic_ipfs, "_manager", None)
    with pytest.raises(ValueError):
        basic_ipfs.join_private_network("a" * 63)


def test_join_private_network_rejects_long_key(monkeypatch):
    monkeypatch.setattr(basic_ipfs, "_manager", None)
    with pytest.raises(ValueError):
        basic_ipfs.join_private_network("a" * 65)


def test_join_private_network_rejects_non_hex(monkeypatch):
    monkeypatch.setattr(basic_ipfs, "_manager", None)
    with pytest.raises(ValueError):
        basic_ipfs.join_private_network("z" * 64)


def test_join_private_network_accepts_uppercase(tmp_path, monkeypatch):
    monkeypatch.setattr(basic_ipfs, "REPO_PATH", tmp_path / "repo")
    monkeypatch.setattr(basic_ipfs, "_manager", None)
    upper = "A" * 64
    basic_ipfs.join_private_network(upper)
    # Function lowercases internally; round-trip must match.
    assert basic_ipfs.get_private_network_key() == upper.lower()


def test_swarm_key_chmod_0600_on_posix(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX-only")
    monkeypatch.setattr(basic_ipfs, "REPO_PATH", tmp_path / "repo")
    monkeypatch.setattr(basic_ipfs, "_manager", None)
    basic_ipfs.create_private_network()
    path = basic_ipfs._swarm_key_path()
    mode = path.stat().st_mode & 0o777
    assert mode == 0o600, f"swarm.key mode should be 0o600, got 0o{mode:o}"


def test_swarm_key_no_world_readable_under_open_umask(tmp_path, monkeypatch):
    """Even with a permissive umask, swarm.key must never exist with broader
    perms than 0o600 — closes a TOCTOU where another local user could read
    the credential between write() and chmod()."""
    if os.name != "posix":
        pytest.skip("POSIX-only")
    monkeypatch.setattr(basic_ipfs, "REPO_PATH", tmp_path / "repo")
    monkeypatch.setattr(basic_ipfs, "_manager", None)
    old_umask = os.umask(0o000)  # most permissive — would create 0o666 files
    try:
        basic_ipfs.create_private_network()
    finally:
        os.umask(old_umask)
    path = basic_ipfs._swarm_key_path()
    mode = path.stat().st_mode & 0o777
    assert mode == 0o600, f"swarm.key under open umask must be 0o600, got 0o{mode:o}"
    # Repo dir created during the swarm-key write must also be tight.
    repo_mode = path.parent.stat().st_mode & 0o777
    assert repo_mode == 0o700, f"repo dir must be 0o700, got 0o{repo_mode:o}"


def test_secure_open_refuses_symlink(tmp_path, monkeypatch):
    """_secure_open must not follow a symlink — defends against a co-tenant
    who pre-creates a symlink at the swarm.key path pointing at their own
    file, so writes go through to a location they can read."""
    if os.name != "posix":
        pytest.skip("POSIX-only")
    target = tmp_path / "target"
    target.write_text("placeholder")
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(OSError):
        fd = basic_ipfs._secure_open(link)
        os.close(fd)  # only reached if O_NOFOLLOW didn't fire (will fail test)


def test_get_private_network_key_returns_none_if_absent(tmp_path, monkeypatch):
    monkeypatch.setattr(basic_ipfs, "REPO_PATH", tmp_path / "no_repo")
    assert basic_ipfs.get_private_network_key() is None


def test_is_private_network(tmp_path, monkeypatch):
    monkeypatch.setattr(basic_ipfs, "REPO_PATH", tmp_path / "repo")
    monkeypatch.setattr(basic_ipfs, "_manager", None)
    assert basic_ipfs.is_private_network() is False
    basic_ipfs.create_private_network()
    assert basic_ipfs.is_private_network() is True


# ---------------------------------------------------------------------------
# IPFSOperationError structured fields
# ---------------------------------------------------------------------------


def test_is_not_pinned_true_for_kubo_error():
    exc = basic_ipfs.IPFSOperationError(
        "IPFS API error [500] pin/rm: bafy... is not pinned",
        status_code=500,
        kubo_code=0,
        kubo_type="error",
        kubo_message="bafy... is not pinned",
    )
    assert exc.is_not_pinned() is True


def test_is_not_pinned_false_when_message_unrelated():
    exc = basic_ipfs.IPFSOperationError(
        "x",
        status_code=500,
        kubo_type="error",
        kubo_message="invalid CID",
    )
    assert exc.is_not_pinned() is False


def test_wait_for_api_raises_ipfs_repo_locked_when_log_says_so(tmp_path, monkeypatch):
    """When the daemon dies with a "lock" / "repo" complaint, surface it as
    IPFSRepoLocked so callers can branch on a real exception rather than
    parse the daemon log themselves."""
    log = tmp_path / "daemon.log"
    log.write_text(
        "2025-04-30 12:00:00 INFO starting Kubo\n"
        "2025-04-30 12:00:01 ERROR lock acquire failed: someone else owns this repo\n"
    )

    class _DeadProcess:
        returncode = 1

        def poll(self):
            return self.returncode

    m = basic_ipfs.IPFSManager()
    m._repo = tmp_path
    m._log_path = log
    m._process = _DeadProcess()  # type: ignore[assignment]
    m._is_api_up = lambda: False  # type: ignore[assignment]
    # Tighten the timeout so a regression doesn't waste a minute of CI.
    monkeypatch.setattr(basic_ipfs, "DAEMON_STARTUP_TIMEOUT", 1)
    with pytest.raises(basic_ipfs.IPFSRepoLocked) as excinfo:
        m._wait_for_api()
    assert "lock" in str(excinfo.value).lower()


def test_start_daemon_raises_ipfs_port_in_use_for_non_kubo_listener(monkeypatch):
    """A stray service on API_PORT must surface as IPFSPortInUse, not as
    a confusing daemon-startup timeout (the audit's port-collision case)."""
    monkeypatch.setattr(basic_ipfs, "_is_port_in_use", lambda host, port: True)
    m = basic_ipfs.IPFSManager()
    # Skip the upstream API check so dispatch reaches the port-collision branch.
    m._is_api_up = lambda: False  # type: ignore[assignment]
    with pytest.raises(basic_ipfs.IPFSPortInUse):
        m._start_daemon()


def test_get_default_timeout_uses_module_constant(monkeypatch):
    """get(cid) without an explicit timeout must use DEFAULT_GET_TIMEOUT,
    not None — otherwise an unreachable CID hangs the calling thread."""
    captured: dict = {}

    class _FakeMgr:
        def cat(self, cid, output_path=None, *, timeout=None, max_bytes=-1):
            captured["timeout"] = timeout
            return b""

    monkeypatch.setattr(basic_ipfs, "_get_manager", lambda: _FakeMgr())
    monkeypatch.setattr(basic_ipfs, "DEFAULT_GET_TIMEOUT", 42.0)
    basic_ipfs.get("bafyFake")
    assert captured["timeout"] == 42.0


def test_get_explicit_none_timeout_opts_out(monkeypatch):
    captured: dict = {}

    class _FakeMgr:
        def cat(self, cid, output_path=None, *, timeout=None, max_bytes=-1):
            captured["timeout"] = timeout
            return b""

    monkeypatch.setattr(basic_ipfs, "_get_manager", lambda: _FakeMgr())
    monkeypatch.setattr(basic_ipfs, "DEFAULT_GET_TIMEOUT", 42.0)
    basic_ipfs.get("bafyFake", timeout=None)
    assert captured["timeout"] is None


def test_pin_rm_hard_batch_failure_carries_succeeded_and_failed(monkeypatch):
    """When the batch POST itself errors with a non-`not pinned` reason,
    the wrapped exception must report the whole current chunk as failed
    plus everything previously processed as succeeded."""
    m = basic_ipfs.IPFSManager()

    def fake_post(endpoint, *, params=None, **_kw):
        # Succeed for the first batch (cidA), hard-fail the second (cidB).
        cids = [v for k, v in (params or []) if k == "arg"]
        if cids == ["cidB"]:
            raise basic_ipfs.IPFSOperationError(
                "kaboom",
                status_code=500,
                kubo_type="error",
                kubo_message="some other failure",
            )
        return None

    m._post = fake_post  # type: ignore[assignment]
    monkeypatch.setattr(basic_ipfs, "_PIN_BATCH_SIZE", 1)
    with pytest.raises(basic_ipfs.IPFSOperationError) as excinfo:
        m.pin_rm(["cidA", "cidB"])
    assert excinfo.value.succeeded_cids == ["cidA"]
    assert excinfo.value.failed_cids == ["cidB"]


def test_atexit_handler_registered_only_once(monkeypatch):
    """Successive stop()/start() cycles must not pile bound-method refs onto
    atexit — the audit caught a slow leak the previous registration scheme
    introduced."""
    seen: list = []
    monkeypatch.setattr(
        basic_ipfs.atexit, "register",
        lambda fn, *a, **kw: seen.append(fn) or fn,
    )
    monkeypatch.setattr(basic_ipfs, "_atexit_registered", False)
    basic_ipfs._ensure_atexit_registered()
    basic_ipfs._ensure_atexit_registered()
    basic_ipfs._ensure_atexit_registered()
    assert len(seen) == 1, f"atexit.register called {len(seen)} times, expected 1"


def test_pin_rm_partial_failure_surfaces_failed_cids():
    """A non-`not pinned` failure inside the per-CID fallback must report
    which CIDs succeeded and which didn't, so callers can retry."""
    m = basic_ipfs.IPFSManager()
    calls: list[list[tuple[str, str]]] = []

    def fake_post(endpoint, *, params=None, **_kw):
        calls.append(list(params))
        # Treat the batch call as a "not pinned" so we drop into per-CID fallback.
        if isinstance(params, list) and len([p for p in params if p[0] == "arg"]) > 1:
            raise basic_ipfs.IPFSOperationError(
                "batch failed",
                status_code=500,
                kubo_type="error",
                kubo_message="bafy is not pinned",
            )
        # Per-CID: succeed for cidA, raise hard for cidB, succeed for cidC.
        cid = params["arg"] if isinstance(params, dict) else dict(params).get("arg")
        if cid == "cidB":
            raise basic_ipfs.IPFSOperationError(
                "kaboom",
                status_code=500,
                kubo_type="error",
                kubo_message="some other failure",
            )
        return None  # success

    m._post = fake_post  # type: ignore[assignment]
    with pytest.raises(basic_ipfs.IPFSOperationError) as excinfo:
        m.pin_rm(["cidA", "cidB", "cidC"])
    assert excinfo.value.failed_cids == ["cidB"]
    assert "cidA" in excinfo.value.succeeded_cids
    assert "cidC" in excinfo.value.succeeded_cids


def test_is_not_pinned_false_without_error_envelope():
    """An unstructured 502 (e.g. an HTML reverse-proxy page that happens to
    contain the words 'not pinned') must not be treated as a successful no-op."""
    exc = basic_ipfs.IPFSOperationError(
        "<html>not pinned</html>",
        status_code=502,
        kubo_type=None,
        kubo_message=None,
    )
    assert exc.is_not_pinned() is False


# ---------------------------------------------------------------------------
# Exception hierarchy
# ---------------------------------------------------------------------------


def test_all_exceptions_subclass_ipfs_error():
    for cls in (
        basic_ipfs.IPFSBinaryNotFound,
        basic_ipfs.IPFSDaemonTimeout,
        basic_ipfs.IPFSOperationError,
        basic_ipfs.IPFSPortInUse,
        basic_ipfs.IPFSRepoLocked,
        basic_ipfs.IPFSRepoCorrupt,
    ):
        assert issubclass(cls, basic_ipfs.IPFSError)


# ---------------------------------------------------------------------------
# StatusDict
# ---------------------------------------------------------------------------


def test_status_dict_keys():
    # Confirm StatusDict has the documented keys (TypedDict introspection).
    expected = {
        "peer_id", "agent_version", "repo_size_bytes",
        "num_objects", "pinned_cids", "addresses",
    }
    assert set(StatusDict.__annotations__.keys()) == expected


# ---------------------------------------------------------------------------
# Node context manager class
# ---------------------------------------------------------------------------


def test_node_class_and_alias_are_same():
    assert basic_ipfs.node is basic_ipfs.Node


# ---------------------------------------------------------------------------
# __version__ source
# ---------------------------------------------------------------------------


def test_version_matches_installed_metadata():
    """__version__ must match what pip resolved, not a hardcoded literal."""
    from importlib.metadata import PackageNotFoundError, version
    try:
        installed = version("basic-ipfs")
    except PackageNotFoundError:
        pytest.skip("basic-ipfs not installed (source checkout)")
    assert basic_ipfs.__version__ == installed


# ---------------------------------------------------------------------------
# Module-level long-name aliases
# ---------------------------------------------------------------------------


def test_aliases_identity():
    assert basic_ipfs.add_to_ipfs is basic_ipfs.add
    assert basic_ipfs.announce_to_ipfs is basic_ipfs.announce
    assert basic_ipfs.get_from_ipfs is basic_ipfs.get
    assert basic_ipfs.ipfs_pin is basic_ipfs.pin
    assert basic_ipfs.ipfs_stop_pinning is basic_ipfs.unpin
    assert basic_ipfs.get_pinned_cids is basic_ipfs.get_all_pins
    assert basic_ipfs.start_ipfs_node is basic_ipfs.start
    assert basic_ipfs.stop_ipfs_node is basic_ipfs.stop
    assert basic_ipfs.get_ipfs_status is basic_ipfs.status


# ---------------------------------------------------------------------------
# IPFSManager._is_api_up
# ---------------------------------------------------------------------------


class _StubResponse:
    def __init__(self, status: int = 200, body=None, raise_json: bool = False):
        self.status_code = status
        self._body = body
        self._raise_json = raise_json

    def json(self):
        if self._raise_json:
            raise ValueError("not json")
        return self._body


class _StubSession:
    def __init__(self, response):
        self._response = response

    def post(self, *_a, **_kw):
        return self._response


def _manager_with(response):
    m = basic_ipfs.IPFSManager()
    m._session = _StubSession(response)
    m._api_url = "http://127.0.0.1:5001/api/v0"
    return m


def test_is_api_up_true_for_real_kubo_response():
    m = _manager_with(_StubResponse(200, body={"Version": "0.40.1", "Commit": "abc"}))
    assert m._is_api_up() is True


def test_is_api_up_false_for_non_json_200():
    """Stray service returns 200 with HTML — must not be mistaken for Kubo."""
    m = _manager_with(_StubResponse(200, raise_json=True))
    assert m._is_api_up() is False


def test_is_api_up_false_when_version_field_missing():
    m = _manager_with(_StubResponse(200, body={"Hello": "world"}))
    assert m._is_api_up() is False


def test_is_api_up_false_for_non_200():
    m = _manager_with(_StubResponse(500, body={"Version": "0.40.1"}))
    assert m._is_api_up() is False


def test_is_api_up_false_when_session_missing():
    m = basic_ipfs.IPFSManager()
    assert m._is_api_up() is False


# ---------------------------------------------------------------------------
# Provenance file
# ---------------------------------------------------------------------------


def test_write_provenance(tmp_path):
    binary = tmp_path / "bin" / "linux-amd64" / "ipfs"
    binary.parent.mkdir(parents=True)
    binary.write_text("dummy")
    basic_ipfs._write_provenance(binary, "https://example/foo.tar.gz", "abc" * 40 + "x" * 8)
    prov = binary.parent / ".provenance.json"
    assert prov.exists()
    data = json.loads(prov.read_text())
    assert data["url"] == "https://example/foo.tar.gz"
    assert data["verification"] == "baked-in"
    assert data["version"] == basic_ipfs.KUBO_VERSION
    assert "installed_at_utc" in data


# ---------------------------------------------------------------------------
# Disk-space preflight
# ---------------------------------------------------------------------------


def test_disk_space_check_blocks_when_low(tmp_path, monkeypatch):
    fake_usage = mock.Mock(free=10 * 1024 * 1024)  # 10 MB
    monkeypatch.setattr(basic_ipfs.shutil, "disk_usage", lambda _p: fake_usage)
    with pytest.raises(IPFSBinaryNotFound) as excinfo:
        basic_ipfs._check_disk_space(tmp_path / "bin" / "ipfs")
    assert "disk space" in str(excinfo.value).lower()


def test_disk_space_check_passes_when_plenty(tmp_path, monkeypatch):
    fake_usage = mock.Mock(free=10 * 1024 * 1024 * 1024)  # 10 GB
    monkeypatch.setattr(basic_ipfs.shutil, "disk_usage", lambda _p: fake_usage)
    # Should not raise.
    basic_ipfs._check_disk_space(tmp_path / "bin" / "ipfs")


# ---------------------------------------------------------------------------
# IPFSManager.cat — byte cap on in-memory return
# ---------------------------------------------------------------------------


class _StreamingResponse:
    """A Response-like object whose iter_content yields fixed-size chunks."""

    def __init__(self, total_bytes: int, chunk_size: int = 1 << 14):
        self._remaining = total_bytes
        self._chunk = chunk_size
        self.closed = False
        self.status_code = 200

    def iter_content(self, chunk_size: int = 1 << 14):
        # Honour the caller-requested chunk size; in production this matches
        # what cat() asks for (1 << 16). The exact size isn't load-bearing.
        del chunk_size
        while self._remaining > 0:
            n = min(self._chunk, self._remaining)
            self._remaining -= n
            yield b"\x00" * n

    def close(self):
        self.closed = True


def _cat_manager(response):
    m = basic_ipfs.IPFSManager()
    m._post = lambda *a, **kw: response  # type: ignore[assignment]
    return m


def test_cat_in_memory_respects_byte_cap():
    resp = _StreamingResponse(total_bytes=2 * 1024 * 1024)
    m = _cat_manager(resp)
    with pytest.raises(basic_ipfs.IPFSOperationError) as excinfo:
        m.cat("bafyFake", max_bytes=512 * 1024)
    assert "exceeds" in str(excinfo.value).lower()
    assert resp.closed, "cat() must close the streaming response on cap breach"


def test_cat_in_memory_under_cap_returns_full_bytes():
    resp = _StreamingResponse(total_bytes=128 * 1024)
    m = _cat_manager(resp)
    out = m.cat("bafyFake", max_bytes=1 * 1024 * 1024)
    assert isinstance(out, bytes)
    assert len(out) == 128 * 1024


def test_cat_in_memory_unbounded_when_max_bytes_none():
    """Opt-out path: max_bytes=None means no cap, even if MAX_GET_BYTES is set."""
    resp = _StreamingResponse(total_bytes=2 * 1024 * 1024)
    m = _cat_manager(resp)
    out = m.cat("bafyFake", max_bytes=None)
    assert isinstance(out, bytes)
    assert len(out) == 2 * 1024 * 1024


# ---------------------------------------------------------------------------
# Streaming multipart encoder (used by _add and add_folder)
# ---------------------------------------------------------------------------


def _join(it):
    return b"".join(it)


def test_iter_multipart_single_bytes_part():
    boundary, gen = basic_ipfs._iter_multipart(
        [("data", "application/octet-stream", b"hello")]
    )
    body = _join(gen)
    assert isinstance(boundary, str) and boundary.startswith("----basic_ipfs_")
    bb = boundary.encode()
    assert body.startswith(b"--" + bb + b"\r\n")
    assert body.endswith(b"--" + bb + b"--\r\n")
    assert b'Content-Disposition: form-data; name="file"; filename="data"\r\n' in body
    assert b"Content-Type: application/octet-stream\r\n\r\nhello\r\n" in body


def test_iter_multipart_streams_from_path(tmp_path):
    p = tmp_path / "blob"
    p.write_bytes(b"x" * (3 << 16))  # 192 KB — multiple read chunks
    boundary, gen = basic_ipfs._iter_multipart(
        [("blob", "application/octet-stream", p)]
    )
    body = _join(gen)
    # File contents present verbatim, framed by the boundary footer.
    assert b"x" * (3 << 16) in body
    assert body.endswith(b"--" + boundary.encode() + b"--\r\n")


def test_iter_multipart_constant_memory_for_large_payload(tmp_path):
    """The whole point: a huge payload yields chunk-by-chunk, no buffering."""
    big = tmp_path / "big"
    big.write_bytes(b"\0" * (4 << 20))  # 4 MB — small enough for CI, big enough to prove chunking
    _, gen = basic_ipfs._iter_multipart([("big", "application/octet-stream", big)])
    sizes: list[int] = []
    for chunk in gen:
        sizes.append(len(chunk))
    # Plenty of chunks (at least one per 64 KB read), and no single chunk is
    # the whole payload — that would mean buffering.
    assert max(sizes) <= 1 << 16
    assert sum(sizes) > 4 << 20


def test_iter_multipart_directory_part_is_empty():
    boundary, gen = basic_ipfs._iter_multipart(
        [("mydir", "application/x-directory", b"")]
    )
    body = _join(gen)
    assert b'filename="mydir"\r\n' in body
    assert b"Content-Type: application/x-directory\r\n\r\n\r\n" in body
    assert body.endswith(b"--" + boundary.encode() + b"--\r\n")


def test_iter_multipart_quotes_filename_special_chars():
    """Quote and backslash must be backslash-escaped per RFC 7578 §4.2."""
    _, gen = basic_ipfs._iter_multipart(
        [('weird"name\\thing', "application/octet-stream", b"x")]
    )
    body = _join(gen)
    assert b'filename="weird\\"name\\\\thing"' in body


def test_iter_multipart_rejects_crlf_in_filename():
    """CR/LF in a header value would forge a header injection."""
    with pytest.raises(ValueError):
        boundary, gen = basic_ipfs._iter_multipart(
            [("evil\r\nX-Pwn: yes", "application/octet-stream", b"x")]
        )
        list(gen)  # generator runs lazily — drain to trigger


# ---------------------------------------------------------------------------
# _PinnedRedirectAdapter — host pin enforced at every redirect hop
# ---------------------------------------------------------------------------


def _redirect_adapter():
    return basic_ipfs._PinnedRedirectAdapter()


def _redirect_resp(location: str, status: int = 302):
    """Build a Response object that requests treats as a redirect."""
    import requests as _requests
    resp = _requests.Response()
    resp.status_code = status
    resp.headers["Location"] = location
    resp.url = "https://dist.ipfs.tech/start"
    return resp


def _ok_resp(url: str = "https://dist.ipfs.tech/end"):
    import requests as _requests
    resp = _requests.Response()
    resp.status_code = 200
    resp.url = url
    return resp


def test_pinned_redirect_adapter_blocks_offsite_hop(monkeypatch):
    adapter = _redirect_adapter()
    # Force HTTPAdapter.send to return a 302 → attacker.example, then a 200
    # if we ever foolishly followed it.
    calls: list[str] = []

    def fake_send(self, request, **kwargs):
        calls.append(request.url)
        if request.url == "https://dist.ipfs.tech/start":
            return _redirect_resp("https://attacker.example/evil")
        return _ok_resp(request.url)

    monkeypatch.setattr(
        basic_ipfs.requests.adapters.HTTPAdapter, "send", fake_send, raising=True
    )
    import requests as _requests
    req = _requests.Request("GET", "https://dist.ipfs.tech/start").prepare()
    with pytest.raises(basic_ipfs.IPFSBinaryNotFound) as excinfo:
        adapter.send(req)
    assert "attacker.example" in str(excinfo.value)
    # We must have stopped before issuing the request to the attacker.
    assert "https://attacker.example/evil" not in calls


def test_pinned_redirect_adapter_allows_dist_ipfs_tech_hop(monkeypatch):
    adapter = _redirect_adapter()

    def fake_send(self, request, **kwargs):
        if request.url == "https://dist.ipfs.tech/start":
            return _redirect_resp("https://cdn.dist.ipfs.tech/blob")
        return _ok_resp(request.url)

    monkeypatch.setattr(
        basic_ipfs.requests.adapters.HTTPAdapter, "send", fake_send, raising=True
    )
    import requests as _requests
    req = _requests.Request("GET", "https://dist.ipfs.tech/start").prepare()
    resp = adapter.send(req)
    assert resp.status_code == 200
    assert resp.url == "https://cdn.dist.ipfs.tech/blob"


def test_quote_multipart_filename_preserves_forward_slash():
    """add_folder relies on '/' inside filenames as the path separator."""
    assert basic_ipfs._quote_multipart_filename("a/b/c") == "a/b/c"


def test_cat_to_disk_is_unbounded(tmp_path):
    """Streaming to disk has no cap — caller already chose to spend disk."""
    resp = _StreamingResponse(total_bytes=4 * 1024 * 1024)
    m = _cat_manager(resp)
    out_path = tmp_path / "blob"
    result = m.cat("bafyFake", out_path, max_bytes=1)  # cap ignored
    assert result is None
    assert out_path.stat().st_size == 4 * 1024 * 1024


# ---------------------------------------------------------------------------
# requests exceptions must surface as IPFSError (documented contract)
# ---------------------------------------------------------------------------


class _ExplodingStream(_StreamingResponse):
    """Yields one chunk, then dies the way a broken daemon connection does."""

    def iter_content(self, chunk_size=1 << 14):
        yield b"x" * 1024
        raise requests.exceptions.ChunkedEncodingError("connection broke")


def test_post_wraps_timeout_as_ipfs_error():
    """get() on an unreachable CID hits DEFAULT_GET_TIMEOUT — that must raise
    IPFSOperationError, not a raw requests.ReadTimeout (README promises all
    failures raise IPFSError; the CLI turns IPFSError into a clean message)."""

    class _TimeoutSession:
        def post(self, *_a, **_kw):
            raise requests.exceptions.ReadTimeout("read timed out")

    m = basic_ipfs.IPFSManager()
    m._session = _TimeoutSession()  # type: ignore[assignment]
    m._api_url = "http://127.0.0.1:5001/api/v0"
    with pytest.raises(basic_ipfs.IPFSOperationError) as excinfo:
        m._post("cat", timeout=5)
    assert "timed out" in str(excinfo.value)


def test_cat_to_disk_stream_failure_wraps_and_removes_partial(tmp_path):
    """A stream dying mid-write must raise IPFSError and not leave a
    truncated output file a later reader could mistake for the real thing."""
    m = _cat_manager(_ExplodingStream(total_bytes=0))
    out = tmp_path / "out.bin"
    with pytest.raises(basic_ipfs.IPFSOperationError):
        m.cat("bafyFake", out)
    assert not out.exists()


def test_cat_in_memory_stream_failure_raises_ipfs_error():
    m = _cat_manager(_ExplodingStream(total_bytes=0))
    with pytest.raises(basic_ipfs.IPFSOperationError):
        m.cat("bafyFake")


# ---------------------------------------------------------------------------
# add_folder — hidden-file handling (matches `ipfs add -r` defaults)
# ---------------------------------------------------------------------------


def _add_folder_body(tmp_path, **kwargs) -> bytes:
    """Run add_folder against a stubbed _post; return the multipart body."""
    m = basic_ipfs.IPFSManager()
    captured: dict = {}

    class _Resp:
        text = '{"Hash": "bafyfakefolder"}'

    def fake_post(endpoint, *, params=None, data=None, headers=None, timeout=None):
        captured["body"] = b"".join(data)
        return _Resp()

    m._post = fake_post  # type: ignore[assignment]
    cid = m.add_folder(tmp_path, **kwargs)
    assert cid == "bafyfakefolder"
    return captured["body"]


def test_add_folder_skips_hidden_by_default(tmp_path):
    """Dotfiles are excluded, like `ipfs add -r`. Otherwise macOS Finder
    droppings (.DS_Store) get published and the same tree hashes to a
    different CID on macOS than on Linux."""
    (tmp_path / "visible.txt").write_bytes(b"visible")
    (tmp_path / ".DS_Store").write_bytes(b"finder junk")
    hidden_dir = tmp_path / ".git"
    hidden_dir.mkdir()
    (hidden_dir / "config").write_bytes(b"repo internals")

    body = _add_folder_body(tmp_path)
    assert b"visible.txt" in body
    assert b".DS_Store" not in body
    assert b".git" not in body
    assert b"repo internals" not in body


def test_add_folder_hidden_true_includes_dotfiles(tmp_path):
    (tmp_path / "visible.txt").write_bytes(b"visible")
    (tmp_path / ".well-known").mkdir()
    (tmp_path / ".well-known" / "x").write_bytes(b"wk")

    body = _add_folder_body(tmp_path, hidden=True)
    assert b"visible.txt" in body
    assert b".well-known" in body


# ---------------------------------------------------------------------------
# start() failure must not leak a spawned daemon
# ---------------------------------------------------------------------------


def test_start_failure_kills_spawned_daemon(tmp_path, monkeypatch):
    """If start() spawns Kubo but the API never comes up (e.g. a slow repo
    migration blowing past DAEMON_STARTUP_TIMEOUT), the spawned process must
    be terminated — otherwise it outlives us holding the repo lock + ports."""

    class _FakeProc:
        pid = 12345

        def __init__(self):
            self.terminated = False
            self.killed = False
            self._rc: int | None = None

        def poll(self):
            return self._rc

        def terminate(self):
            self.terminated = True
            self._rc = -15

        def kill(self):
            self.killed = True
            self._rc = -9

        def wait(self, timeout=None):
            if self._rc is None:
                raise subprocess.TimeoutExpired("ipfs", timeout)
            return self._rc

    fake = _FakeProc()
    monkeypatch.setattr(basic_ipfs, "_find_or_install_kubo", lambda pinned: tmp_path / "ipfs")
    monkeypatch.setattr(basic_ipfs, "REPO_PATH", tmp_path / "repo")
    monkeypatch.setattr(basic_ipfs, "_is_port_in_use", lambda h, p: False)
    monkeypatch.setattr(basic_ipfs.subprocess, "Popen", lambda *a, **kw: fake)
    monkeypatch.setattr(basic_ipfs, "DAEMON_STARTUP_TIMEOUT", 0)

    m = basic_ipfs.IPFSManager()
    m._ensure_repo = lambda: None  # type: ignore[assignment]
    m._run_cli = lambda *a, **kw: None  # type: ignore[assignment]
    m._is_api_up = lambda: False  # type: ignore[assignment]
    m._open_daemon_log = lambda: None  # type: ignore[assignment]

    with pytest.raises(basic_ipfs.IPFSDaemonTimeout):
        m.start()

    assert fake.terminated, "spawned daemon must be terminated on failed start"
    assert fake.poll() is not None, "daemon must actually be down"
    assert m._process is None
    assert m._owns_daemon is False
    assert m._initialised is False


def test_the_machines_proxy_is_never_given_what_is_added_or_read(monkeypatch):
    """HTTP_PROXY without NO_PROXY had every call to the local API, bodies and
    all, sent to the proxy, and the daemon was never found up."""
    asked: list[str] = []

    class Proxy(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            asked.append(self.path)
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_: object) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            monkeypatch.setenv(name, f"http://127.0.0.1:{server.server_port}")
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        assert not basic_ipfs.IPFSManager(port=1).is_daemon_up()
        assert asked == []
        # a daemon on another machine is reached as anything else there is
        assert basic_ipfs._build_api_session("192.0.2.1").trust_env
    finally:
        server.shutdown()
        server.server_close()
