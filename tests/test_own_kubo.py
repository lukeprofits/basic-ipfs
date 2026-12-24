"""A Kubo of the caller's own, and settings that hold or stop the start.

Run the real ones with:  IPFS_E2E=1 python -m pytest tests/test_own_kubo.py -v
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest

import basic_ipfs


def test_a_binary_that_is_not_there_is_said_to_be(tmp_path: Path) -> None:
    m = basic_ipfs.IPFSManager(binary=tmp_path / "ipfs", repo=tmp_path / "repo")
    with pytest.raises(basic_ipfs.IPFSBinaryNotFound, match="no Kubo at"):
        m.start()
    assert not (tmp_path / "repo").exists()


def test_the_environment_is_added_and_cannot_move_the_repository(tmp_path: Path) -> None:
    m = basic_ipfs.IPFSManager(environment={"MINE": "yes", "IPFS_PATH": "/elsewhere"})
    m._repo = tmp_path
    env = m._env()
    assert (env["MINE"], env["IPFS_PATH"]) == ("yes", str(tmp_path))


def test_each_setting_is_put_in_as_json_and_a_refusal_is_an_error() -> None:
    seen: list[tuple[str, ...]] = []
    m = basic_ipfs.IPFSManager(settings={"Bootstrap": [], "Swarm.X": {"TCP": False}})
    m._run_cli = lambda *a, **k: seen.append(a)  # type: ignore[method-assign,assignment]
    m._configure_settings()
    assert seen == [
        ("config", "--json", "Bootstrap", "[]"),
        ("config", "--json", "Swarm.X", '{"TCP": false}'),
    ]

    def refuse(*a: Any, **k: Any) -> Any:
        raise subprocess.CalledProcessError(1, "ipfs", stderr="no such key")

    m._run_cli = refuse  # type: ignore[method-assign]
    with pytest.raises(basic_ipfs.IPFSError, match="could not set Bootstrap"):
        m._configure_settings()


def test_a_daemon_set_otherwise_is_refused() -> None:
    m = basic_ipfs.IPFSManager(settings={"Swarm.T": {"TCP": False}, "Bootstrap": []})
    running: dict[str, Any] = {"Swarm": {"T": {"TCP": False}}, "Bootstrap": None}

    class Reply:
        def json(self) -> Any:
            return running

    m._post = lambda *a, **k: Reply()  # type: ignore[method-assign,assignment]
    m._check_settings()
    running["Swarm"] = {"T": {"TCP": True}}
    with pytest.raises(basic_ipfs.IPFSError, match="stop it and start again"):
        m._check_settings()
    running["Swarm"] = None
    with pytest.raises(basic_ipfs.IPFSError, match="Swarm.T"):
        m._check_settings()


@pytest.mark.skipif(not os.environ.get("IPFS_E2E"), reason="set IPFS_E2E=1")
def test_a_real_one_runs_by_them(tmp_path: Path) -> None:
    own = tmp_path / "my-ipfs"
    shutil.copy(basic_ipfs._find_or_install_kubo(), own)
    settings = {
        "Bootstrap": [],
        "Discovery.MDNS.Enabled": False,
        "Swarm.Transports.Network": {"QUIC": False, "WebRTCDirect": False},
    }
    make: Any = lambda **more: basic_ipfs.IPFSManager(  # noqa: E731
        port=5639, repo=tmp_path / "ipfs", gateway_port=8639, swarm_port=4639, **more
    )
    m = make(binary=own, settings=settings)
    m.start()
    try:
        assert m._process is not None and m._process.args[0] == str(own)  # type: ignore[index]
        other = make(settings={"Bootstrap": ["/dnsaddr/example.com/p2p/x"]})
        with pytest.raises(basic_ipfs.IPFSError, match="Bootstrap"):
            other.start()
    finally:
        m.stop()


def _serving(files: dict[str, bytes]) -> Any:
    asked: list[str] = []

    class Files(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            asked.append(self.path)
            body = files.get(self.path)
            self.send_response(404 if body is None else 200)
            self.send_header("Content-Length", str(len(body or b"")))
            self.end_headers()
            self.wfile.write(body or b"")

        def log_message(self, *a: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Files)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}", asked


def test_a_binary_is_fetched_once_and_only_if_it_is_the_one_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # only from the hosts this package knows, whatever the address says
    with pytest.raises(basic_ipfs.IPFSBinaryNotFound):
        basic_ipfs.install_binary("http://127.0.0.1:9/x", tmp_path / "x", sha512="")
    monkeypatch.setattr(basic_ipfs, "_ALLOWED_DOWNLOAD_HOSTS", ("127.0.0.1",))
    good, dest = b"the program" * 1000, tmp_path / "bin" / "ipfs"
    named = hashlib.sha512(good).hexdigest()
    server, at, asked = _serving({"/good": good, "/other": good + b"!"})
    try:
        for bad in ("/other", "/missing"):
            with pytest.raises(basic_ipfs.IPFSBinaryNotFound):
                basic_ipfs.install_binary(at + bad, dest, sha512=named)
            assert list(dest.parent.iterdir()) == []  # nothing that could be run
        assert basic_ipfs.install_binary(at + "/good", dest, sha512=named) == dest
        assert dest.read_bytes() == good and os.access(dest, os.X_OK)
        assert [p.name for p in dest.parent.iterdir()] == ["ipfs"]
        before = len(asked)
        assert basic_ipfs.install_binary(at + "/good", dest, sha512=named) == dest
        assert len(asked) == before
    finally:
        server.shutdown()
        server.server_close()


def _installed(folder: Path, says: str, noted: str | None) -> Path:
    """A Kubo of version `says`, with this package's note saying `noted`."""
    binary = folder / "ipfs"
    binary.write_text(f"#!/bin/sh\necho {says}\n")
    binary.chmod(0o755)
    note = folder / ".provenance.json"
    note.unlink(missing_ok=True)
    if noted is not None:
        note.write_text(json.dumps({"version": noted}))
    return binary


@pytest.mark.skipif(os.name == "nt", reason="the stand-in is a shell script")
def test_only_an_older_kubo_of_our_own_is_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(basic_ipfs, "KUBO_VERSION", "v0.43.2")
    for says, noted, older in (
        ("0.40.1", "v0.40.1", True),
        ("0.43.1", "v0.43.1", True),
        ("0.43.2", "v0.43.2", False),
        ("0.44.0", "v0.44.0", False),  # a later version of this package put it
        ("0.40.1", None, False),  # somebody's own
        ("0.39.0", "v0.40.1", False),  # somebody's own, put over ours
        ("0.40.1", "nonsense", False),
    ):
        binary = _installed(tmp_path, says, noted)
        assert basic_ipfs._is_our_older(binary) is older, (says, noted)


@pytest.mark.skipif(os.name == "nt", reason="the stand-in is a shell script")
def test_with_no_newer_one_to_be_had_the_old_one_is_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = _installed(tmp_path, "0.40.1", "v0.40.1")
    before = binary.read_bytes()
    tried = []

    def offline(dest: Path) -> None:
        tried.append(dest)
        raise basic_ipfs.IPFSBinaryNotFound("no connection")

    monkeypatch.setattr(basic_ipfs, "_user_binary_path", lambda: binary)
    monkeypatch.setattr(basic_ipfs, "_auto_download_kubo", offline)
    assert basic_ipfs._find_or_install_kubo() == binary
    assert tried == [binary] and binary.read_bytes() == before
