"""A Kubo of the caller's own, and settings that hold or stop the start.

Run the real ones with:  IPFS_E2E=1 python -m pytest tests/test_own_kubo.py -v
"""

from __future__ import annotations

import os
import shutil
import subprocess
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
