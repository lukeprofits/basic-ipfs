"""What a node announces: a provide strategy, and MFS as the list of it.

Kubo's default announces every block added. `provide_strategy="mfs"` makes it
announce only what is in MFS, and `mfs_add` / `mfs_remove` put things there.
Run the real one with:  IPFS_E2E=1 python -m pytest tests/test_announcing.py -v
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

import basic_ipfs


def test_the_strategy_is_set_only_when_asked_and_a_failure_is_an_error() -> None:
    seen: list[tuple[str, ...]] = []
    plain = basic_ipfs.IPFSManager()
    plain._run_cli = lambda *a, **k: seen.append(a)  # type: ignore[method-assign,assignment]
    plain._configure_provide_strategy()
    assert seen == []
    m = basic_ipfs.IPFSManager(provide_strategy="mfs")
    m._run_cli = lambda *a, **k: seen.append(a)  # type: ignore[method-assign,assignment]
    m._configure_provide_strategy()
    assert seen == [("config", "Provide.Strategy", "mfs")]

    def refuse(*a: Any, **k: Any) -> Any:
        raise subprocess.CalledProcessError(1, "ipfs", stderr="no")

    m._run_cli = refuse  # type: ignore[method-assign]
    with pytest.raises(basic_ipfs.IPFSError, match="announces"):
        m._configure_provide_strategy()


def test_mfs_add_and_remove_are_what_kubo_is_asked() -> None:
    m = basic_ipfs.IPFSManager()
    calls: list[tuple[str, Any]] = []
    m._post = lambda endpoint, **kw: calls.append((endpoint, kw["params"]))  # type: ignore[method-assign,assignment,func-returns-value]
    m.mfs_add("bafyx", "/shown/bafyx")
    m.mfs_remove("/shown/bafyx")
    assert calls == [
        ("files/mkdir", {"arg": "/shown", "parents": "true"}),
        ("files/cp", [("arg", "/ipfs/bafyx"), ("arg", "/shown/bafyx")]),
        ("files/rm", {"arg": "/shown/bafyx", "recursive": "true"}),
    ]


def test_what_is_in_mfs_is_listed_by_name() -> None:
    m = basic_ipfs.IPFSManager()
    answer: Any = {"Entries": [{"Name": "a", "Hash": "bafya"}]}

    class Reply:
        def json(self) -> Any:
            return answer

    m._post = lambda *a, **k: Reply()  # type: ignore[method-assign,assignment]
    assert m.mfs_list("/shown") == {"a": "bafya"}
    answer = {"Entries": None}
    assert m.mfs_list("/shown") == {}

    def missing(*a: Any, **k: Any) -> Any:
        raise basic_ipfs.IPFSOperationError("file does not exist")

    m._post = missing  # type: ignore[method-assign]
    assert m.mfs_list("/never") == {}


@pytest.mark.skipif(not os.environ.get("IPFS_E2E"), reason="set IPFS_E2E=1")
def test_only_what_is_in_mfs_is_scheduled_for_the_dht(tmp_path: Path) -> None:
    m = basic_ipfs.IPFSManager(
        port=5629,
        repo=tmp_path / "ipfs",
        gateway_port=8629,
        swarm_port=4629,
        provide_strategy="mfs",
    )

    try:
        m.start()
        assert m._run_cli("config", "Provide.Strategy").stdout.strip() == "mfs"
        hidden = m.add(os.urandom(3_000_000), provide=False)
        shown = m.add(os.urandom(3_000_000))
        m.mfs_add(shown, f"/shown/{shown}")
        m.mfs_add(shown, f"/shown/{shown}")  # twice is fine
        listed = m._post("files/ls", params={"arg": "/shown"}).json()
        assert [e["Name"] for e in listed["Entries"]] == [shown]
        assert hidden not in str(listed)
        m.mfs_remove(f"/shown/{shown}")
        m.mfs_remove(f"/shown/{shown}")  # gone already is fine
        assert not m._post("files/ls", params={"arg": "/shown"}).json().get("Entries")
        # a second manager that would announce otherwise does not attach
        other = basic_ipfs.IPFSManager(port=5629, repo=tmp_path / "ipfs", provide_strategy="all")
        with pytest.raises(basic_ipfs.IPFSError, match="announces by 'mfs'"):
            other.start()
        assert m.is_daemon_up()  # and the running one is left as it was
    finally:
        m.stop()


@pytest.mark.skipif(not os.environ.get("IPFS_E2E"), reason="set IPFS_E2E=1")
def test_by_roots_a_pin_is_one_record_and_what_is_only_listed_is_none(tmp_path: Path) -> None:
    """`mfs` announces every block, and the folders too: a list of all there is."""
    m = basic_ipfs.IPFSManager(
        port=5629, repo=tmp_path / "ipfs", gateway_port=8629, swarm_port=4629,
        provide_strategy="roots", in_place=True, settings={"Bootstrap": []},
    )

    def scheduled() -> int:
        return int(m.provide_stat()["Sweep"]["schedule"]["keys"])

    try:
        m.start()
        before = scheduled()
        quiet = m.add(os.urandom(3_000_000), provide=False, pin=False)
        m.mfs_add(quiet, f"/quiet/{quiet}")
        file = tmp_path / "a file"
        file.write_bytes(os.urandom(3_000_000))
        in_place = m.add(file, provide=False, pin=False, in_place=True)
        m.mfs_add(in_place, f"/quiet/{in_place}")
        assert scheduled() == before
        assert m.mfs_has(f"/quiet/{quiet}") and not m.mfs_has("/quiet/other")
        m.repo_gc()  # listed, so kept, though pinned by nothing
        for kept in (quiet, in_place):
            assert not m.pin_check(kept)
            assert len(m.cat(kept, local_only=True) or b"") == 3_000_000
        m.add(os.urandom(3_000_000), provide=False)
        assert scheduled() == before + 1
    finally:
        m.stop()


class _Lines:
    """A streamed reply from Kubo: newline-delimited JSON."""

    def __init__(self, lines: list[bytes], fail_after: int | None = None) -> None:
        self.lines, self.fail_after, self.closed = lines, fail_after, False

    def iter_lines(self) -> Any:
        import requests

        for n, line in enumerate(self.lines):
            if self.fail_after is not None and n == self.fail_after:
                raise requests.ConnectionError("read timed out")
            yield line

    def close(self) -> None:
        self.closed = True


def _provider(*peers: str) -> bytes:
    import json

    return json.dumps({"Type": 4, "Responses": [{"ID": p, "Addrs": []} for p in peers]}).encode()


def test_who_has_reads_providers_alone_and_stops_at_the_limit() -> None:
    m = basic_ipfs.IPFSManager()
    asked: list[tuple[str, Any]] = []
    reply = _Lines(
        [
            b'{"Type": 0, "ID": "12D3query", "Responses": null}',  # a query step
            b"",
            b"not json",
            _provider("12D3a"),
            _provider("12D3a", "12D3b"),  # the same one again
            _provider("12D3c"),
            _provider("12D3d"),
        ]
    )

    def post(endpoint: str, **kw: Any) -> Any:
        asked.append((endpoint, kw["params"]))
        return reply

    m._post = post  # type: ignore[method-assign,assignment]
    assert m.who_has("bafyx", limit=3) == ["12D3a", "12D3b", "12D3c"]
    assert asked == [
        (
            "routing/findprovs",
            {"arg": "bafyx", "num-providers": "3", "timeout": "60s"},
        )
    ]
    assert reply.closed
    # a lookup cut short answers with what it had
    m._post = lambda endpoint, **kw: _Lines(  # type: ignore[method-assign,assignment]
        [_provider("12D3a"), _provider("12D3b")], fail_after=1
    )
    assert m.who_has("bafyx") == ["12D3a"]


def test_a_running_daemon_that_announces_otherwise_is_refused() -> None:
    m = basic_ipfs.IPFSManager(provide_strategy="mfs")

    class Reply:
        def __init__(self, value: Any) -> None:
            self.value = value

        def json(self) -> Any:
            return {"Key": "Provide.Strategy", "Value": self.value}

    for running, ok in (("mfs", True), ("all", False), (None, False), ("", False)):
        m._post = lambda endpoint, r=running, **kw: Reply(r)  # type: ignore[method-assign,assignment,misc]
        if ok:
            m._check_provide_strategy()
        else:
            with pytest.raises(basic_ipfs.IPFSError, match="announces by"):
                m._check_provide_strategy()

    def unreadable(endpoint: str, **kw: Any) -> Any:
        raise basic_ipfs.IPFSOperationError("no such key")

    m._post = unreadable  # type: ignore[method-assign]
    with pytest.raises(basic_ipfs.IPFSError, match="could not read"):
        m._check_provide_strategy()
    # a manager that asked for nothing checks nothing
    plain = basic_ipfs.IPFSManager()
    plain._post = unreadable  # type: ignore[method-assign]
    plain._check_provide_strategy()


def test_provide_stat_is_the_daemons_own_report() -> None:
    m = basic_ipfs.IPFSManager()
    report = {"Sweep": {"connectivity": {"status": "online"}, "schedule": {"keys": 3}}}

    class Reply:
        def json(self) -> Any:
            return report

    asked: list[str] = []

    def post(endpoint: str, **kw: Any) -> Any:
        asked.append(endpoint)
        return Reply()

    m._post = post  # type: ignore[method-assign,assignment]
    assert m.provide_stat() == report
    assert asked == ["provide/stat"]
