"""
Tests for the auto-download path.

Most tests mock `requests` so we never hit the public network. We exercise:
  - SHA-512 verification (success, mismatch, missing)
  - Atomic install (no half-written binary on failure)
  - Disk-space preflight
  - Refusal of Kubo versions with no baked-in checksum (fail-closed)

The "live" tests at the bottom send REAL requests through the real
`_download_session()` against a local loopback HTTP server — the mocked
tests can't catch a session/adapter that is broken at the wire level
(that exact escape shipped in 1.0.0).
"""

from __future__ import annotations

import hashlib
import http.server
import io
import socketserver
import subprocess
import tarfile
import threading
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

import pytest
import requests

import basic_ipfs
from basic_ipfs import IPFSBinaryNotFound


def _make_tarball(binary_payload: bytes = b"#!/bin/sh\necho fake ipfs\n") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name="kubo/ipfs")
        info.size = len(binary_payload)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(binary_payload))
    return buf.getvalue()


class _FakeResponse:
    def __init__(
        self,
        content: bytes,
        status: int = 200,
        text: str | None = None,
        url: str = "https://dist.ipfs.tech/fake",
    ):
        self._content = content
        self.status_code = status
        self.text = text if text is not None else ""
        self.headers = {"Content-Length": str(len(content))}
        self.url = url

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code}")

    def iter_content(self, chunk_size=1):
        for i in range(0, len(self._content), chunk_size):
            yield self._content[i:i + chunk_size]


@pytest.fixture
def temp_install(tmp_path, monkeypatch):
    """Redirect _binary_path() to a writable temp dir."""
    bin_dir = tmp_path / "bin" / "linux-amd64"
    monkeypatch.setattr(basic_ipfs, "_binary_path", lambda: bin_dir / "ipfs")
    monkeypatch.setattr(basic_ipfs, "_platform_key", lambda: "linux-amd64")
    # Make disk-space check unconditionally pass.
    monkeypatch.setattr(basic_ipfs, "_check_disk_space", lambda _p: None)
    return bin_dir / "ipfs"


def _patch_session(monkeypatch, archive_bytes: bytes, sha_text: str | None = None):
    """Patch _download_session so the GET on the archive returns archive_bytes,
    and the GET on the .sha512 (if requested) returns sha_text.
    """

    class _FakeSession:
        def __init__(self):
            self.closed = False

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self.close()

        def get(self, url, *_a, **_kw):
            if url.endswith(".sha512"):
                if sha_text is None:
                    raise requests.RequestException("sha512 not available")
                return _FakeResponse(b"", text=sha_text)
            return _FakeResponse(archive_bytes)

        def close(self):
            self.closed = True

        def mount(self, *_a, **_kw):
            pass

    monkeypatch.setattr(basic_ipfs, "_download_session", lambda: _FakeSession())


def test_install_uses_baked_in_checksum(temp_install, monkeypatch):
    archive = _make_tarball()
    correct_sha = hashlib.sha512(archive).hexdigest()
    monkeypatch.setattr(
        basic_ipfs.kubo_checksums, "known_checksum",
        lambda v, p: correct_sha,
    )
    _patch_session(monkeypatch, archive)

    basic_ipfs._auto_download_kubo(temp_install)
    assert temp_install.exists()
    assert temp_install.read_bytes().startswith(b"#!/bin/sh")
    # Provenance dropped alongside.
    assert (temp_install.parent / ".provenance.json").exists()


def test_install_refuses_without_baked_hash(temp_install, monkeypatch):
    """No baked-in SHA-512 = hard failure. We refuse to fetch the digest from
    the same origin as the archive (an attacker controlling dist.ipfs.tech
    could swap both files together)."""
    archive = _make_tarball()
    monkeypatch.setattr(
        basic_ipfs.kubo_checksums, "known_checksum", lambda v, p: None,
    )
    _patch_session(monkeypatch, archive)

    with pytest.raises(IPFSBinaryNotFound) as excinfo:
        basic_ipfs._auto_download_kubo(temp_install)
    assert "kubo_checksums.py" in str(excinfo.value)
    assert not temp_install.exists()


def test_install_rejects_sha512_mismatch(temp_install, monkeypatch):
    archive = _make_tarball()
    wrong_sha = "0" * 128
    monkeypatch.setattr(
        basic_ipfs.kubo_checksums, "known_checksum", lambda v, p: wrong_sha,
    )
    _patch_session(monkeypatch, archive)

    with pytest.raises(IPFSBinaryNotFound) as excinfo:
        basic_ipfs._auto_download_kubo(temp_install)
    assert "sha-512 mismatch" in str(excinfo.value).lower()
    # Critical: nothing was written to dest after a verification failure.
    assert not temp_install.exists()


def test_install_atomic_no_partial_left_behind(temp_install, monkeypatch):
    """If extraction itself fails, the .partial path is gone or doesn't pollute dest."""
    archive = _make_tarball()
    correct_sha = hashlib.sha512(archive).hexdigest()
    monkeypatch.setattr(
        basic_ipfs.kubo_checksums, "known_checksum", lambda v, p: correct_sha,
    )
    _patch_session(monkeypatch, archive)

    # Simulate extraction failure by patching _extract_binary to raise.
    def boom(*_a, **_kw):
        raise OSError("simulated extract failure")
    monkeypatch.setattr(basic_ipfs, "_extract_binary", boom)

    with pytest.raises(OSError):
        basic_ipfs._auto_download_kubo(temp_install)
    assert not temp_install.exists()
    # Streamed archive must be cleaned up even on extraction failure.
    assert not (temp_install.parent / (temp_install.name + ".archive.partial")).exists()
    assert not (temp_install.parent / (temp_install.name + ".partial")).exists()


def test_download_aborts_when_response_exceeds_cap(tmp_path, monkeypatch):
    """A hostile origin that streams past _MAX_DOWNLOAD_BYTES must be cut off
    before exhausting disk."""
    monkeypatch.setattr(basic_ipfs, "_MAX_DOWNLOAD_BYTES", 1024)

    huge_chunks = [b"x" * 256 for _ in range(20)]  # 5120 bytes — well over cap

    class _BigSession:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def get(self, url, *_a, **_kw):
            return _BigResponse(url)

        def close(self):
            pass

        def mount(self, *_a, **_kw):
            pass

    class _BigResponse:
        def __init__(self, url):
            self.url = url
            self.status_code = 200
            self.headers = {"Content-Length": "999999"}

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def raise_for_status(self):
            pass

        def iter_content(self, chunk_size=1):
            yield from huge_chunks

    monkeypatch.setattr(basic_ipfs, "_download_session", lambda: _BigSession())
    dest = tmp_path / "archive.bin"
    with pytest.raises(IPFSBinaryNotFound) as excinfo:
        basic_ipfs._download("https://dist.ipfs.tech/fake", dest)
    assert "more than" in str(excinfo.value).lower()


def test_download_returns_sha512_hex(tmp_path, monkeypatch):
    payload = b"hello world"
    monkeypatch.setattr(
        basic_ipfs, "_download_session",
        lambda: _patch_session_factory(payload),
    )
    dest = tmp_path / "out.bin"
    digest = basic_ipfs._download("https://dist.ipfs.tech/fake", dest)
    assert digest == hashlib.sha512(payload).hexdigest()
    assert dest.read_bytes() == payload


def _patch_session_factory(payload: bytes):
    class _S:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def get(self, url, *_a, **_kw):
            return _FakeResponse(payload, url=url)

        def close(self):
            pass

        def mount(self, *_a, **_kw):
            pass

    return _S()




def test_disk_space_check_blocks_install(temp_install, monkeypatch):
    """End-to-end: low disk space stops the install before download."""
    monkeypatch.setattr(
        basic_ipfs, "_check_disk_space",
        mock.Mock(side_effect=IPFSBinaryNotFound("disk full")),
    )
    # Even if the network would succeed, the preflight blocks.
    archive = _make_tarball()
    _patch_session(monkeypatch, archive)
    with pytest.raises(IPFSBinaryNotFound) as excinfo:
        basic_ipfs._auto_download_kubo(temp_install)
    assert "disk full" in str(excinfo.value)


def test_provenance_records_baked(temp_install, monkeypatch):
    archive = _make_tarball()
    correct_sha = hashlib.sha512(archive).hexdigest()

    monkeypatch.setattr(
        basic_ipfs.kubo_checksums, "known_checksum", lambda v, p: correct_sha,
    )
    _patch_session(monkeypatch, archive)
    basic_ipfs._auto_download_kubo(temp_install)
    import json
    prov = json.loads((temp_install.parent / ".provenance.json").read_text())
    assert prov["verification"] == "baked-in"
    assert prov["sha512"] == correct_sha


def test_download_session_has_retry_adapter():
    """Sanity check: the session is configured with retries."""
    session = basic_ipfs._download_session()
    adapter = session.get_adapter("https://dist.ipfs.tech")
    # urllib3 Retry config should be present.
    assert adapter.max_retries.total >= 1
    session.close()


@pytest.mark.parametrize("bad", [
    "v0.40.1/../../evil",
    "v0.40.1\nfoo",
    "0.40.1",       # missing leading 'v'
    "v0.40",        # only major.minor
    "v0.40.1 ",     # trailing whitespace
    "",
])
def test_archive_info_rejects_malformed_version(bad, monkeypatch):
    monkeypatch.setattr(basic_ipfs, "KUBO_VERSION", bad)
    with pytest.raises(IPFSBinaryNotFound) as excinfo:
        basic_ipfs._archive_info()
    assert "kubo_version" in str(excinfo.value).lower()


@pytest.mark.parametrize("good", ["v0.40.1", "v1.2.3", "v0.41.0-rc1"])
def test_archive_info_accepts_well_formed_version(good, monkeypatch):
    monkeypatch.setattr(basic_ipfs, "KUBO_VERSION", good)
    url, ext = basic_ipfs._archive_info()
    assert good in url
    assert ext in ("tar.gz", "zip")


def test_find_or_install_prefers_user_install(tmp_path, monkeypatch):
    """A binary in user_data_dir wins over a bundled one and over PATH."""
    user = tmp_path / "user_install" / "ipfs"
    user.parent.mkdir(parents=True)
    user.write_text("#!/bin/sh\necho user\n")
    user.chmod(0o755)

    bundled = tmp_path / "bundled" / "ipfs"
    bundled.parent.mkdir(parents=True)
    bundled.write_text("#!/bin/sh\necho bundled\n")
    bundled.chmod(0o755)

    monkeypatch.setattr(basic_ipfs, "_user_binary_path", lambda: user)
    monkeypatch.setattr(basic_ipfs, "_bundled_binary_path", lambda: bundled)

    resolved = basic_ipfs._find_or_install_kubo()
    assert resolved == user


def test_find_or_install_falls_back_to_bundled(tmp_path, monkeypatch):
    """When no user install exists, a pre-placed bundled binary still works
    (PyInstaller / Briefcase / air-gapped deploys)."""
    user = tmp_path / "user_install" / "ipfs"  # does not exist
    bundled = tmp_path / "bundled" / "ipfs"
    bundled.parent.mkdir(parents=True)
    bundled.write_text("#!/bin/sh\necho bundled\n")
    bundled.chmod(0o755)

    monkeypatch.setattr(basic_ipfs, "_user_binary_path", lambda: user)
    monkeypatch.setattr(basic_ipfs, "_bundled_binary_path", lambda: bundled)

    resolved = basic_ipfs._find_or_install_kubo()
    assert resolved == bundled


def test_find_or_install_downloads_into_user_dir(tmp_path, monkeypatch):
    """When nothing pre-existing is available, the auto-downloader writes to
    the per-user path — never into the bundled (site-packages) location."""
    user = tmp_path / "user_install" / "ipfs"
    bundled = tmp_path / "bundled" / "ipfs"  # does not exist

    monkeypatch.setattr(basic_ipfs, "_user_binary_path", lambda: user)
    monkeypatch.setattr(basic_ipfs, "_bundled_binary_path", lambda: bundled)
    monkeypatch.setattr(basic_ipfs.shutil, "which", lambda _: None)

    captured: dict = {}

    def fake_download(dest):
        captured["dest"] = dest
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text("ok")
        dest.chmod(0o755)

    monkeypatch.setattr(basic_ipfs, "_auto_download_kubo", fake_download)

    resolved = basic_ipfs._find_or_install_kubo()
    assert resolved == user
    assert captured["dest"] == user
    assert not bundled.exists()


def test_find_or_install_unsupported_platform_uses_manual_binary(tmp_path, monkeypatch):
    """On a platform Kubo doesn't publish for, the error message promises a
    manual-placement path — _find_or_install_kubo must actually honour it
    instead of raising from _platform_key() before ever looking."""
    monkeypatch.setattr(basic_ipfs.platform, "system", lambda: "Plan9")
    monkeypatch.setattr(basic_ipfs.platform, "machine", lambda: "weirdarch")
    monkeypatch.setattr(basic_ipfs, "user_data_dir", lambda app: str(tmp_path))
    # _binary_name() is "ipfs.exe" on a Windows host, "ipfs" elsewhere —
    # the fallback looks for the host's name, so the test must too.
    manual = tmp_path / "bin" / "plan9-weirdarch" / basic_ipfs._binary_name()
    manual.parent.mkdir(parents=True)
    manual.write_text("#!/bin/sh\necho manual\n")

    assert basic_ipfs._find_or_install_kubo() == manual


def test_find_or_install_musl_manual_binary(tmp_path, monkeypatch):
    """Same promise for Alpine/musl: the error message names
    bin/linux-<machine>/ipfs — a binary placed there must be used."""
    monkeypatch.setattr(basic_ipfs.platform, "system", lambda: "Linux")
    monkeypatch.setattr(basic_ipfs.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(basic_ipfs, "_is_musl", lambda: True)
    monkeypatch.setattr(basic_ipfs, "user_data_dir", lambda app: str(tmp_path))
    manual = tmp_path / "bin" / "linux-x86_64" / basic_ipfs._binary_name()
    manual.parent.mkdir(parents=True)
    manual.write_text("#!/bin/sh\necho musl\n")

    assert basic_ipfs._find_or_install_kubo() == manual


def test_find_or_install_unsupported_platform_falls_back_to_path(tmp_path, monkeypatch):
    monkeypatch.setattr(basic_ipfs.platform, "system", lambda: "Plan9")
    monkeypatch.setattr(basic_ipfs.platform, "machine", lambda: "weirdarch")
    monkeypatch.setattr(basic_ipfs, "user_data_dir", lambda app: str(tmp_path))
    monkeypatch.setattr(basic_ipfs.shutil, "which", lambda _: "/opt/kubo/ipfs")

    assert basic_ipfs._find_or_install_kubo() == Path("/opt/kubo/ipfs")


def test_find_or_install_unsupported_platform_raises_without_escape(tmp_path, monkeypatch):
    """No manual binary, nothing on PATH — the original helpful error
    (with the manual path in it) must still surface."""
    monkeypatch.setattr(basic_ipfs.platform, "system", lambda: "Plan9")
    monkeypatch.setattr(basic_ipfs.platform, "machine", lambda: "weirdarch")
    monkeypatch.setattr(basic_ipfs, "user_data_dir", lambda app: str(tmp_path))
    monkeypatch.setattr(basic_ipfs.shutil, "which", lambda _: None)

    with pytest.raises(IPFSBinaryNotFound) as excinfo:
        basic_ipfs._find_or_install_kubo()
    assert "plan9/weirdarch" in str(excinfo.value).lower()


def test_download_rejects_offsite_redirect(temp_install, monkeypatch):
    """Even with TLS valid, a 30x to a non-pinned host must fail."""
    archive = _make_tarball()
    correct_sha = hashlib.sha512(archive).hexdigest()
    monkeypatch.setattr(
        basic_ipfs.kubo_checksums, "known_checksum", lambda v, p: correct_sha,
    )

    class _RedirectSession:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def get(self, url, *_a, **_kw):
            return _FakeResponse(archive, url="https://attacker.example/kubo")

        def close(self):
            pass

        def mount(self, *_a, **_kw):
            pass

    monkeypatch.setattr(basic_ipfs, "_download_session", lambda: _RedirectSession())

    with pytest.raises(IPFSBinaryNotFound) as excinfo:
        basic_ipfs._auto_download_kubo(temp_install)
    assert "attacker.example" in str(excinfo.value)
    assert not temp_install.exists()


# ---------------------------------------------------------------------------
# Live tests — real _download_session() against a local loopback HTTP server.
#
# These exist because every mocked test above bypasses the session/adapter
# entirely: 1.0.0 shipped with _PinnedRedirectAdapter passing an
# `allow_redirects` kwarg that HTTPAdapter.send() rejects, so EVERY real
# download crashed with TypeError while the whole suite stayed green.
# ---------------------------------------------------------------------------

_DIRECT_BODY = b"direct-payload"
_FINAL_BODY = _make_tarball()


class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        routes = {
            "/direct": ("body", _DIRECT_BODY),
            "/chain": ("redirect", "/hop"),
            "/hop": ("redirect", "/final"),
            "/final": ("body", _FINAL_BODY),
            "/offsite": ("redirect", "http://attacker.example/x"),
        }
        kind, value = routes.get(self.path, ("missing", None))
        if kind == "redirect":
            self.send_response(302)
            self.send_header("Location", value)
            self.end_headers()
        elif kind == "body":
            self.send_response(200)
            self.send_header("Content-Length", str(len(value)))
            self.end_headers()
            self.wfile.write(value)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):  # keep pytest output clean
        pass


@contextmanager
def _live_server():
    srv = socketserver.TCPServer(("127.0.0.1", 0), _RedirectHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


@pytest.fixture
def allow_loopback_host(monkeypatch):
    monkeypatch.setattr(basic_ipfs, "_ALLOWED_DOWNLOAD_HOSTS", ("127.0.0.1",))


def test_download_session_live_direct_get(allow_loopback_host):
    """Regression for 1.0.0: a plain GET through the real session must not
    blow up inside the adapter (TypeError on the allow_redirects kwarg)."""
    with _live_server() as base:
        with basic_ipfs._download_session() as session:
            with session.get(f"{base}/direct", stream=True, timeout=10) as r:
                assert r.status_code == 200
                assert b"".join(r.iter_content(chunk_size=4)) == _DIRECT_BODY


def test_download_session_live_follows_pinned_redirects(allow_loopback_host):
    with _live_server() as base:
        with basic_ipfs._download_session() as session:
            with session.get(f"{base}/chain", stream=True, timeout=10) as r:
                assert r.status_code == 200
                assert b"".join(r.iter_content(chunk_size=1 << 16)) == _FINAL_BODY


def test_download_session_live_rejects_offsite_redirect(allow_loopback_host):
    with _live_server() as base:
        with basic_ipfs._download_session() as session:
            with pytest.raises(IPFSBinaryNotFound) as excinfo:
                session.get(f"{base}/offsite", stream=True, timeout=10)
    assert "attacker.example" in str(excinfo.value)


def test_download_live_full_flow(allow_loopback_host, tmp_path):
    """_download() end-to-end over the wire: real session, redirect chain,
    per-hop origin check, streaming to disk, digest computation."""
    dest = tmp_path / "archive.partial"
    with _live_server() as base:
        digest = basic_ipfs._download(f"{base}/chain", dest, timeout=10)
    assert digest == hashlib.sha512(_FINAL_BODY).hexdigest()
    assert dest.read_bytes() == _FINAL_BODY


def test_check_redirect_origin_allows_https():
    basic_ipfs._check_redirect_origin("https://dist.ipfs.tech/kubo/x.tar.gz")


def test_check_redirect_origin_rejects_plain_http():
    with pytest.raises(IPFSBinaryNotFound) as excinfo:
        basic_ipfs._check_redirect_origin("http://dist.ipfs.tech/kubo/x.tar.gz")
    assert "https" in str(excinfo.value).lower()


def test_check_redirect_origin_allows_loopback_http(monkeypatch):
    monkeypatch.setattr(basic_ipfs, "_ALLOWED_DOWNLOAD_HOSTS", ("127.0.0.1",))
    basic_ipfs._check_redirect_origin("http://127.0.0.1:8000/kubo.tar.gz")


def test_a_host_that_cannot_be_reached_is_said_plainly(tmp_path, monkeypatch):
    import requests

    def unreachable(url, dest, *a, **k):
        raise requests.ConnectTimeout("timed out")

    monkeypatch.setattr(basic_ipfs, "_download", unreachable)
    monkeypatch.setattr(basic_ipfs, "_check_disk_space", lambda dest: None)
    dest = tmp_path / "bin" / "ipfs"
    with pytest.raises(basic_ipfs.IPFSBinaryNotFound, match="could not download Kubo") as e:
        basic_ipfs._auto_download_kubo(dest)
    assert str(dest) in str(e.value)
    assert not list((tmp_path / "bin").glob("*partial*"))
    assert basic_ipfs._DOWNLOAD_TIMEOUT == (10, 120)


def test_archive_urls_put_dist_first_then_each_mirror():
    urls = basic_ipfs._archive_urls()
    assert urls[0].startswith("https://dist.ipfs.tech/kubo/")
    name = urls[0].rsplit("/", 1)[1]
    assert urls[1] == (
        f"https://github.com/ipfs/kubo/releases/download/"
        f"{basic_ipfs.KUBO_VERSION}/{name}"
    )
    for url in urls:
        basic_ipfs._check_redirect_origin(url)  # every one is allowed


def test_a_mirror_is_used_when_dist_does_not_answer(allow_loopback_host, monkeypatch, tmp_path):
    """dist.ipfs.tech down: the archive comes from the next source, and is
    still checked against the baked-in SHA-512, not anything served."""
    with _live_server() as base:
        dead = "http://127.0.0.1:9/kubo"  # discard port: nothing answers
        monkeypatch.setattr(basic_ipfs, "KUBO_DIST_BASE", dead)
        monkeypatch.setattr(basic_ipfs, "KUBO_MIRRORS", (base,))
        monkeypatch.setattr(
            basic_ipfs, "_archive_info", lambda: (f"{dead}/chain", "tar.gz")
        )
        urls = basic_ipfs._archive_urls()
        assert urls == [f"{dead}/chain", f"{base}/chain"]
        with pytest.raises(IPFSBinaryNotFound, match="SHA-512 mismatch"):
            # the mirror answered; its bytes are not Kubo's, and are refused
            basic_ipfs._auto_download_kubo(tmp_path / "ipfs")
    assert not (tmp_path / "ipfs").exists()


def _says(monkeypatch, version):
    monkeypatch.setattr(
        basic_ipfs.subprocess, "run",
        lambda cmd, **_: subprocess.CompletedProcess(cmd, 0, stdout=version + "\n"),
    )


def test_pinned_passes_over_the_ipfs_on_path(tmp_path, monkeypatch):
    """An `ipfs` somebody installed years ago is not what a program that needs
    this one is to be run with."""
    monkeypatch.setattr(basic_ipfs, "_platform_key", lambda: "linux-amd64")
    monkeypatch.setattr(basic_ipfs, "user_data_dir", lambda app: str(tmp_path))
    monkeypatch.setattr(basic_ipfs, "_bundled_binary_path", lambda: tmp_path / "none")
    monkeypatch.setattr(basic_ipfs.shutil, "which", lambda _: "/usr/bin/ipfs")
    fetched = []
    monkeypatch.setattr(basic_ipfs, "_auto_download_kubo", fetched.append)
    _says(monkeypatch, basic_ipfs.KUBO_VERSION[1:])

    assert basic_ipfs._find_or_install_kubo() == Path("/usr/bin/ipfs")
    assert fetched == []
    found = basic_ipfs._find_or_install_kubo(pinned=True)
    assert fetched == [found]
    assert found != Path("/usr/bin/ipfs")


def test_pinned_refuses_an_older_one_where_none_can_be_fetched(tmp_path, monkeypatch):
    monkeypatch.setattr(basic_ipfs.platform, "system", lambda: "Plan9")
    monkeypatch.setattr(basic_ipfs.platform, "machine", lambda: "weirdarch")
    monkeypatch.setattr(basic_ipfs, "user_data_dir", lambda app: str(tmp_path))
    monkeypatch.setattr(basic_ipfs.shutil, "which", lambda _: "/opt/kubo/ipfs")
    for version, good in (("0.20.0", False), ("99.0.0", True), ("nonsense", True)):
        _says(monkeypatch, version)
        assert basic_ipfs._find_or_install_kubo() == Path("/opt/kubo/ipfs")
        if good:
            assert basic_ipfs._find_or_install_kubo(True) == Path("/opt/kubo/ipfs")
        else:
            with pytest.raises(IPFSBinaryNotFound, match="0.20.0"):
                basic_ipfs._find_or_install_kubo(True)
