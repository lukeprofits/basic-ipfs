"""
basic_ipfs — stupid-simple IPFS for Python.

Runs a real Kubo node under the hood. Auto-downloads the binary on first use.

Quick start:

    import basic_ipfs

    cid = basic_ipfs.add("photo.jpg")       # or bytes — adds AND pins
    cid = basic_ipfs.announce("photo.jpg")  # adds without pinning (may be GC'd)
    data = basic_ipfs.get(cid)              # → bytes
    basic_ipfs.get(cid, "copy.jpg")         # or write to disk

    basic_ipfs.pin(cid)                     # keep forever
    basic_ipfs.unpin(cid)                   # let GC reclaim

The daemon starts lazily on the first call and stops cleanly on process exit.
"""

from __future__ import annotations

import atexit
import base64
import datetime
import glob as _glob
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import logging
import os
import platform
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import threading
import time
import zipfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, TypedDict, overload
from urllib.parse import quote, urljoin, urlparse

import requests
from platformdirs import user_data_dir

from . import kubo_checksums

# Single source of truth: the version that pip resolved when installing this
# wheel. Avoids drift between pyproject.toml and a hardcoded literal — if
# __version__ ever lies about which fix is deployed, security advisories
# become very hard to reason about.
try:
    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as _pkg_version

    __version__ = _pkg_version("basic-ipfs")
except PackageNotFoundError:
    # Running from a source checkout that was never installed (e.g. tests
    # invoked with `pytest` against the working tree). Stay obviously fake.
    __version__ = "0+unknown"

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration — assign before the first API call if you want to override
# ---------------------------------------------------------------------------

APP_NAME = "basic_ipfs"

# Pinned Kubo version — downloaded automatically if not already present.
KUBO_VERSION = "v0.43.2"
KUBO_DIST_BASE = "https://dist.ipfs.tech/kubo"
#: Tried in turn when dist.ipfs.tech does not answer: the same archives, under
#: the same names, from Kubo's GitHub releases. The SHA-512 checked is the one
#: baked into this package, never one served beside the archive, so a second
#: source adds a way in without adding anyone to trust.
KUBO_MIRRORS = ("https://github.com/ipfs/kubo/releases/download",)

# Hostnames the download is permitted to redirect to. TLS still catches a
# MitM, but pinning the origin means a 30x to attacker.example also fails
# instead of relying on the SHA-512 check alone.
_ALLOWED_DOWNLOAD_HOSTS = (
    "dist.ipfs.tech",
    # GitHub releases, and the host its downloads redirect to
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
)

# Where the IPFS repo lives. None = platformdirs.user_data_dir(APP_NAME)
REPO_PATH: Path | None = None

# Local API the daemon listens on
API_HOST = "127.0.0.1"
API_PORT = 5001

# Local HTTP gateway address. Kubo defaults to 127.0.0.1:8080 — only
# override if you need to run a second basic_ipfs node on the same host.
GATEWAY_HOST = "127.0.0.1"
GATEWAY_PORT = 8080

# Optional override for ``Addresses.Swarm``. When ``None``, Kubo's defaults
# apply (listens on 0.0.0.0:4001 etc.). Set to a list of multiaddrs to pin
# the swarm listener — e.g. ``["/ip4/127.0.0.1/tcp/4001"]`` for
# loopback-only on a multi-tenant host. Applied before daemon launch.
SWARM_ADDRESSES: list[str] | None = None

# Repo size cap. Empty string = unlimited.
STORAGE_MAX = "50GB"

# Seconds to wait for the daemon to come up on startup
DAEMON_STARTUP_TIMEOUT = 60

# Free-space buffer required before auto-download (~115 MB archive + extracted).
_INSTALL_FREE_BYTES = 300 * 1024 * 1024

# How many CIDs to send per batch pin/unpin HTTP call. Kubo's URL is the limit;
# 500 × ~60-byte CIDs ≈ 30 KB — comfortable headroom under typical 8 KB+ limits.
_PIN_BATCH_SIZE = 500

# Kubo daemon log: kept inside the repo for easy bug reports.
_DAEMON_LOG_NAME = "basic_ipfs_daemon.log"
_DAEMON_LOG_MAX_BYTES = 5 * 1024 * 1024  # rotate when the previous log exceeds this

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class IPFSError(RuntimeError):
    """Base class for everything this package raises."""


class IPFSBinaryNotFound(IPFSError):
    """Kubo binary missing and auto-download failed."""


class IPFSDaemonTimeout(IPFSError):
    """Daemon did not become ready in time."""


class IPFSOperationError(IPFSError):
    """An IPFS API call returned an error.

    Attributes mirror Kubo's JSON error envelope so callers can branch on
    the structured fields instead of pattern-matching the message string.
    Any of them may be ``None`` if the response was not a well-formed Kubo
    error body (e.g. an HTML 502 from a reverse proxy).
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        kubo_code: int | None = None,
        kubo_type: str | None = None,
        kubo_message: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.kubo_code = kubo_code
        self.kubo_type = kubo_type
        self.kubo_message = kubo_message
        # Populated by pin/unpin batch fallbacks when a partial failure
        # leaves some CIDs processed and others not. Callers can branch on
        # ``isinstance(exc, IPFSOperationError) and exc.failed_cids`` to
        # decide what to retry.
        self.succeeded_cids: list[str] = []
        self.failed_cids: list[str] = []

    def is_not_pinned(self) -> bool:
        """True iff this error is Kubo's ``<cid> is not pinned`` response.

        Used to make pin-removal idempotent without swallowing real failures.
        Requires both a Kubo-shaped error body (``Type == "error"``) and the
        canonical ``not pinned`` substring — guards against accidentally
        treating an unrelated 500 as a successful no-op.
        """
        if self.kubo_type != "error":
            return False
        msg = (self.kubo_message or "").lower()
        return "not pinned" in msg


class IPFSPortInUse(IPFSError):
    """The configured API port is already bound by something other than our daemon."""


class IPFSRepoLocked(IPFSError):
    """The IPFS repo is locked by another running Kubo daemon."""


class IPFSRepoCorrupt(IPFSError):
    """The IPFS repo on disk failed a sanity check."""


# ---------------------------------------------------------------------------
# TypedDicts
# ---------------------------------------------------------------------------


class StatusDict(TypedDict):
    peer_id: str | None
    agent_version: str | None
    repo_size_bytes: int | None
    num_objects: int | None
    pinned_cids: int
    addresses: list[str]


# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------


def _base_dir() -> Path:
    """Package directory — respects PyInstaller one-file bundles."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent


def _is_musl() -> bool:
    """True on musl-libc Linux (e.g. Alpine). Kubo ships glibc only."""
    if sys.platform != "linux":
        return False
    return bool(_glob.glob("/lib/ld-musl-*")) or bool(_glob.glob("/lib64/ld-musl-*"))


_SUPPORTED_TRIPLES = (
    "linux-amd64", "linux-arm64", "linux-riscv64",
    "darwin-amd64", "darwin-arm64",
    "windows-amd64",
)


def _platform_key() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()

    if system == "linux":
        if _is_musl():
            manual = Path(user_data_dir(APP_NAME)) / "bin" / f"linux-{machine}" / "ipfs"
            raise IPFSBinaryNotFound(
                "Detected Alpine/musl Linux. Kubo publishes glibc binaries only.\n"
                "  - With `apk add gcompat` the glibc build *may* run, but it isn't officially supported.\n"
                "  - Otherwise, place a musl-compatible `ipfs` binary at:\n"
                f"      {manual}"
            )
        if machine in ("x86_64", "amd64"):
            return "linux-amd64"
        if machine in ("aarch64", "arm64"):
            return "linux-arm64"
        if machine in ("riscv64",):
            return "linux-riscv64"
        if machine in ("armv7l", "armv6l", "armhf", "arm"):
            raise IPFSBinaryNotFound(
                f"32-bit ARM ({machine}) is not supported by current Kubo releases. "
                "Run a 64-bit OS (aarch64) on Raspberry Pi 4/5 or similar."
            )
    if system == "darwin":
        if machine in ("arm64", "aarch64"):
            return "darwin-arm64"
        if machine in ("x86_64", "amd64"):
            return "darwin-amd64"
    if system == "windows":
        if machine in ("amd64", "x86_64"):
            return "windows-amd64"

    manual = Path(user_data_dir(APP_NAME)) / "bin" / f"{system}-{machine}" / _binary_name()
    raise IPFSBinaryNotFound(
        f"Unsupported platform: {system}/{machine}.\n"
        f"  Supported: {', '.join(_SUPPORTED_TRIPLES)}.\n"
        f"  To use an unsupported platform, place an ipfs binary manually at:\n"
        f"    {manual}"
    )


def _binary_name() -> str:
    return "ipfs.exe" if sys.platform == "win32" else "ipfs"


def _bundled_binary_path() -> Path:
    """Path inside the installed wheel — used for pre-placed binaries
    (PyInstaller / Briefcase / air-gapped deploys)."""
    return _base_dir() / "bin" / _platform_key() / _binary_name()


def _user_binary_path() -> Path:
    """Per-user install path. The auto-downloader writes here so we never
    mutate site-packages — site-packages is a trust boundary owned by the
    package manager, not by runtime code, and on a multi-user host any
    other user with write access there could swap the binary."""
    return Path(user_data_dir(APP_NAME)) / "bin" / _platform_key() / _binary_name()


def _binary_path() -> Path:
    """Back-compat alias. Returns the user-install path that the downloader
    writes to. Lookup order is implemented in _find_or_install_kubo()."""
    return _user_binary_path()


# ---------------------------------------------------------------------------
# Kubo auto-download
# ---------------------------------------------------------------------------


# Kubo version strings look like ``v0.40.1`` or ``v0.41.0-rc1``. We
# interpolate KUBO_VERSION into a download URL, so anything outside this
# shape (path traversal, query injection, accidental whitespace) is
# rejected before it can reach _download(). Defence in depth: the redirect
# host pin and the baked-in SHA-512 table also block the attack, but a
# regex gate makes the failure mode obvious and local.
_KUBO_VERSION_RE = re.compile(r"^v\d+\.\d+\.\d+(-rc\d+)?$")


def _archive_info() -> tuple[str, str]:
    if not _KUBO_VERSION_RE.match(KUBO_VERSION):
        raise IPFSBinaryNotFound(
            f"Refusing to download with malformed KUBO_VERSION {KUBO_VERSION!r}. "
            f"Expected something like 'v0.40.1' or 'v0.41.0-rc1'."
        )
    key = _platform_key()
    os_name, arch = key.split("-", 1)
    ext = "zip" if os_name == "windows" else "tar.gz"
    name = f"kubo_{KUBO_VERSION}_{os_name}-{arch}.{ext}"
    return f"{KUBO_DIST_BASE}/{KUBO_VERSION}/{name}", ext


def _archive_urls() -> list[str]:
    """Where the archive may be had, dist.ipfs.tech first, then each mirror."""
    primary, _ext = _archive_info()
    said = os.environ.get("BASIC_IPFS_KUBO_FROM")
    urls = [*([said] if said else []), primary]
    prefix = f"{KUBO_DIST_BASE}/"
    if primary.startswith(prefix):
        rest = primary[len(prefix):]
        urls += [f"{base}/{rest}" for base in KUBO_MIRRORS]
    return urls


#: However slowly it comes, a download is given up on after this long
_LONGEST_DOWNLOAD_S = 3600.0


def _on_path(name: str) -> str | None:
    """A system-installed ``name``. Not one in the current folder: Windows looks there
    before anywhere else, and that may be where downloads go."""
    found = shutil.which(name)
    if found is None or Path(found).resolve().parent == Path.cwd().resolve():
        return None
    return found


def _download_session() -> requests.Session:
    """A session with retry+backoff and host-pinned redirects."""
    try:
        from urllib3.util.retry import Retry
    except ImportError:  # very old urllib3
        from requests.packages.urllib3.util.retry import Retry  # type: ignore

    s = requests.Session()
    retry = Retry(
        total=3,
        # A host that does not answer is tried once more, not three times:
        # each try already walks every address it has, and dist.ipfs.tech
        # has six, so each try can take six connect timeouts.
        connect=1,
        backoff_factor=2,
        status_forcelist=(502, 503, 504, 520, 522, 524),
        allowed_methods=frozenset(["GET", "HEAD"]),
        raise_on_status=False,
    )
    adapter = _PinnedRedirectAdapter(max_retries=retry)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    return s


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _check_redirect_origin(final_url: str) -> None:
    parsed = urlparse(final_url)
    host = (parsed.hostname or "").lower()
    # Require HTTPS on every hop: a redirect to http:// would downgrade to
    # plaintext — the SHA-512 check is still fail-closed against bad bytes,
    # but the request headers would leak on the wire. Loopback is exempt:
    # it never crosses a wire a MitM can sit on, and it keeps local mirrors
    # (and the test suite) usable without a test-only knob.
    if parsed.scheme != "https" and not _is_loopback_host(host):
        raise IPFSBinaryNotFound(
            f"Refusing non-HTTPS download URL {final_url!r}. "
            f"Only https:// (or loopback) is allowed."
        )
    if host and host == (urlparse(os.environ.get('BASIC_IPFS_KUBO_FROM', "")).hostname or "").lower():
        return  # its owner said so, and the hash decides what is taken
    for allowed in _ALLOWED_DOWNLOAD_HOSTS:
        if host == allowed or host.endswith("." + allowed):
            return
    raise IPFSBinaryNotFound(
        f"Refusing to follow redirect to unexpected host {host!r}. "
        f"Allowed: {', '.join(_ALLOWED_DOWNLOAD_HOSTS)}."
    )


class _PinnedRedirectAdapter(requests.adapters.HTTPAdapter):
    """HTTP adapter that re-checks the host pin at every redirect hop.

    Plain ``allow_redirects=True`` only lets us inspect the *final* URL —
    a 30x chain through ``attacker.example`` (with valid TLS) would still
    leak the request headers and User-Agent before landing back on
    ``dist.ipfs.tech``. Override ``send`` to walk the chain manually,
    enforcing _check_redirect_origin on each hop's destination before
    we follow it. The hash check is still fail-closed against bad
    bytes, but this closes the request-side-channel gap.
    """

    def send(self, request, **kwargs):  # type: ignore[override]
        # No redirect-disabling flag is needed here: HTTPAdapter.send never
        # follows redirects itself (requests calls urllib3's urlopen with
        # redirect=False; following lives in Session.resolve_redirects), so
        # each hop naturally returns to this override. Because we consume
        # the whole chain and return the final response, the session-level
        # resolver then sees a non-redirect and never re-follows anything.
        resp = super().send(request, **kwargs)
        # Walk redirects up to a sane cap (matches requests' default of 30).
        seen = 0
        while resp.is_redirect and seen < 30:
            seen += 1
            next_url = resp.headers.get("Location", "")
            if not next_url:
                break
            # Resolve relative redirects against the previous URL.
            next_url = urljoin(resp.url, next_url)
            # Drop the body before the origin check so a rejected hop does
            # not leak the open connection.
            try:
                resp.close()
            except Exception:
                pass
            _check_redirect_origin(next_url)
            new_req = request.copy()
            new_req.url = next_url
            # 303 / 302 / 301 on POST → GET, but we only do GET here.
            resp = super().send(new_req, **kwargs)
        if resp.is_redirect:
            # Chain exhausted the hop cap, or a redirect arrived without a
            # Location header. Returning it would sail past
            # raise_for_status() (30x < 400) and surface later as a
            # confusing SHA mismatch — fail here with the real reason.
            try:
                resp.close()
            except Exception:
                pass
            raise IPFSBinaryNotFound(
                f"Refusing download: redirect chain from {request.url} did not "
                f"resolve after {seen} hops (or a redirect lacked a Location "
                f"header)."
            )
        return resp


#: Seconds to reach one address of the download host, and the longest the
#: download may stall between chunks. Not a limit on the whole: a slow line
#: still finishes. A host that cannot be reached at all is said so in about
#: two minutes (two tries over its six addresses), not after forty.
_DOWNLOAD_TIMEOUT = (10, 120)


def _download(
    url: str, dest: Path, timeout: float | tuple[float, float] = _DOWNLOAD_TIMEOUT
) -> str:
    """Stream ``url`` into ``dest``, returning the SHA-512 hex digest.

    The whole archive used to be buffered in memory, which let a hostile
    origin (or any 30x to a misconfigured mirror) waste up to a gigabyte
    of RAM before the SHA mismatch ever rejected it. Stream to disk
    instead, hash incrementally, and abort early if the byte count
    exceeds ``_MAX_DOWNLOAD_BYTES`` — the hash check is still
    fail-closed, this just bounds the resource cost of a bad response.
    """
    logger.info("Downloading %s", url)
    last_pct_logged = -1
    hasher = hashlib.sha512()
    received = 0
    dest.parent.mkdir(parents=True, exist_ok=True)
    began = time.monotonic()
    with _download_session() as session, session.get(url, stream=True, timeout=timeout) as r:
        _check_redirect_origin(r.url)
        r.raise_for_status()
        total = int(r.headers.get("Content-Length", 0))
        with open(dest, "wb") as fh:
            for chunk in r.iter_content(chunk_size=1 << 16):
                if not chunk:
                    continue
                if time.monotonic() - began > _LONGEST_DOWNLOAD_S:
                    raise requests.Timeout(
                        f"{url} was still coming after {_LONGEST_DOWNLOAD_S:.0f} s"
                    )
                received += len(chunk)
                if received > _MAX_DOWNLOAD_BYTES:
                    raise IPFSBinaryNotFound(
                        f"Refusing to download more than {_MAX_DOWNLOAD_BYTES} bytes "
                        f"from {url} — got {received} bytes and counting. "
                        f"Either the origin is misbehaving or KUBO_VERSION points at "
                        f"something unexpected."
                    )
                hasher.update(chunk)
                fh.write(chunk)
                if total:
                    pct = received * 100 // total
                    if pct >= last_pct_logged + 10:
                        logger.info("  %3d%%  (%d / %d bytes)", pct, received, total)
                        last_pct_logged = pct
            fh.flush()
            os.fsync(fh.fileno())
    return hasher.hexdigest().lower()


def _expected_sha512(archive_url: str) -> str:
    """Look up the SHA-512 we expect for this version+platform.

    Only the baked-in table is trusted. Fetching the companion ``.sha512``
    from the same origin is rejected: an attacker who controls
    ``dist.ipfs.tech`` can swap both files together. New Kubo versions must
    have their hash committed to ``kubo_checksums.py`` before they can be
    installed.
    """
    baked = kubo_checksums.known_checksum(KUBO_VERSION, _platform_key())
    if baked is not None:
        return baked.lower()
    raise IPFSBinaryNotFound(
        f"No baked-in SHA-512 for Kubo {KUBO_VERSION}/{_platform_key()}. "
        f"Refusing to fetch a digest from the same origin as the archive — "
        f"that defeats the verification. Add the hash to "
        f"basic_ipfs/kubo_checksums.py and reinstall, or pin "
        f"basic_ipfs.KUBO_VERSION to a version already in the table."
    )


# Hardening caps for archive extraction. Real Kubo binaries are ~115 MB
# inside a tarball with a single top-level ``kubo/`` directory, so anything
# materially larger or more deeply nested is suspicious — refuse rather
# than allocate.
_MAX_ARCHIVE_MEMBER_BYTES = 512 * 1024 * 1024  # 512 MB per entry
_MAX_ARCHIVE_PATH_DEPTH = 4

# Hard ceiling on the streamed download itself — independent of the per-member
# cap above, because streaming happens before extraction. A hostile origin (or
# a Content-Length that lies) cannot cost us more than this in disk + time.
# Twice the per-member cap leaves comfortable headroom for archive overhead
# while still bounding the worst case.
_MAX_DOWNLOAD_BYTES = 2 * _MAX_ARCHIVE_MEMBER_BYTES


# Default cap when ``get(cid)`` is asked to return bytes (no output_path).
# Without this, a 4 GB CID returned via `bytes` allocates 4 GB of process
# RSS — fine for a CLI tool, lethal for a long-running service. Callers
# who really want the entire payload in memory should write to disk and
# read back, or set ``MAX_GET_BYTES`` to ``None`` to opt out.
MAX_GET_BYTES: int | None = 256 * 1024 * 1024

# Default per-request timeout for ``get(cid)``. ``None`` would mean "wait
# forever," which means an unreachable CID hangs the calling thread until
# the process is killed — the worst possible failure mode for a library
# advertised for long-running services. 300 s is high enough that a slow
# but progressing fetch succeeds and low enough that a stuck swarm fetch
# fails with a useful exception. Callers who really want unbounded waits
# can pass ``timeout=None`` per call or override this global.
DEFAULT_GET_TIMEOUT: float | None = 300.0


def _safe_member_name(name: str) -> bool:
    # Defence in depth: extraction never honours the member's path (we always
    # write to a fixed `dest`), but reject obviously-hostile names anyway so
    # the helper matches its name and a future refactor that does honour the
    # path stays safe.
    if not name or name.startswith(("/", "\\")):
        return False
    p = Path(name)
    if p.is_absolute():
        return False
    parts = p.parts
    if not 0 < len(parts) <= _MAX_ARCHIVE_PATH_DEPTH:
        return False
    return all(part not in ("..",) for part in parts)


def _extract_binary(archive_path: Path, ext: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if ext == "tar.gz":
        with tarfile.open(str(archive_path), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile() or Path(member.name).name != "ipfs":
                    continue
                if not _safe_member_name(member.name):
                    raise IPFSBinaryNotFound(
                        f"Refusing archive member with unsafe path: {member.name!r}"
                    )
                if member.size > _MAX_ARCHIVE_MEMBER_BYTES:
                    raise IPFSBinaryNotFound(
                        f"Archive member {member.name!r} is {member.size} bytes — "
                        f"exceeds the {_MAX_ARCHIVE_MEMBER_BYTES}-byte cap."
                    )
                src = tf.extractfile(member)
                if src is not None:
                    with open(dest, "wb") as out:
                        shutil.copyfileobj(src, out, length=1 << 16)
                        out.flush()
                        os.fsync(out.fileno())
                break
    else:
        with zipfile.ZipFile(str(archive_path)) as zf:
            for info in zf.infolist():
                if Path(info.filename).name != "ipfs.exe":
                    continue
                if not _safe_member_name(info.filename):
                    raise IPFSBinaryNotFound(
                        f"Refusing archive member with unsafe path: {info.filename!r}"
                    )
                if info.file_size > _MAX_ARCHIVE_MEMBER_BYTES:
                    raise IPFSBinaryNotFound(
                        f"Archive member {info.filename!r} is {info.file_size} bytes — "
                        f"exceeds the {_MAX_ARCHIVE_MEMBER_BYTES}-byte cap."
                    )
                with zf.open(info.filename) as src, open(dest, "wb") as out:
                    shutil.copyfileobj(src, out, length=1 << 16)
                break

    if not dest.exists():
        raise IPFSBinaryNotFound(
            f"Could not find ipfs binary inside Kubo archive for {_platform_key()}"
        )
    # Owner-execute only — site-packages is typically owned by the install
    # user, and a multi-user host has its own kubo install.
    dest.chmod(dest.stat().st_mode | stat.S_IEXEC)


def _check_disk_space(dest: Path) -> None:
    target = dest.parent
    while not target.exists() and target != target.parent:
        target = target.parent
    try:
        free = shutil.disk_usage(target).free
    except OSError:
        return  # best-effort
    if free < _INSTALL_FREE_BYTES:
        raise IPFSBinaryNotFound(
            f"Not enough disk space to install Kubo: {free // (1024 * 1024)} MB free at "
            f"{target}, need at least {_INSTALL_FREE_BYTES // (1024 * 1024)} MB. "
            f"Free up space or set basic_ipfs.REPO_PATH to a different disk."
        )


def _write_provenance(binary_path: Path, url: str, sha512_hex: str) -> None:
    """Audit trail next to the binary: where it came from and how we verified it."""
    prov = binary_path.parent / ".provenance.json"
    data = {
        "version": KUBO_VERSION,
        "url": url,
        "sha512": sha512_hex,
        "verification": "baked-in",
        "installed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "platform": _platform_key(),
    }
    try:
        prov.write_text(json.dumps(data, indent=2))
    except OSError:
        pass  # non-fatal


def _is_our_older(binary: Path) -> bool:
    """Is this a Kubo that this package put here, older than the one it wants?

    One somebody placed here themselves is never replaced: it has no note of
    ours, or is not the version our note says. Nor is a newer one, which a
    program with a later version of this package installed.
    """
    try:
        noted = json.loads((binary.parent / ".provenance.json").read_text())["version"]
        if _version_key(noted) >= _version_key(KUBO_VERSION):
            return False
        said = subprocess.run(
            [str(binary), "version", "--number"],
            capture_output=True, text=True, timeout=30, check=True,
        ).stdout.strip()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return False
    return "v" + said == noted


def _version_key(version: str) -> tuple[int, int, int, bool]:
    if not isinstance(version, str) or not _KUBO_VERSION_RE.match(version):
        raise ValueError(f"not a Kubo version: {version!r}")
    numbers, _, candidate = version[1:].partition("-")
    major, minor, patch = (int(n) for n in numbers.split("."))
    return major, minor, patch, not candidate


def _sweep(folder: Path) -> None:
    """What a download that was killed left there more than a day ago."""
    for left in folder.glob("*.partial"):
        try:
            if time.time() - left.stat().st_mtime > 86400:
                left.unlink()
        except OSError:
            pass


def _auto_download_kubo(dest: Path) -> None:
    archive_url, ext = _archive_info()
    _check_disk_space(dest)
    expected = _expected_sha512(archive_url)

    dest.parent.mkdir(parents=True, exist_ok=True)
    _sweep(dest.parent)
    # names of its own: with one name for all, a second program fetching at the same
    # moment had its bytes unpacked under the first one's checked hash
    mine = secrets.token_hex(6)
    archive_tmp = dest.parent / f"{dest.name}.{mine}.archive.partial"
    partial = dest.parent / f"{dest.name}.{mine}.partial"

    try:
        tried = []
        for url in _archive_urls():
            try:
                actual = _download(url, archive_tmp)
                archive_url = url
                break
            except requests.RequestException as exc:
                tried.append(f"{url} ({type(exc).__name__})")
                logger.info("Kubo not had from %s: %s", url, exc)
                archive_tmp.unlink(missing_ok=True)
        else:
            raise IPFSBinaryNotFound(
                f"could not download Kubo {KUBO_VERSION} from "
                f"{'; nor '.join(tried)}: check the connection and try again, "
                f"put an ipfs binary at {dest} yourself, or set BASIC_IPFS_KUBO_FROM to "
                f"an https address that has {_archive_info()[0].rsplit('/', 1)[-1]} (SHA-512 "
                f"{expected})"
            )
        if not hmac.compare_digest(actual, expected):
            raise IPFSBinaryNotFound(
                f"SHA-512 mismatch for Kubo {KUBO_VERSION} ({_platform_key()}): "
                f"expected {expected}, got {actual}. Refusing to install an unverified binary."
            )
        # Extract to a sibling .partial path, then atomic rename. Prevents a
        # half-written binary on interrupted installs.
        _extract_binary(archive_tmp, ext, partial)
        os.replace(partial, dest)
    finally:
        # Always clean up the streamed archive; never leave a half-written
        # .partial executable around on a verification or extraction failure.
        archive_tmp.unlink(missing_ok=True)
        partial.unlink(missing_ok=True)

    _write_provenance(dest, archive_url, expected)
    logger.info("Kubo %s installed at %s (verified via baked-in SHA-512)",
                KUBO_VERSION, dest)


def install_binary(url: str, dest: str | os.PathLike[str], *, sha512: str) -> Path:
    """Have a Kubo of the caller's own at ``dest``: one that is there already is
    left as it is, and otherwise it is fetched from ``url``, the program itself
    and no archive. For ``IPFSManager(binary=...)``.

    It is put there only if it is the very bytes ``sha512`` names, so whoever
    hands the file out is not trusted for what is in it. Raises
    ``IPFSBinaryNotFound``, and leaves nothing behind, if it is not, or if it
    cannot be had.
    """
    place = Path(dest)
    if place.is_file():
        return place
    _check_disk_space(place)
    place.parent.mkdir(parents=True, exist_ok=True)
    partial = place.with_name(f".{place.name}.{secrets.token_hex(6)}.partial")
    try:
        try:
            actual = _download(url, partial)
        except (requests.RequestException, OSError) as exc:
            raise IPFSBinaryNotFound(f"{url} could not be had: {exc}") from exc
        if not hmac.compare_digest(actual, sha512.lower()):
            raise IPFSBinaryNotFound(
                f"what came from {url} is not what was expected (SHA-512 "
                f"{actual}). Refusing to install it."
            )
        partial.chmod(0o755)
        os.replace(partial, place)
    finally:
        partial.unlink(missing_ok=True)
    logger.info("Kubo installed at %s (verified)", place)
    return place


def _find_or_install_kubo(pinned: bool = False) -> Path:
    """The Kubo to run (see :func:`_look_for_kubo`); with ``pinned``, never one
    older than ``KUBO_VERSION``."""
    found = _look_for_kubo(pinned)
    if pinned:
        said = _version_of(found)
        if said is not None and said < _version_key(KUBO_VERSION):
            raise IPFSBinaryNotFound(
                f"the Kubo at {found} is {'.'.join(map(str, said[:3]))}, and "
                f"{KUBO_VERSION} or newer is needed: update it, or remove it"
            )
    return found


def _version_of(binary: Path) -> tuple[int, int, int, bool] | None:
    try:
        said = subprocess.run(
            [str(binary), "version", "--number"],
            capture_output=True, text=True, timeout=30, check=True,
        ).stdout.strip()
        return _version_key("v" + said.removeprefix("v"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None  # it is found out soon enough whether it runs


def _look_for_kubo(pinned: bool = False) -> Path:
    """user_data_dir bin → bundled bin (PyInstaller / pre-placed) → system PATH → auto-download.

    Resolution order matters: a binary the user explicitly dropped into
    user_data_dir wins so air-gapped or pre-vetted installs are honoured;
    a binary inside the wheel wins next so PyInstaller / Briefcase
    bundles still work; only then do we fall back to whatever ``ipfs``
    is on PATH or download a fresh copy. The downloader always writes
    to the user_data_dir path — never into site-packages.
    """
    try:
        user = _user_binary_path()
    except IPFSBinaryNotFound:
        # Unsupported platform (musl, 32-bit ARM, exotic OS/arch):
        # _platform_key() raises, which would make the lookup below
        # unreachable — including the two escape hatches the error message
        # itself promises. Honour them here: a manually placed binary at
        # the advertised user_data_dir path, then `ipfs` on PATH. Only
        # then re-raise; auto-download can never work on these platforms.
        system = platform.system().lower()
        machine = platform.machine().lower()
        manual = (
            Path(user_data_dir(APP_NAME)) / "bin"
            / f"{system}-{machine}" / _binary_name()
        )
        if manual.exists():
            try:
                manual.chmod(manual.stat().st_mode | stat.S_IEXEC)
            except OSError as exc:
                logger.warning("could not chmod %s: %s", manual, exc)
            return manual
        on_path = _on_path("ipfs")
        if on_path:
            logger.info("Using system-installed Kubo at %s", on_path)
            return Path(on_path)
        raise

    if user.exists():
        if _is_our_older(user):
            try:
                _auto_download_kubo(user)
            except (IPFSError, OSError, requests.RequestException) as exc:
                # it still works: tried again at the next start
                logger.warning("staying with the Kubo there is: %s", exc)
        try:
            user.chmod(user.stat().st_mode | stat.S_IEXEC)
        except OSError as exc:
            logger.warning("could not chmod %s: %s", user, exc)
        return user

    bundled = _bundled_binary_path()
    if bundled.exists():
        try:
            bundled.chmod(bundled.stat().st_mode | stat.S_IEXEC)
        except OSError as exc:
            logger.warning("could not chmod %s: %s", bundled, exc)
        return bundled

    on_path = None if pinned else _on_path("ipfs")
    if on_path:
        logger.info("Using system-installed Kubo at %s", on_path)
        return Path(on_path)

    logger.info("Kubo binary not found locally — downloading %s…", KUBO_VERSION)
    try:
        _auto_download_kubo(user)
    except IPFSBinaryNotFound:
        raise
    except (requests.RequestException, OSError) as exc:
        raise IPFSBinaryNotFound(
            f"Failed to auto-download Kubo {KUBO_VERSION} for {_platform_key()}: {exc}\n"
            f"  Check your internet connection (or HTTPS_PROXY / REQUESTS_CA_BUNDLE), "
            f"  or place the binary manually at:\n    {user}"
        ) from exc
    return user


# ---------------------------------------------------------------------------
# Repo path
# ---------------------------------------------------------------------------


def _get_repo_path() -> Path:
    if REPO_PATH is not None:
        return Path(REPO_PATH)
    return Path(user_data_dir(APP_NAME)) / "ipfs_repo"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _stream_protocol(name: str) -> str:
    """The libp2p protocol for a stream name: ``chat`` -> ``/x/chat``.

    Kubo requires the ``/x/`` prefix. Names are kept to a plain token so one
    cannot be mistaken for a path or smuggle a second argument.
    """
    if not name or not all(c.isalnum() or c in "-_." for c in name):
        raise IPFSOperationError(
            f"a stream name is letters, digits, '-', '_' and '.': {name!r}"
        )
    return f"/x/{name}"


def _topic_arg(topic: str) -> str:
    """A topic name as Kubo's RPC wants it: multibase base64url."""
    if not topic or not isinstance(topic, str):
        raise IPFSOperationError(f"not a topic name: {topic!r}")
    encoded = base64.urlsafe_b64encode(topic.encode("utf-8")).decode().rstrip("=")
    return "u" + encoded


def _from_multibase(text: str) -> bytes:
    if not isinstance(text, str) or not text.startswith("u"):
        raise ValueError("not multibase base64url")
    body = text[1:]
    return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))


def _in_place_refused(exc: IPFSOperationError) -> IPFSOperationError:
    return IPFSOperationError(
        "that file cannot be added in place: start the daemon with "
        "IPFSManager(in_place=True), and keep the file (or a link to its "
        f"folder) in the folder that holds the repository ({exc})"
    )


def _topics_off(exc: IPFSOperationError) -> IPFSOperationError:
    text = str(exc).lower()
    if "pubsub" in text and ("not enabled" in text or "experimental" in text):
        return IPFSOperationError(
            "topics are off for this daemon: start it with IPFSManager(topics=True)"
        )
    return exc


def _as_str_list(arg: str | Iterable[str]) -> list[str]:
    """Normalise a single string or an iterable of strings into a plain list."""
    if isinstance(arg, str):
        return [arg]
    if isinstance(arg, (bytes, bytearray)):
        raise TypeError("argument must be str or iterable of str, not bytes")
    try:
        items = list(arg)
    except TypeError as exc:
        raise TypeError(
            f"argument must be str or iterable of str, not {type(arg).__name__}"
        ) from exc
    for c in items:
        if not isinstance(c, str):
            raise TypeError(f"every element must be str, got {type(c).__name__}")
    return items


def _chunked(items: list[str], size: int) -> Iterable[list[str]]:
    for i in range(0, len(items), size):
        yield items[i:i + size]


def _addr_score(multiaddr: str) -> int:
    """Score a multiaddr for sharing with others. Higher = better. -1 = exclude."""
    try:
        parts = multiaddr.split("/")
        proto = parts[1] if len(parts) > 1 else ""
        ip_str = parts[2] if len(parts) > 2 else ""
        if proto == "ip4":
            v4 = ipaddress.IPv4Address(ip_str)
            if v4.is_loopback:
                return -1
            return 2 if v4.is_global else 1  # public > private/LAN
        if proto == "ip6":
            v6 = ipaddress.IPv6Address(ip_str)
            if v6.is_loopback or v6.is_link_local:
                return -1
            return 2 if v6.is_global else 1
    except Exception:
        pass
    return -1


def _quote_multipart_filename(name: str) -> str:
    # Match what requests/urllib3 send: a literal filename inside double
    # quotes, with backslash and double-quote backslash-escaped per RFC
    # 7578 §4.2. CR/LF in a header value would forge a header injection,
    # so refuse anything that contains them outright. Forward slashes are
    # preserved — Kubo's add handler treats them as path separators when
    # building the directory tree, which is exactly what add_folder()
    # relies on.
    if "\r" in name or "\n" in name:
        raise ValueError(f"refusing CR/LF in multipart filename: {name!r}")
    return name.replace("\\", "\\\\").replace('"', '\\"')


def _iter_multipart(
    parts: list[tuple[str, str, bytes | os.PathLike[str] | io.IOBase]],
    where: str | None = None,
) -> tuple[str, Iterable[bytes]]:
    """Build a streaming multipart/form-data body.

    Returns the boundary string and a generator that yields the wire body
    in chunks. Suitable for ``requests.post(data=gen, headers={...})`` —
    requests will pass through the iterable without buffering, so a
    100 GB upload uses ~64 KB of RSS regardless of total size. (The
    legacy ``files=`` path of requests reads every part into memory
    via ``urllib3.filepost.encode_multipart_formdata``, which is the
    OOM hazard this replaces.)
    """
    # Random boundary unlikely to appear in any input. 16 hex bytes is
    # ample uniqueness; the leading dashes match what RFC 7578 examples use.
    boundary = "----basic_ipfs_" + os.urandom(16).hex()
    boundary_bytes = boundary.encode("ascii")
    # ``where`` tells Kubo the file's own path, for an add that leaves the
    # file in place. Percent-encoded, so no byte of it can end the header.
    located = (
        "" if where is None else f"abspath-encoded: {quote(where, safe='/')}\r\n"
    )

    def gen() -> Iterable[bytes]:
        for filename, content_type, body in parts:
            quoted = _quote_multipart_filename(filename)
            yield b"--" + boundary_bytes + b"\r\n"
            yield (
                f'Content-Disposition: form-data; name="file"; filename="{quoted}"\r\n'
                f"{located}Content-Type: {content_type}\r\n\r\n"
            ).encode()
            if isinstance(body, (bytes, bytearray, memoryview)):
                yield bytes(body)
            elif hasattr(body, "read"):
                stream: Any = body
                while True:
                    chunk = stream.read(1 << 16)
                    if not chunk:
                        break
                    yield chunk
            else:
                with open(os.fspath(body), "rb") as fh:
                    while True:
                        chunk = fh.read(1 << 16)
                        if not chunk:
                            break
                        yield chunk
            yield b"\r\n"
        yield b"--" + boundary_bytes + b"--\r\n"

    return boundary, gen()


def _build_api_session(host: str = "127.0.0.1") -> requests.Session:
    """Session for the local Kubo HTTP API.

    Retries connection-level failures only — never status codes, since
    most Kubo POSTs (`add`, `pin/add`, `pin/rm`) have observable side
    effects per attempt and a server-side 5xx mid-write means the
    operation may already have succeeded in part. Connection errors
    (ECONNREFUSED, broken pipe during a graceful daemon restart) are
    safe to redrive; they happen mostly when the daemon is migrating
    its repo or rotating logs.
    """
    try:
        from urllib3.util.retry import Retry
    except ImportError:  # very old urllib3
        from requests.packages.urllib3.util.retry import Retry  # type: ignore

    s = requests.Session()
    # The machine's HTTP_PROXY is for what is elsewhere. Without this, whoever
    # has one set and no NO_PROXY has what is added and read here sent to it.
    s.trust_env = not _is_loopback_host(host)
    retry = Retry(
        total=2,
        connect=2,
        read=0,
        status=0,
        backoff_factor=0.25,
        # `False` means "no method restriction" in urllib3 — connection
        # errors happen before any request is sent, so retrying every
        # method is safe. urllib3's type stub for allowed_methods is too
        # narrow to accept the documented sentinel.
        allowed_methods=False,  # type: ignore[arg-type]
        raise_on_status=False,
    )
    adapter = requests.adapters.HTTPAdapter(max_retries=retry)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    return s


def _is_port_in_use(host: str, port: int) -> bool:
    """True if something is accepting on host:port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            s.connect((host, port))
            return True
    except OSError:
        return False


def _secure_open(path: Path, mode: int = 0o600) -> int:
    """Open ``path`` for writing with restrictive perms applied atomically.

    Closes the TOCTOU window between ``write_text`` and ``chmod`` — without
    this, the file briefly exists with the process umask before its mode is
    tightened, so a co-tenant can race in and read a credential. Returns an
    OS-level file descriptor; caller is responsible for closing it.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW  # refuse to write through a symlink swap
    return os.open(str(path), flags, mode)


def _secure_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    """Write ``text`` to ``path`` with ``mode`` applied at create time."""
    fd = _secure_open(path, mode=mode)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
    except BaseException:
        # Clean up a half-written file on any failure (KeyboardInterrupt
        # included) so the next run starts from a known-empty state.
        try:
            path.unlink()
        except OSError:
            pass
        raise


def _secure_mkdir(path: Path, mode: int = 0o700) -> None:
    """Create directories up to ``path`` with restrictive ``mode``.

    Each newly-created leaf is mkdir'd with the requested mode so an
    attacker can't snapshot the directory's contents during the umask
    window between ``mkdir`` and ``chmod``. Existing directories are left
    alone — the operator may have intentionally widened them.
    """
    path = Path(path)
    if path.exists():
        return
    parent = path.parent
    if parent != path and not parent.exists():
        _secure_mkdir(parent, mode=mode)
    try:
        os.mkdir(str(path), mode)
    except FileExistsError:
        return
    # umask can still mask bits off; force them on for the leaf.
    try:
        os.chmod(str(path), mode)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# IPFSManager — process-singleton daemon lifecycle (managed via module locks)
# ---------------------------------------------------------------------------


class IPFSManager:
    """Manages the Kubo daemon subprocess for the lifetime of the process.

    Public surface used by the module-level functions: ``start``, ``stop``,
    ``add``, ``announce``, ``add_folder``, ``cat``, ``pin_add``, ``pin_rm``,
    ``pin_ls``, ``pin_check``, ``block_exists``, ``repo_gc``, ``swarm_peers``,
    ``swarm_connect``, ``my_addrs``, ``status``.

    Also, for a program that runs its own manager: ``peer_id`` and the
    peer-to-peer streams ``stream_listen``, ``stream_forward``,
    ``stream_close``.
    """

    def __init__(
        self,
        host: str | None = None,
        port: int | None = None,
        *,
        repo: str | os.PathLike[str] | None = None,
        gateway_port: int | None = None,
        swarm_port: int | None = None,
        streams: bool = False,
        topics: bool = False,
        in_place: bool = False,
        provide_strategy: str | None = None,
        binary: str | os.PathLike[str] | None = None,
        settings: Mapping[str, Any] | None = None,
        environment: Mapping[str, str] | None = None,
        pinned: bool = False,
    ) -> None:
        # ``host`` / ``port`` pin this manager to one daemon endpoint. Left as
        # None they follow the module-level API_HOST / API_PORT, re-read on
        # every start(), which is the behaviour every existing caller relies
        # on. Set, they are this instance's alone -- two managers in one
        # process can talk to two daemons without mutating globals.
        self._host_override = host
        self._port_override = port
        # ``repo``, ``gateway_port`` and ``swarm_port`` give this manager a
        # daemon of its own: its own repository on disk and its own ports, so
        # several can run on one machine. Left as None they follow REPO_PATH,
        # GATEWAY_PORT and SWARM_ADDRESSES like every manager before them.
        self._repo_override = Path(repo) if repo is not None else None
        self._gateway_port_override = gateway_port
        self._swarm_port_override = swarm_port
        # ``streams`` turns on Kubo's peer-to-peer streams (stream_listen /
        # stream_forward) when this manager starts the daemon. Off by default:
        # it is a Kubo feature still marked experimental.
        self._streams = streams
        # ``topics`` turns on Kubo's publish/subscribe (topic_publish /
        # topic_listen) the same way, and is off by default for the same
        # reason.
        self._topics = topics
        # ``in_place`` lets ``add(path, in_place=True)`` leave a file where it
        # is and serve it from there (Kubo's filestore). Off by default for
        # the same reason.
        self._in_place = in_place
        # ``provide_strategy`` is what the daemon tells the DHT it has, on its
        # own and again every day (Kubo's ``Provide.Strategy``). Kubo's default
        # is "all": every block added, whatever ``add(provide=False)`` asked.
        # "mfs" announces only what is in the daemon's MFS (``mfs_add``), for
        # a program that must not be seen to hold most of what it holds.
        self._provide_strategy = provide_strategy
        # ``binary`` is a Kubo of the caller's own -- one built with a plugin,
        # say -- used in place of the one this package finds or downloads.
        # ``environment`` is added to what it is run with.
        self._own_binary = Path(binary) if binary is not None else None
        # ``pinned`` is for a program that needs the Kubo it was tried with: the
        # one KUBO_VERSION names is fetched though there is another on PATH, and
        # an older one is refused where that is all there is.
        self._pinned = pinned
        self._environment = dict(environment or {})
        # ``settings`` are Kubo config values by their dotted names, any JSON,
        # put in last. Unlike the defaults above they must hold: a daemon that
        # cannot be given them, or one already running without them, is refused.
        self._settings = dict(settings or {})
        self._binary: Path | None = None
        self._repo: Path | None = None
        self._process: subprocess.Popen[bytes] | None = None
        self._owns_daemon = False
        self._api_url = f"http://{self._host}:{self._port}/api/v0"
        self._session: requests.Session | None = None
        self._log_path: Path | None = None
        self._log_file: io.IOBase | None = None  # writable handle for subprocess stderr
        self._initialised = False

    @property
    def _host(self) -> str:
        return self._host_override if self._host_override is not None else API_HOST

    @property
    def _port(self) -> int:
        return self._port_override if self._port_override is not None else API_PORT

    # ---------------- startup ----------------

    def start(self) -> None:
        if self._initialised:
            return
        try:
            if self._own_binary is not None and not self._own_binary.is_file():
                raise IPFSBinaryNotFound(f"there is no Kubo at {self._own_binary}")
            self._binary = self._own_binary or _find_or_install_kubo(self._pinned)
            self._repo = self._repo_override or _get_repo_path()
            self._session = _build_api_session(self._host)
            # Re-read config every start so callers can change API_HOST/API_PORT
            # between stop() and start() (unless this instance pinned its own).
            self._api_url = f"http://{self._host}:{self._port}/api/v0"

            self._ensure_repo()

            # Apply config to the on-disk repo, but only if no daemon is already
            # running — we don't want to edit another process's live config out
            # from under it.
            if not self._is_api_up():
                self._configure_api_address()
                self._configure_gateway_address()
                self._configure_storage_limit()
                self._configure_swarm_addresses()
                self._configure_streams()
                self._configure_topics()
                self._configure_in_place()
                self._configure_provide_strategy()
                self._configure_settings()

            _swarm_key_warn_if_world_readable()
            self._start_daemon()
            self._wait_for_api()
            self._check_provide_strategy()
            self._check_settings()
        except BaseException:
            # A half-completed start must not leak the daemon we may have
            # just spawned: a startup failure after Popen (e.g. a slow
            # repo migration blowing past DAEMON_STARTUP_TIMEOUT) would
            # otherwise leave an orphaned Kubo holding the repo lock and
            # ports long after this process exits.
            self._abort_start()
            raise

        # atexit registration is module-scoped (see _ensure_atexit_registered
        # below) so successive stop()/start() cycles don't accumulate stale
        # bound-method references on the atexit chain.
        _ensure_atexit_registered()

        self._initialised = True
        logger.info("IPFS node ready — repo: %s", self._repo)

    def _abort_start(self) -> None:
        """Roll back a partially-completed start()."""
        proc = self._process
        if self._owns_daemon and proc is not None:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
            self._process = None
            self._owns_daemon = False
        self._close_session_and_log()

    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        env.update(self._environment)
        env["IPFS_PATH"] = str(self._repo)
        return env

    def _run_cli(
        self,
        *args: str,
        check: bool = True,
        timeout: int | None = 30,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self._binary), *args],
            env=self._env(),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=check,
        )

    def _ensure_repo(self) -> None:
        assert self._repo is not None
        # Create with restrictive mode atomically so a multi-user host can't
        # peek into a freshly-created repo before chmod runs. mkdir() applies
        # the mode under the process umask; on POSIX we re-apply afterwards
        # to defeat a 0o077 umask, but the directory was never world-traversable
        # because mkdir(mode=0o700) clamps via the umask only for *additional*
        # bits — owner bits stay set. Existing dirs are left as-is (operator
        # may have widened them deliberately).
        if os.name == "posix":
            _secure_mkdir(self._repo, mode=0o700)
        else:
            self._repo.mkdir(parents=True, exist_ok=True)
        config_path = self._repo / "config"

        if not config_path.exists():
            logger.info("Initialising IPFS repo at %s", self._repo)
            try:
                self._run_cli("init", "--profile", "server")
            except subprocess.CalledProcessError as exc:
                raise IPFSError(
                    f"Failed to initialise IPFS repo at {self._repo}: {exc.stderr.strip()}"
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise IPFSError(
                    f"`ipfs init` timed out initialising the repo at {self._repo}."
                ) from exc
            return

        # Cheap corruption check: config exists and parses as JSON.
        try:
            json.loads(config_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            raise IPFSRepoCorrupt(
                f"IPFS repo config at {config_path} is unreadable: {exc}\n"
                f"  If salvageable, fix it manually. Otherwise delete\n"
                f"    {self._repo}\n"
                f"  and let basic_ipfs recreate it (you will lose local pins)."
            ) from exc

    def _configure_api_address(self) -> None:
        try:
            self._run_cli(
                "config", "Addresses.API",
                f"/ip4/{self._host}/tcp/{self._port}",
            )
        except subprocess.CalledProcessError as exc:
            logger.warning("Could not set API address: %s", exc.stderr)

    def _configure_gateway_address(self) -> None:
        try:
            self._run_cli(
                "config", "Addresses.Gateway",
                f"/ip4/{GATEWAY_HOST}/tcp/{self._gateway_port}",
            )
        except subprocess.CalledProcessError as exc:
            logger.warning("Could not set Gateway address: %s", exc.stderr)

    @property
    def _gateway_port(self) -> int:
        if self._gateway_port_override is not None:
            return self._gateway_port_override
        return GATEWAY_PORT

    def _configure_storage_limit(self) -> None:
        if not STORAGE_MAX:
            return
        try:
            self._run_cli("config", "Datastore.StorageMax", STORAGE_MAX)
        except subprocess.CalledProcessError as exc:
            logger.warning("Could not set storage limit: %s", exc.stderr)

    def _configure_swarm_addresses(self) -> None:
        if self._swarm_port_override is not None:
            port = self._swarm_port_override
            addresses = [
                f"/ip4/0.0.0.0/tcp/{port}",
                f"/ip6/::/tcp/{port}",
                f"/ip4/0.0.0.0/udp/{port}/quic-v1",
                f"/ip6/::/udp/{port}/quic-v1",
            ]
        elif SWARM_ADDRESSES is not None:
            addresses = list(SWARM_ADDRESSES)
        else:
            return
        try:
            self._run_cli(
                "config", "Addresses.Swarm",
                "--json", json.dumps(addresses),
            )
        except subprocess.CalledProcessError as exc:
            logger.warning("Could not set Addresses.Swarm: %s", exc.stderr)

    def _configure_streams(self) -> None:
        if not self._streams:
            return
        try:
            self._run_cli(
                "config", "--json", "Experimental.Libp2pStreamMounting", "true",
            )
        except subprocess.CalledProcessError as exc:
            logger.warning("Could not enable peer-to-peer streams: %s", exc.stderr)

    def _configure_topics(self) -> None:
        if not self._topics:
            return
        try:
            self._run_cli("config", "--json", "Pubsub.Enabled", "true")
        except subprocess.CalledProcessError as exc:
            logger.warning("Could not enable topics: %s", exc.stderr)

    def _configure_provide_strategy(self) -> None:
        if self._provide_strategy is None:
            return
        try:
            self._run_cli("config", "Provide.Strategy", self._provide_strategy)
        except subprocess.CalledProcessError as exc:
            # Not a warning: a daemon that announces more than it was told
            # to is a privacy failure, not a degraded feature.
            raise IPFSError(
                f"could not set what this node announces: {exc.stderr.strip()}"
            ) from exc

    def _check_provide_strategy(self) -> None:
        """Refuse a daemon that announces by another strategy than asked.

        The strategy is written to the repository only when this manager
        starts the daemon. One already running -- left from an earlier run,
        or started by something else -- announces by whatever it was started
        with, and that may be everything.
        """
        if self._provide_strategy is None:
            return
        try:
            running = self._post(
                "config", params={"arg": "Provide.Strategy"}, timeout=5
            ).json().get("Value")
        except (IPFSOperationError, ValueError) as exc:
            raise IPFSError(f"could not read what this node announces: {exc}") from exc
        # Unset means Kubo's default, which is "all".
        if (running or "all") != self._provide_strategy:
            raise IPFSError(
                f"the daemon at {self._host}:{self._port} announces by "
                f"{running or 'all'!r}, not {self._provide_strategy!r}: stop it "
                "and start again, so that this manager can set it"
            )

    def _configure_settings(self) -> None:
        for name, value in self._settings.items():
            try:
                self._run_cli("config", "--json", name, json.dumps(value))
            except subprocess.CalledProcessError as exc:
                raise IPFSError(
                    f"could not set {name}: {exc.stderr.strip()}"
                ) from exc

    def _check_settings(self) -> None:
        """Refuse a daemon that does not run by the settings asked for: one
        already running was started by somebody else, with their own."""
        if not self._settings:
            return
        try:
            running = self._post("config/show", timeout=5).json()
        except (IPFSOperationError, ValueError) as exc:
            raise IPFSError(f"could not read how this node is set: {exc}") from exc
        for name, value in self._settings.items():
            found: Any = running
            for part in name.split("."):
                found = found.get(part) if isinstance(found, dict) else None
            # Kubo leaves out what is empty
            if found != value and (found or value):
                raise IPFSError(
                    f"the daemon at {self._host}:{self._port} has {name} at "
                    f"{found!r}, not {value!r}: stop it and start again"
                )

    def _configure_in_place(self) -> None:
        if not self._in_place:
            return
        try:
            self._run_cli(
                "config", "--json", "Experimental.FilestoreEnabled", "true",
            )
        except subprocess.CalledProcessError as exc:
            logger.warning("Could not enable adding in place: %s", exc.stderr)

    def _open_daemon_log(self) -> None:
        """Open the daemon log file, rotating if the previous one is large."""
        assert self._repo is not None
        self._log_path = self._repo / _DAEMON_LOG_NAME
        try:
            if self._log_path.exists() and self._log_path.stat().st_size > _DAEMON_LOG_MAX_BYTES:
                old = self._log_path.with_suffix(self._log_path.suffix + ".old")
                if old.exists():
                    try:
                        old.unlink()
                    except OSError:
                        pass
                self._log_path.replace(old)
        except OSError:
            pass  # rotation is best-effort
        # Buffered: stderr write rates from Kubo are low, no need for unbuffered.
        # Open via os.open with mode 0o600 on POSIX so the file is never
        # world-readable, even briefly. The daemon log captures CIDs, peer
        # IDs, multiaddrs — fingerprintable activity.
        if os.name == "posix":
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            fd = os.open(str(self._log_path), flags, 0o600)
            self._log_file = os.fdopen(fd, "ab")
            # If the file pre-existed with a wider mode, narrow it.
            try:
                os.chmod(self._log_path, 0o600)
            except OSError as exc:
                logger.warning("could not restrict log perms at %s: %s", self._log_path, exc)
        else:
            self._log_file = open(self._log_path, "ab")

    def _start_daemon(self) -> None:
        if self._is_api_up():
            logger.info("IPFS API already reachable — skipping daemon launch")
            return

        # If something is bound to the port and isn't a Kubo daemon, fail loud.
        if _is_port_in_use(self._host, self._port):
            raise IPFSPortInUse(
                f"Port {self._host}:{self._port} is in use but does not look like an IPFS daemon. "
                f"Set basic_ipfs.API_PORT to a different port, or stop whatever is using it."
            )

        self._open_daemon_log()

        cmd = [
            str(self._binary), "daemon",
            "--migrate=true",
        ]
        # Critical: never pass PIPE for stdout/stderr on a long-lived process;
        # the OS pipe buffer (~64 KB) fills and the daemon blocks on its next
        # write. Discard stdout, send stderr to a rotating file.
        popen_kwargs: dict[str, Any] = {
            "env": self._env(),
            "stdout": subprocess.DEVNULL,
            "stderr": self._log_file,
        }
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

        self._process = subprocess.Popen(cmd, **popen_kwargs)
        self._owns_daemon = True
        logger.info("Kubo daemon started (pid %d)", self._process.pid)

    def _read_log_tail(self, n_bytes: int = 4096) -> str:
        if not self._log_path or not self._log_path.exists():
            return "(no daemon log yet)"
        try:
            with open(self._log_path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - n_bytes))
                return fh.read().decode(errors="replace")
        except OSError:
            return "(log unreadable)"

    def _wait_for_api(self) -> None:
        deadline = time.monotonic() + DAEMON_STARTUP_TIMEOUT
        while time.monotonic() < deadline:
            if self._is_api_up():
                return
            if self._process and self._process.poll() is not None:
                tail = self._read_log_tail()
                lower = tail.lower()
                if "lock" in lower and "repo" in lower:
                    raise IPFSRepoLocked(
                        f"The IPFS repo at {self._repo} is locked by another process. "
                        "Only one Kubo daemon can use a repo at a time. Stop the other "
                        "process, or set basic_ipfs.REPO_PATH to a different path.\n"
                        f"--- daemon log tail ---\n{tail}"
                    )
                raise IPFSError(
                    f"Kubo daemon exited unexpectedly (code {self._process.returncode}):\n{tail}"
                )
            time.sleep(0.5)
        raise IPFSDaemonTimeout(
            f"Kubo daemon did not become ready within {DAEMON_STARTUP_TIMEOUT}s. "
            f"See log: {self._log_path}"
        )

    # ---------------- shutdown ----------------

    def stop(self) -> None:
        if not self._initialised:
            return

        if not self._owns_daemon:
            # We piggy-backed on a daemon another process started. Don't
            # shut it down — that'd pull the rug out from under them.
            self._close_session_and_log()
            self._initialised = False
            return

        logger.info("Shutting down IPFS daemon…")
        try:
            self._post("shutdown", timeout=10)
        except Exception:
            pass

        if self._process:
            try:
                self._process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                # SIGTERM on POSIX, TerminateProcess on Windows.
                self._process.terminate()
                try:
                    self._process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._process.kill()
                    # Reap the SIGKILLed child — without this the returncode
                    # stays unset, the process lingers as a zombie until GC,
                    # and Popen.__del__ emits a ResourceWarning.
                    try:
                        self._process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        pass

        self._close_session_and_log()
        self._owns_daemon = False
        self._initialised = False

    def _close_session_and_log(self) -> None:
        if self._session is not None:
            try:
                self._session.close()
            except Exception:
                pass
            self._session = None
        if self._log_file is not None:
            try:
                self._log_file.close()
            except Exception:
                pass
            self._log_file = None

    # ---------------- HTTP helpers ----------------

    def is_daemon_up(self) -> bool:
        """Is a Kubo daemon answering at this manager's endpoint?

        Never starts one, and works before :meth:`start` -- a caller deciding
        whether to start a node, or a test deciding whether to skip, asks this.
        """
        if self._session is None:
            self._session = _build_api_session(self._host)
        return self._is_api_up()

    def _is_api_up(self) -> bool:
        # Confirm the listener on API_HOST:API_PORT is actually a Kubo
        # daemon, not a stray service that happens to return 200 on POST.
        # Without this check, a port collision on a shared dev host could
        # silently route add/pin calls into an unrelated service.
        if self._session is None:
            return False
        try:
            r = self._session.post(f"{self._api_url}/version", timeout=2)
        except Exception:
            return False
        if r.status_code != 200:
            return False
        try:
            body = r.json()
        except Exception:
            return False
        return isinstance(body, dict) and isinstance(body.get("Version"), str)

    def _post(
        self,
        endpoint: str,
        *,
        params: dict[str, Any] | list[tuple[str, Any]] | None = None,
        files: Any | None = None,
        data: Any | None = None,
        headers: dict[str, str] | None = None,
        stream: bool = False,
        timeout: float | None = 60,
    ) -> requests.Response:
        assert self._session is not None
        url = f"{self._api_url}/{endpoint}"
        try:
            resp = self._session.post(
                url, params=params, files=files, data=data, headers=headers,
                stream=stream, timeout=timeout,
            )
        except requests.Timeout as exc:
            # Wrap so the documented contract ("all failures raise
            # IPFSError") holds for the library's advertised failure mode —
            # an unreachable CID hitting DEFAULT_GET_TIMEOUT. Ordered before
            # ConnectionError because ConnectTimeout subclasses both.
            raise IPFSOperationError(
                f"IPFS API call {endpoint!r} timed out after {timeout}s. "
                f"Pass a larger timeout (or timeout=None) if the operation "
                f"is legitimately slow."
            ) from exc
        except requests.ConnectionError as exc:
            raise IPFSOperationError(
                f"Cannot reach IPFS daemon at {url}. Is it running?"
            ) from exc

        if not resp.ok:
            kubo_code: int | None = None
            kubo_type: str | None = None
            kubo_message: str | None = None
            try:
                body = resp.json()
            except Exception:
                body = None
            if isinstance(body, dict):
                kubo_message = body.get("Message")
                raw_code = body.get("Code")
                if isinstance(raw_code, int):
                    kubo_code = raw_code
                raw_type = body.get("Type")
                if isinstance(raw_type, str):
                    kubo_type = raw_type
            # Truncate raw bodies aggressively — a misconfigured reverse
            # proxy can return multi-MB HTML pages that would otherwise
            # land in the exception message and the daemon log.
            raw = resp.text or ""
            if len(raw) > 1024:
                raw = raw[:1024] + f"... [truncated {len(raw) - 1024} bytes]"
            detail = kubo_message if kubo_message is not None else raw
            raise IPFSOperationError(
                f"IPFS API error [{resp.status_code}] {endpoint}: {detail}",
                status_code=resp.status_code,
                kubo_code=kubo_code,
                kubo_type=kubo_type,
                kubo_message=kubo_message,
            )
        return resp

    # ---------------- core operations ----------------

    def _add(
        self,
        source: str | bytes | os.PathLike[str],
        pin: bool,
        provide: bool = True,
        only_hash: bool = False,
        timeout: float | None = None,
        chunker: str | None = None,
        cid_version: int = 1,
        raw_leaves: bool | None = None,
        in_place: bool = False,
    ) -> str:
        where: str | None = None
        if in_place:
            if not isinstance(source, (str, os.PathLike)):
                raise TypeError("in_place needs a file path, not bytes")
            if raw_leaves is False:
                raise ValueError("in_place needs raw leaves")
            raw_leaves = True
            # Not resolved: a link beside the repository is how a file on
            # another drive is reached, and Kubo must be given the link.
            where = os.path.abspath(os.fspath(source))
        # Build a single multipart part that streams from disk (or from
        # bytes wrapped in BytesIO). _iter_multipart() ensures the upload
        # never holds more than 64 KB at a time in RAM, so even a multi-GB
        # add() is RSS-flat.
        body: bytes | io.IOBase
        if isinstance(source, (bytes, bytearray, memoryview)):
            body = bytes(source)
            filename = "data"
        elif isinstance(source, (str, os.PathLike)):
            path = Path(os.fspath(source))
            if not path.exists():
                raise FileNotFoundError(f"File not found: {path}")
            if path.is_dir():
                raise IsADirectoryError(
                    f"{path} is a directory — use add_folder() for directories."
                )
            # Hand the open handle to the streaming generator; it closes
            # after EOF. We intentionally do not use a context manager here
            # because the generator owns the read lifecycle.
            body = open(path, "rb")
            filename = path.name
        else:
            raise TypeError(
                f"source must be str, PathLike, or bytes, not {type(source).__name__}"
            )

        if cid_version not in (0, 1):
            raise ValueError(f"cid_version must be 0 or 1, not {cid_version!r}")
        params: list[tuple[str, str]] = [
            ("pin", "true" if pin else "false"),
            ("cid-version", str(cid_version)),
        ]
        # Stated rather than inherited when the caller cares: the chunker and
        # raw-leaves choice change the CID, so a caller that stores CIDs must
        # be able to pin them down. None keeps Kubo's own default.
        if chunker is not None:
            params.append(("chunker", chunker))
        if raw_leaves is not None:
            params.append(("raw-leaves", "true" if raw_leaves else "false"))
        if not provide:
            # Asked of Kubo, which as of 0.40 ignores it: what is announced
            # is its Provide.Strategy's choice (see provide_strategy).
            params.append(("provide", "false"))
        if where is not None:
            params.append(("nocopy", "true"))
        if only_hash:
            # Compute the CID without writing a block to the repo, pinning,
            # or announcing anything. Pin/provide flags are silently ignored
            # by Kubo when only-hash is set; we still send the same shape so
            # the request is uniform with the regular add path.
            params.append(("only-hash", "true"))

        boundary, body_iter = _iter_multipart(
            [(filename, "application/octet-stream", body)], where
        )
        try:
            resp = self._post(
                "add",
                params=params,
                data=body_iter,
                headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
                timeout=timeout,
            )
        except IPFSOperationError as exc:
            if where is not None and "filestore" in str(exc):
                raise _in_place_refused(exc) from exc
            raise
        finally:
            if hasattr(body, "close"):
                try:
                    body.close()
                except Exception:
                    pass

        lines = [ln for ln in resp.text.strip().splitlines() if ln.strip()]
        cid: str = json.loads(lines[-1])["Hash"]
        return cid

    def add(
        self,
        source: str | bytes | os.PathLike[str],
        provide: bool = True,
        *,
        timeout: float | None = None,
        chunker: str | None = None,
        cid_version: int = 1,
        raw_leaves: bool | None = None,
        in_place: bool = False,
        pin: bool = True,
    ) -> str:
        """``pin=False`` leaves it to garbage collection, unless something else
        keeps it: a place in MFS (``mfs_add``), say, which tells nobody of it
        under ``provide_strategy="roots"``, as a pin does."""
        return self._add(
            source,
            pin=pin,
            provide=provide,
            timeout=timeout,
            chunker=chunker,
            cid_version=cid_version,
            raw_leaves=raw_leaves,
            in_place=in_place,
        )

    def announce(
        self,
        source: str | bytes | os.PathLike[str],
        provide: bool = True,
        *,
        timeout: float | None = None,
    ) -> str:
        return self._add(source, pin=False, provide=provide, timeout=timeout)

    def compute_cid_locally(
        self,
        source: str | bytes | os.PathLike[str],
        *,
        timeout: float | None = None,
        chunker: str | None = None,
        cid_version: int = 1,
        raw_leaves: bool | None = None,
    ) -> str:
        # only-hash=true is Kubo's "chunk and hash, do not write" mode. No
        # block is stored in the repo, no pin is created, no provider record
        # is announced, no peer ever learns the CID exists. The chunker and
        # leaf choice are add()'s: the same ones give the CID add() would.
        return self._add(
            source,
            pin=False,
            provide=False,
            only_hash=True,
            timeout=timeout,
            chunker=chunker,
            cid_version=cid_version,
            raw_leaves=raw_leaves,
        )

    def add_folder(
        self,
        path: str | os.PathLike[str],
        *,
        hidden: bool = False,
        timeout: float | None = None,
    ) -> str:
        src = Path(os.fspath(path)).resolve()
        if not src.is_dir():
            raise NotADirectoryError(f"Not a directory: {src}")

        # Build the parts list eagerly (cheap — just (name, type, path)
        # tuples) but defer file opens to _iter_multipart, which opens
        # each file as it streams it and closes it on EOF. This keeps
        # the open-FD count at 1 throughout the upload regardless of
        # how many files are in the tree, dodging both RAM and ulimit
        # exhaustion that the previous open-everything-up-front
        # implementation hit on large trees.
        parts: list[tuple[str, str, bytes | os.PathLike[str] | io.IOBase]] = []
        for current_dir, dirnames, filenames in os.walk(src):
            if not hidden:
                # Skip dot-prefixed entries, matching `ipfs add -r`'s
                # default. Without this, macOS Finder droppings (.DS_Store,
                # ._* AppleDouble files) get published and the same tree
                # hashes to a different CID on macOS than on Linux.
                dirnames[:] = [d for d in dirnames if not d.startswith(".")]
                filenames = [f for f in filenames if not f.startswith(".")]
            dirnames.sort()
            filenames.sort()
            current_path = Path(current_dir)
            rel = current_path.relative_to(src)
            dir_name = src.name if rel == Path(".") else (Path(src.name) / rel).as_posix()
            parts.append((dir_name, "application/x-directory", b""))
            for fname in filenames:
                rel_file = (Path(src.name) / rel / fname).as_posix()
                parts.append((rel_file, "application/octet-stream", current_path / fname))

        boundary, body_iter = _iter_multipart(parts)
        resp = self._post(
            "add",
            params=[
                ("recursive", "true"),
                ("wrap-with-directory", "false"),
                ("pin", "true"),
                ("cid-version", "1"),
                ("quieter", "true"),
            ],
            data=body_iter,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            timeout=timeout,
        )

        # quieter=true emits only the root entry — but parse defensively in
        # case Kubo decides to be chatty in a future version.
        lines = [ln for ln in resp.text.strip().splitlines() if ln.strip()]
        if not lines:
            raise IPFSOperationError("ipfs add returned no output")
        cid: str = json.loads(lines[-1])["Hash"]
        return cid

    def cat(
        self,
        cid: str,
        output_path: str | os.PathLike[str] | None = None,
        *,
        timeout: float | None = None,
        max_bytes: int | None = -1,
        offset: int | None = None,
        length: int | None = None,
        local_only: bool = False,
    ) -> bytes | None:
        # ``offset`` / ``length`` read a byte range, passed straight to Kubo's
        # /api/v0/cat (int64 both). Note for callers sampling many offsets: a
        # range read of a chunked DAG transfers whole blocks, not just the
        # range, so 4 KiB from a 1 MiB-chunked object can pull several MB.
        params: dict[str, Any] = {"arg": cid}
        for name, value in (("offset", offset), ("length", length)):
            if value is not None:
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    raise ValueError(f"{name} must be a non-negative int, not {value!r}")
                params[name] = value
        if local_only:
            # Read what this node has and ask nobody: without it Kubo fetches
            # whatever is missing from the swarm, and a caller asking "do I
            # still have this?" would be told yes by somebody else's copy.
            params["offline"] = "true"
        # Streaming path: writing to disk is unbounded — the caller chose to
        # spend disk, not RAM. The in-memory path is bounded by
        # ``max_bytes`` (or the module-level ``MAX_GET_BYTES`` default), so a
        # malicious / oversized CID can't OOM a long-running service.
        resp = self._post("cat", params=params, stream=True, timeout=timeout)
        if output_path is not None:
            out_path = Path(os.fspath(output_path))
            try:
                with open(out_path, "wb") as fh:
                    for chunk in resp.iter_content(chunk_size=1 << 16):
                        fh.write(chunk)
            except requests.RequestException as exc:
                # Stream died mid-write (read timeout, daemon restart).
                # Remove the truncated file so a later reader can't mistake
                # half a payload for the real content.
                try:
                    out_path.unlink()
                except OSError:
                    pass
                raise IPFSOperationError(
                    f"Stream of CID {cid} failed mid-transfer: {exc}"
                ) from exc
            return None
        # Sentinel ``-1`` means "use the module default"; explicit ``None``
        # means "no cap" so callers who really want unbounded bytes can opt
        # out without monkey-patching the module global.
        cap = MAX_GET_BYTES if max_bytes == -1 else max_bytes
        buf = bytearray()
        try:
            for chunk in resp.iter_content(chunk_size=1 << 16):
                if not chunk:
                    continue
                buf.extend(chunk)
                if cap is not None and len(buf) > cap:
                    # Abort the stream rather than continue reading; close the
                    # connection so we don't keep the daemon writing.
                    resp.close()
                    raise IPFSOperationError(
                        f"Refusing to load CID {cid} into memory: exceeds "
                        f"{cap} bytes (already received {len(buf)}). "
                        f"Pass an output_path to stream to disk, or set "
                        f"basic_ipfs.MAX_GET_BYTES = None / a larger value."
                    )
        except requests.RequestException as exc:
            raise IPFSOperationError(
                f"Stream of CID {cid} failed mid-transfer: {exc}"
            ) from exc
        return bytes(buf)

    def pin_add(
        self,
        cids: str | Iterable[str],
        *,
        timeout: float | None = None,
        recursive: bool = True,
    ) -> None:
        # ``recursive=False`` pins the named blocks alone, none of what they
        # link to: for a program that keeps part of a larger object.
        cid_list = _as_str_list(cids)
        for chunk in _chunked(cid_list, _PIN_BATCH_SIZE):
            params = [("arg", c) for c in chunk]
            params.append(("recursive", "true" if recursive else "false"))
            self._post("pin/add", params=params, timeout=timeout)

    def pin_rm(
        self,
        cids: str | Iterable[str],
        *,
        timeout: float | None = 60,
        recursive: bool = True,
    ) -> None:
        # ``recursive`` must say which kind of pin it was: Kubo will not take
        # away a block-alone pin with a recursive unpin.
        how = "true" if recursive else "false"
        cid_list = _as_str_list(cids)
        succeeded: list[str] = []
        failed: list[tuple[str, str]] = []
        for chunk in _chunked(cid_list, _PIN_BATCH_SIZE):
            try:
                params = [("arg", c) for c in chunk]
                params.append(("recursive", how))
                self._post("pin/rm", params=params, timeout=timeout)
                succeeded.extend(chunk)
            except IPFSOperationError as exc:
                if not exc.is_not_pinned():
                    # Hard failure on the batch — record what was processed
                    # so the caller can retry the rest, then re-raise with
                    # the partial-success context attached. The whole
                    # current chunk is the "failed" set since Kubo aborts
                    # an erroring batch atomically.
                    wrapped = IPFSOperationError(
                        f"pin/rm failed mid-batch after {len(succeeded)} "
                        f"successful unpins: {exc}",
                        status_code=exc.status_code,
                        kubo_code=exc.kubo_code,
                        kubo_type=exc.kubo_type,
                        kubo_message=exc.kubo_message,
                    )
                    wrapped.succeeded_cids = succeeded
                    wrapped.failed_cids = list(chunk)
                    raise wrapped from exc
                # One or more CIDs in the batch weren't pinned. Kubo aborts
                # the whole batch in that case, so fall back to per-CID
                # removal to preserve idempotency. Track per-CID outcomes
                # so a hard failure mid-fallback surfaces the partial state
                # to the caller instead of silently leaving half the chunk
                # unpinned.
                for c in chunk:
                    try:
                        self._post(
                            "pin/rm",
                            params={"arg": c, "recursive": how},
                            timeout=timeout,
                        )
                        succeeded.append(c)
                    except IPFSOperationError as per_exc:
                        if per_exc.is_not_pinned():
                            succeeded.append(c)  # idempotent no-op counts as success
                            continue
                        failed.append((c, str(per_exc)))
        if failed:
            err = IPFSOperationError(
                f"unpin partially succeeded: {len(succeeded)} ok, "
                f"{len(failed)} failed; first failure: {failed[0][1]}"
            )
            err.failed_cids = [c for c, _ in failed]
            err.succeeded_cids = succeeded
            raise err

    def pin_ls(self, *, alone: bool = False) -> list[str]:
        """What is pinned with all that is under it, or with ``alone`` the
        blocks pinned by themselves (``pin_add(cid, recursive=False)``)."""
        kind = "direct" if alone else "recursive"
        resp = self._post("pin/ls", params={"type": kind}, timeout=60).json()
        return list(resp.get("Keys", {}).keys())

    def pin_check(self, cid: str, *, alone: bool = False) -> bool:
        """Is it pinned, with all that is under it; or with ``alone`` by itself?"""
        # Use type=recursive (matches pin_ls). Indirect pins (folder children)
        # are intentionally NOT counted — the only pins basic_ipfs creates are
        # recursive ones via add(), so this is the consistent answer.
        try:
            kind = "direct" if alone else "recursive"
            self._post("pin/ls", params={"arg": cid, "type": kind}, timeout=10)
            return True
        except IPFSOperationError as exc:
            if exc.is_not_pinned():
                return False
            raise

    def block_put(self, data: bytes, *, codec: str = "dag-pb") -> str:
        """Store one block as it is; return its CID (version 1, sha2-256).

        For a program that builds its own DAG nodes. Not pinned: pin it, or
        garbage collection takes it.
        """
        boundary, body = _iter_multipart(
            [("block", "application/octet-stream", data)]
        )
        resp = self._post(
            "block/put",
            params={"cid-codec": codec, "mhtype": "sha2-256"},
            data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        )
        return str(resp.json()["Key"])

    def block_get(
        self,
        cid: str,
        *,
        timeout: float | None = 60,
        max_bytes: int = 2 * 1024 * 1024,
        local_only: bool = False,
    ) -> bytes:
        """One block's bytes: from this node, else from the network, unless
        ``local_only``. A block is never more than ``max_bytes``."""
        params: dict[str, Any] = {"arg": cid}
        if local_only:
            params["offline"] = "true"
        resp = self._post("block/get", params=params, stream=True, timeout=timeout)
        buf = bytearray()
        try:
            for chunk in resp.iter_content(chunk_size=1 << 16):
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise IPFSOperationError(
                        f"block {cid} is over {max_bytes} bytes"
                    )
        except requests.RequestException as exc:
            raise IPFSOperationError(f"block/get of {cid} failed: {exc}") from exc
        finally:
            resp.close()
        return bytes(buf)

    def provide(self, cid: str, *, timeout: float | None = 120) -> None:
        """Tell the DHT this node has ``cid`` (that block alone)."""
        resp = self._post(
            "routing/provide", params={"arg": cid}, stream=True, timeout=timeout
        )
        try:
            for _ in resp.iter_content(chunk_size=1 << 16):
                pass
        except requests.RequestException as exc:
            raise IPFSOperationError(f"provide of {cid} failed: {exc}") from exc
        finally:
            resp.close()

    def provide_stat(self) -> dict[str, Any]:
        """How the daemon's announcing is going (`ipfs provide stat`): its
        JSON as it is -- for Kubo 0.40's sweep provider, `Sweep` holds
        `connectivity.status`, `schedule.keys` (CIDs scheduled to be
        announced), `operations.past.keys_provided` / `keys_failed`, and
        `timing.reprovides_interval`. Needs the daemon online."""
        resp = self._post("provide/stat", timeout=30)
        found = resp.json()
        if not isinstance(found, dict):
            raise IPFSError(f"provide/stat answered {found!r}")
        return found

    def who_has(
        self, cid: str, *, limit: int = 20, timeout: float | None = 60
    ) -> list[str]:
        """Peer IDs the DHT says have ``cid``, at most ``limit``, in the
        order they were found. This node is included if it has announced it.

        Stops at ``limit`` or when the lookup ends; a lookup that runs out
        of time returns what it found so far rather than raising.
        """
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise ValueError(f"limit must be a positive int, not {limit!r}")
        params = {"arg": cid, "num-providers": str(limit)}
        if timeout is not None:
            # The daemon's own limit: the reply streams the whole time, so a
            # read timeout alone never fires and the walk would run on.
            params["timeout"] = f"{timeout:g}s"
        resp = self._post(
            "routing/findprovs",
            params=params,
            stream=True,
            timeout=None if timeout is None else timeout + 10,
        )
        found: list[str] = []
        try:
            for line in resp.iter_lines():
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if event.get("Type") != 4:  # 4: a provider was found
                    continue
                for answer in event.get("Responses") or []:
                    peer = answer.get("ID")
                    if isinstance(peer, str) and peer and peer not in found:
                        found.append(peer)
                if len(found) >= limit:
                    break
        except requests.RequestException:
            pass  # out of time: what was found is still the answer
        finally:
            resp.close()
        return found[:limit]

    def mfs_add(self, cid: str, path: str, *, local_only: bool = False) -> None:
        """Put ``cid`` in this node's MFS at ``path``, making the folders on
        the way. Kept from garbage collection, and announced to the DHT by a
        daemon started with ``provide_strategy="mfs"``. Already there: fine.
        One this node does not have is looked for on the network, unless
        ``local_only``, which makes that an error at once."""
        folder = path.rsplit("/", 1)[0] or "/"
        self._post("files/mkdir", params={"arg": folder, "parents": "true"})
        try:
            params = [("arg", f"/ipfs/{cid}"), ("arg", path)]
            if local_only:
                params.append(("offline", "true"))
            self._post("files/cp", params=params)
        except IPFSOperationError as exc:
            if "already" not in str(exc).lower():
                raise

    def mfs_has(self, path: str) -> bool:
        """Is there anything at ``path`` in this node's MFS?"""
        try:
            self._post("files/stat", params={"arg": path, "hash": "true"}, timeout=60)
        except IPFSOperationError as exc:
            if "does not exist" in str(exc) or "not exist" in str(exc):
                return False
            raise
        return True

    def mfs_list(self, path: str) -> dict[str, str]:
        """What is in a folder of MFS: each name, and the CID it is. Empty if
        there is no such folder."""
        try:
            found = self._post(
                "files/ls", params={"arg": path, "long": "true"}, timeout=60
            ).json()
        except IPFSOperationError as exc:
            if "does not exist" in str(exc):
                return {}
            raise
        return {e["Name"]: e["Hash"] for e in found.get("Entries") or []}

    def mfs_remove(self, path: str) -> None:
        """Take ``path`` out of this node's MFS. Not there: fine."""
        try:
            self._post("files/rm", params={"arg": path, "recursive": "true"})
        except IPFSOperationError as exc:
            if "does not exist" not in str(exc).lower() and "not exist" not in str(exc).lower():
                raise

    def block_exists(self, cid: str) -> bool:
        # offline=true is critical: without it, Kubo will try to fetch the
        # block from the swarm if it isn't local, which can hang for the
        # full timeout and contradicts what exists() promises.
        try:
            self._post(
                "block/stat",
                params={"arg": cid, "offline": "true"},
                timeout=5,
            )
            return True
        except (IPFSOperationError, requests.exceptions.Timeout):
            return False

    def discard(self, cid: str, *, timeout: float | None = 60) -> None:
        """Delete an object's blocks from the repository now.

        Garbage collection does this for everything unpinned, in its own
        time; this does it for one object at once. Blocks that are pinned,
        or that this node does not have, are left as they are. A file added
        in place is not touched: only the repository's record of it goes.
        """
        # offline: what is being listed is what this node has, and a block
        # it lacks must not be fetched in order to be deleted.
        listed = self._post(
            "refs",
            params={
                "arg": cid,
                "recursive": "true",
                "unique": "true",
                "offline": "true",
            },
            timeout=timeout,
        )
        blocks = [cid]
        for line in listed.text.splitlines():
            if line.strip():
                ref = json.loads(line).get("Ref")
                if ref:
                    blocks.append(ref)
        for chunk in _chunked(blocks, _PIN_BATCH_SIZE):
            params = [("arg", c) for c in chunk]
            # force: a block already gone is not an error
            params.append(("force", "true"))
            self._post("block/rm", params=params, timeout=timeout)

    def repo_gc(self, *, timeout: float | None = None) -> None:
        self._post("repo/gc", timeout=timeout)

    def swarm_peers(self) -> list[str]:
        resp = self._post("swarm/peers", timeout=10).json()
        result = []
        for p in resp.get("Peers", []) or []:
            addr = p.get("Addr", "")
            peer = p.get("Peer", "")
            if peer and "/p2p/" not in addr:
                addr = f"{addr}/p2p/{peer}"
            if addr:
                result.append(addr)
        return result

    def swarm_connect(self, multiaddrs: str | Iterable[str]) -> None:
        for addr in _as_str_list(multiaddrs):
            self._post("swarm/connect", params={"arg": addr}, timeout=30)

    def my_addrs(self) -> list[str]:
        resp = self._post("id", timeout=5).json()
        return resp.get("Addresses", []) or []

    def peer_id(self) -> str:
        """This node's peer ID: the name other nodes dial it by."""
        return str(self._post("id", timeout=5).json()["ID"])

    # ---------------- peer-to-peer streams ----------------
    #
    # A stream is a private, encrypted pipe between two IPFS nodes, carried by
    # the daemons and reaching nodes behind home routers the way IPFS itself
    # does. One side listens, the other forwards:
    #
    #   A: stream_listen("chat", 9001)        # peers' "chat" streams -> my port 9001
    #   B: stream_forward("chat", 9002, A_id) # my port 9002 -> A's "chat" listener
    #
    # after which B's program connects to 127.0.0.1:9002 and is talking to A's
    # program on 127.0.0.1:9001. The daemon must have been started with
    # ``streams=True``.
    #
    # The listening side is NOT told which peer connected: a program that
    # cares who it is talking to must check that itself (signatures). The
    # forwarding side does know -- it reaches the peer it named, or nobody.

    def stream_listen(self, name: str, port: int, *, say_who: bool = False) -> None:
        """Send peers' streams called `name` to this machine's local `port`.

        With `say_who`, each starts with one line more: the peer ID of whoever
        opened it, which libp2p has checked, and a newline.
        """
        address = f"/ip4/127.0.0.1/tcp/{port}"
        self._stream("p2p/listen", name, address, report_peer=say_who)

    def stream_forward(self, name: str, port: int, peer_id: str) -> None:
        """Make local `port` a pipe to `peer_id`'s listener called `name`."""
        if not peer_id or "/" in peer_id:
            raise IPFSOperationError(f"not a peer ID: {peer_id!r}")
        self._stream(
            "p2p/forward", name, f"/ip4/127.0.0.1/tcp/{port}", f"/p2p/{peer_id}"
        )

    def stream_close(self, name: str | None = None, *, port: int | None = None) -> None:
        """Close every listener and forward called `name`, or all of them.

        With `port`, close only the forward that was given that local port.
        """
        params: list[tuple[str, Any]] = []
        if name is not None:
            params.append(("protocol", _stream_protocol(name)))
        if port is not None:
            params.append(("listen-address", f"/ip4/127.0.0.1/tcp/{port}"))
        if not params:
            params.append(("all", "true"))
        self._post("p2p/close", params=params, timeout=10)

    # ---------------- topics: publish and listen ----------------
    #
    # A topic is a name many nodes can publish to and listen on at once
    # (libp2p pubsub). What one publishes reaches the nodes listening to that
    # topic that it is connected to, directly or through others listening.
    # Nothing is stored: a node that starts listening later has missed it.
    # The daemon must have been started with ``topics=True``.

    def topic_publish(self, topic: str, data: bytes) -> None:
        """Send `data` to every node listening on `topic`."""
        try:
            self._post(
                "pubsub/pub",
                params={"arg": _topic_arg(topic)},
                files={"file": ("data", bytes(data))},
                timeout=30,
            )
        except IPFSOperationError as exc:
            raise _topics_off(exc) from exc

    def topic_listen(self, topic: str, on_message: Any) -> Any:
        """Call `on_message(data, sender)` for each message on `topic`.

        `data` is the bytes published; `sender` is the peer ID of the node
        that published them. Returns a function; call it to stop. Runs on a
        thread of its own, and listens again if the daemon restarts.
        """
        arg = _topic_arg(topic)
        # Ask something quick first, so that a daemon without topics fails
        # loudly here rather than quietly on a background thread. (The
        # subscription itself answers nothing until a message arrives.)
        try:
            self._post("pubsub/ls", timeout=10)
        except IPFSOperationError as exc:
            raise _topics_off(exc) from exc
        stopped = threading.Event()
        # The subscription is one long reply that only ends when its socket
        # does, so it has a connection of its own that stop() can shut.
        host, port = self._host, self._port
        current: list[Any] = [None]

        def work() -> None:
            wait = 1.0
            while not stopped.is_set():
                conn = http.client.HTTPConnection(host, port)
                current[0] = conn
                try:
                    conn.request("POST", f"/api/v0/pubsub/sub?arg={arg}")
                    resp = conn.getresponse()
                    if resp.status == 200:
                        wait = 1.0
                        while line := resp.readline():
                            if stopped.is_set():
                                return
                            try:
                                message = json.loads(line)
                                data = _from_multibase(message["data"])
                                sender = str(message.get("from", ""))
                            except (ValueError, KeyError, TypeError):
                                continue
                            try:
                                on_message(data, sender)
                            except Exception:
                                logger.exception("on_message raised")
                except (OSError, http.client.HTTPException):
                    pass  # daemon gone or connection cut: try again below
                finally:
                    conn.close()
                stopped.wait(wait)
                wait = min(wait * 2, 30.0)

        threading.Thread(target=work, daemon=True, name="basic_ipfs_topic").start()

        def stop() -> None:
            stopped.set()
            sock = getattr(current[0], "sock", None)
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        return stop

    def _stream(
        self, endpoint: str, name: str, *addrs: str, report_peer: bool = False
    ) -> None:
        params = [("arg", _stream_protocol(name)), *(("arg", a) for a in addrs)]
        if report_peer:
            params.append(("report-peer-id", "true"))
        try:
            self._post(endpoint, params=params, timeout=30)
        except IPFSOperationError as exc:
            if "libp2p stream mounting not enabled" in str(exc).lower():
                raise IPFSOperationError(
                    "peer-to-peer streams are off for this daemon: start it "
                    "with IPFSManager(streams=True)"
                ) from exc
            raise

    def status(self) -> StatusDict:
        ver = self._post("version", timeout=5).json()
        id_info = self._post("id", timeout=5).json()
        repo_stat = self._post("repo/stat", timeout=10).json()
        pins = self._post("pin/ls", params={"type": "recursive"}, timeout=10).json()
        return {
            "peer_id": id_info.get("ID"),
            "agent_version": ver.get("Version"),
            "repo_size_bytes": repo_stat.get("RepoSize"),
            "num_objects": repo_stat.get("NumObjects"),
            "pinned_cids": len(pins.get("Keys", {})),
            "addresses": id_info.get("Addresses", []) or [],
        }


# ---------------------------------------------------------------------------
# Module-level singleton — lazy-started on first use
# ---------------------------------------------------------------------------

_manager: IPFSManager | None = None
_start_lock = threading.Lock()
_atexit_registered = False


def _atexit_stop() -> None:
    """Module-scoped atexit handler — always stops the *current* manager.

    Registered exactly once per process so a long-running supervisor that
    cycles stop()/start() many times does not accumulate dead bound-method
    references on the atexit chain.
    """
    global _manager
    if _manager is not None:
        try:
            _manager.stop()
        except Exception:
            pass
        _manager = None


def _ensure_atexit_registered() -> None:
    global _atexit_registered
    if not _atexit_registered:
        atexit.register(_atexit_stop)
        _atexit_registered = True


def _get_manager() -> IPFSManager:
    global _manager
    if _manager is None:
        with _start_lock:
            if _manager is None:
                m = IPFSManager()
                m.start()
                # Publish only after start() completes, so other threads
                # never observe a half-initialised manager.
                _manager = m
    return _manager


# ---------------------------------------------------------------------------
# Public API — the functions you actually call
# ---------------------------------------------------------------------------


def add(
    source: str | bytes | os.PathLike[str],
    provide: bool = True,
    *,
    timeout: float | None = None,
    chunker: str | None = None,
    cid_version: int = 1,
    raw_leaves: bool | None = None,
) -> str:
    """Add a file (path or bytes) to IPFS and pin it. Returns the CID.

    ``provide=False`` asks Kubo not to announce it. Kubo 0.40 ignores that
    and announces by its ``Provide.Strategy``, which by default is every
    block it holds: to keep content out of the DHT, run the daemon with
    ``provide_strategy="mfs"`` and list only what is to be announced
    (``mfs_add``).

    ``timeout`` (seconds) bounds the upload. Default ``None`` waits as
    long as the daemon needs (right for huge files).

    ``chunker`` (e.g. ``"size-1048576"``), ``cid_version`` and
    ``raw_leaves`` all change the resulting CID. Leave them unset to keep
    Kubo's defaults (CIDv1, as before); set them when you store CIDs and
    need them reproducible regardless of a future default.
    """
    return _get_manager().add(
        source,
        provide=provide,
        timeout=timeout,
        chunker=chunker,
        cid_version=cid_version,
        raw_leaves=raw_leaves,
    )


def announce(
    source: str | bytes | os.PathLike[str],
    provide: bool = True,
    *,
    timeout: float | None = None,
) -> str:
    """Add a file (path or bytes) to IPFS without pinning. Returns the CID.

    Content is available on the network but may be garbage-collected unless
    pinned later. ``provide=False``: see :func:`add`.
    ``timeout`` (seconds) bounds the upload; default is no timeout.
    """
    return _get_manager().announce(source, provide=provide, timeout=timeout)


_GET_TIMEOUT_DEFAULT = object()


@overload
def get(
    cid: str,
    *,
    timeout: Any = ...,
    max_bytes: int | None = ...,
    offset: int | None = ...,
    length: int | None = ...,
) -> bytes: ...
@overload
def get(
    cid: str,
    output_path: str | os.PathLike[str],
    *,
    timeout: Any = ...,
    max_bytes: int | None = ...,
    offset: int | None = ...,
    length: int | None = ...,
) -> None: ...


def get(
    cid: str,
    output_path: str | os.PathLike[str] | None = None,
    *,
    timeout: Any = _GET_TIMEOUT_DEFAULT,
    max_bytes: int | None = -1,
    offset: int | None = None,
    length: int | None = None,
) -> bytes | None:
    """Retrieve content by CID, or a byte range of it.

    Returns bytes unless ``output_path`` is given (then writes to disk and
    returns ``None``).

    ``timeout`` (seconds) bounds how long the daemon may spend fetching the
    content. The default uses ``basic_ipfs.DEFAULT_GET_TIMEOUT`` (300 s
    out of the box) so an unreachable CID raises rather than hanging the
    calling thread forever. Pass an explicit ``timeout=None`` to opt
    out and wait indefinitely.

    ``max_bytes`` caps the size of the in-memory return value. The default
    sentinel ``-1`` uses ``basic_ipfs.MAX_GET_BYTES`` (256 MB out of the
    box). Pass ``None`` to opt out of the cap entirely (e.g. a CLI tool
    that's fine letting the OS OOM-kill it). Ignored when ``output_path``
    is set — streaming to disk is unbounded by design.

    ``offset`` / ``length`` return only that byte range (``length`` past the
    end is truncated by the daemon). The daemon still fetches whole blocks
    to serve it, so a small range of a large chunked object can cost several
    blocks of transfer.
    """
    effective_timeout = (
        DEFAULT_GET_TIMEOUT if timeout is _GET_TIMEOUT_DEFAULT else timeout
    )
    # Forwarded only when given, so a manager written against the
    # range-less cat() signature keeps working for range-less reads.
    ranged: dict[str, Any] = {}
    if offset is not None:
        ranged["offset"] = offset
    if length is not None:
        ranged["length"] = length
    return _get_manager().cat(
        cid, output_path, timeout=effective_timeout, max_bytes=max_bytes, **ranged
    )


def pin(cids: str | Iterable[str], *, timeout: float | None = None) -> None:
    """Recursively pin one or many CIDs so they are never garbage-collected.

    Accepts a single CID string or any iterable of CID strings.
    ``timeout`` (seconds) bounds each batch HTTP call to the daemon.
    """
    _get_manager().pin_add(cids, timeout=timeout)


def unpin(cids: str | Iterable[str], *, timeout: float | None = None) -> None:
    """Unpin one or many CIDs. Accepts a single CID string or any iterable.

    Idempotent — already-unpinned CIDs are silently skipped.
    ``timeout`` (seconds) bounds each batch HTTP call to the daemon.
    """
    _get_manager().pin_rm(cids, timeout=timeout)


def get_all_pins() -> list[str]:
    """Return a list of all currently pinned CIDs (recursive pins only)."""
    return _get_manager().pin_ls()


def is_pinned(cid: str) -> bool:
    """Return True if cid has a recursive pin (matches get_all_pins())."""
    return _get_manager().pin_check(cid)


def exists(cid: str) -> bool:
    """Return True if cid is available in the local node."""
    return _get_manager().block_exists(cid)


def garbage_collection(*, timeout: float | None = None) -> None:
    """Trigger Kubo GC, freeing storage used by unpinned content.

    ``timeout`` (seconds) bounds the GC call; default is no timeout
    because GC over a large repo is legitimately slow.
    """
    _get_manager().repo_gc(timeout=timeout)


def add_folder(
    path: str | os.PathLike[str],
    *,
    hidden: bool = False,
    timeout: float | None = None,
) -> str:
    """Add a directory to IPFS recursively and pin it. Returns the root CID.

    Hidden entries (dot-prefixed files and directories, e.g. ``.DS_Store``,
    ``.git``) are skipped by default, matching ``ipfs add -r``. This keeps
    the CID stable across platforms — a macOS folder littered with Finder
    metadata hashes the same as the clean tree on Linux — and avoids
    publishing junk. Pass ``hidden=True`` to include them (e.g. a static
    site that needs ``.well-known/``).

    ``timeout`` (seconds) bounds the upload; default is no timeout.
    """
    return _get_manager().add_folder(path, hidden=hidden, timeout=timeout)


def compute_cid_locally(
    source: str | bytes | os.PathLike[str],
    *,
    timeout: float | None = None,
) -> str:
    """Return the CID a file or bytes payload *would* have, without
    publishing anything.

    Chunks and hashes the data using Kubo's ``add --only-hash`` mode:
    no block is written to the repo, no pin is created, no provider
    record is announced to the DHT, no peer ever learns the CID exists.
    Useful for previewing the CID of content you have not yet decided
    to publish.

    Note: this routes through the local Kubo daemon's HTTP API, so the
    daemon must be running (and the binary must be installed). It does
    not by itself initiate any IPFS-network traffic — Kubo computes the
    CID locally and never advertises it. ``timeout`` (seconds) bounds
    the local hash computation; default is no timeout.

    Output matches what ``add()`` / ``announce()`` would return for the
    same bytes (CIDv1, default chunker).
    """
    return _get_manager().compute_cid_locally(source, timeout=timeout)


def peers() -> list[str]:
    """Return the full multiaddrs of all currently connected peers."""
    return _get_manager().swarm_peers()


def connect_to_node(multiaddress: str) -> None:
    """Connect to a peer by multiaddr (e.g. /ip4/1.2.3.4/tcp/4001/p2p/12D3KooW...)."""
    _get_manager().swarm_connect(multiaddress)


def connect_to_nodes(multiaddresses: Iterable[str]) -> None:
    """Connect to multiple peers. Errors raise on the first failed address."""
    _get_manager().swarm_connect(multiaddresses)


def my_node_multiaddress() -> tuple[str | None, str | None]:
    """Return (ipv4_multiaddr, ipv6_multiaddr) for this node.

    Filters out loopback and link-local addresses and prefers public IPs.
    Either value may be None if that address family isn't available.
    Both strings are in the exact format connect_to_node() accepts.
    """
    all_addrs = _get_manager().my_addrs()
    scored = [(a, _addr_score(a)) for a in all_addrs]
    usable = [(a, s) for a, s in scored if s >= 0]

    ipv4 = next(
        (a for a, _ in sorted(
            ((a, s) for a, s in usable if a.startswith("/ip4/")),
            key=lambda x: x[1], reverse=True,
        )),
        None,
    )
    ipv6 = next(
        (a for a, _ in sorted(
            ((a, s) for a, s in usable if a.startswith("/ip6/")),
            key=lambda x: x[1], reverse=True,
        )),
        None,
    )
    return ipv4, ipv6


def status() -> StatusDict:
    """Return peer ID, repo size, pinned count, etc."""
    return _get_manager().status()


def start() -> None:
    """Explicitly start the daemon. Also happens lazily on the first call."""
    _get_manager()


def stop() -> None:
    """Explicitly stop the daemon. Also happens automatically on process exit."""
    global _manager
    with _start_lock:
        if _manager is not None:
            _manager.stop()
            _manager = None


class Node:
    """Context manager: start on enter, stop on exit."""

    def __enter__(self) -> Node:
        start()
        return self

    def __exit__(self, *_: Any) -> None:
        stop()


# Lowercase alias kept permanently for the documented `with basic_ipfs.node():` form.
node = Node


# ---------------------------------------------------------------------------
# Private network support
#
# By default every IPFS node joins the *public* IPFS network: anyone can
# connect to you, and your CIDs are discoverable by the whole world.
#
# A private network changes this completely. Every node in your group shares
# a secret 256-bit key stored in a file called `swarm.key` inside the IPFS
# repo. When Kubo starts with that file present it enters isolation mode:
#
#   - It will ONLY complete the libp2p handshake with peers that present the
#     same key. Peers without it are silently dropped before any data is
#     exchanged — they can't even tell a node is there.
#   - It does NOT join the public DHT. Your group maintains its own private
#     routing table. The outside world cannot discover your peers or CIDs.
#   - XSalsa20 stream encryption is applied on top of every connection using
#     the shared key, so traffic between members is also encrypted in transit.
#
# The practical result: connect_to_nodes() + a shared swarm key gives you a
# completely isolated peer-to-peer network. Only nodes you give the key to
# can participate — this is your private DHT.
#
# ── How to set up a private network ─────────────────────────────────────────
#
# One node (the "founder") runs this BEFORE starting the daemon:
#
#     import basic_ipfs
#     key = basic_ipfs.create_private_network()  # generates key, writes swarm.key
#     basic_ipfs.start()                         # daemon starts in isolation mode
#     ipv4, ipv6 = basic_ipfs.my_node_multiaddress()
#     print(key)    # share this secret string with trusted nodes
#     print(ipv4)   # share your address so they can connect to you
#
# Every other node runs this BEFORE starting their daemon:
#
#     import basic_ipfs
#     basic_ipfs.join_private_network("<key from founder>")
#     basic_ipfs.start()
#     basic_ipfs.connect_to_node("<founder's ipv4 or ipv6 multiaddr>")
#     # now fully peered — content flows directly between members
#
# IMPORTANT: swarm.key must exist before `ipfs daemon` launches. These
# functions raise IPFSError if called while the daemon is already running.
# ---------------------------------------------------------------------------


def _swarm_key_path() -> Path:
    # Kubo looks for swarm.key directly inside $IPFS_PATH (the repo root).
    return _get_repo_path() / "swarm.key"


def _write_swarm_key(key_hex: str) -> None:
    # The swarm.key file format is defined by go-libp2p-pnet. It is a
    # three-line text file:
    #
    #   /key/swarm/psk/1.0.0/  ← protocol identifier — must be this exact string
    #   /base16/               ← encoding of the key material — base16 = hex
    #   <64 hex chars>         ← 32 random bytes = 256-bit key
    #
    # Kubo reads this at startup and refuses connections from any peer whose
    # swarm.key does not contain the same 64 hex chars.
    path = _swarm_key_path()
    if os.name == "posix":
        _secure_mkdir(path.parent, mode=0o700)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
    body = f"/key/swarm/psk/1.0.0/\n/base16/\n{key_hex}\n"
    if os.name == "posix":
        # Atomic create with mode 0o600 — closes the TOCTOU window between
        # write_text() and chmod() that would otherwise leak this credential
        # to any local user during the umask gap. swarm.key is a 256-bit
        # symmetric secret; a single read leaks permanent network access.
        _secure_write_text(path, body, mode=0o600)
    else:
        path.write_text(body)


def _swarm_key_warn_if_world_readable() -> None:
    if os.name != "posix":
        return
    path = _swarm_key_path()
    if not path.exists():
        return
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        return
    if mode & 0o077:
        logger.warning(
            "swarm.key at %s is readable by other users (mode 0o%o). "
            "Run: chmod 600 %s", path, mode, path,
        )


def _daemon_is_running() -> bool:
    return _manager is not None and getattr(_manager, "_initialised", False)


def create_private_network() -> str:
    """Create a new private IPFS network by generating a random swarm key.

    Writes swarm.key to the repo so that when the daemon starts it will only
    accept connections from peers that share the same key.

    Returns the key as a 64-character hex string. Share this string (securely)
    with every node that should join your network — they pass it to
    join_private_network() before starting their daemon.

    Must be called BEFORE start() / the first IPFS operation.
    Safe to call multiple times — overwrites any existing swarm.key.
    """
    if _daemon_is_running():
        raise IPFSError(
            "Cannot write swarm.key while the daemon is running. "
            "Call create_private_network() before start() or any IPFS operation."
        )
    # os.urandom uses the OS CSPRNG (e.g. /dev/urandom on Linux, CryptGenRandom
    # on Windows) — safe for generating cryptographic key material.
    key_hex = os.urandom(32).hex()  # 32 bytes → 64 hex chars → 256-bit key
    _write_swarm_key(key_hex)
    logger.info("Private network swarm key written to %s", _swarm_key_path())
    return key_hex


def join_private_network(key: str) -> None:
    """Join an existing private network using a swarm key from another node.

    key: the 64-character hex string returned by create_private_network() on
         the founder's node. Treat it like a password — anyone with this key
         can join your network.

    Writes swarm.key to the repo so that when the daemon starts it will only
    accept connections from peers sharing the same key.

    Must be called BEFORE start() / the first IPFS operation.
    """
    if _daemon_is_running():
        raise IPFSError(
            "Cannot write swarm.key while the daemon is running. "
            "Call join_private_network() before start() or any IPFS operation."
        )
    key = key.strip().lower()
    # Validate: must be exactly 64 lowercase hex characters (32 bytes).
    if len(key) != 64 or not all(c in "0123456789abcdef" for c in key):
        raise ValueError(
            "key must be a 64-character hex string, as returned by "
            "create_private_network(). "
            f"Got {len(key)!r} characters."
        )
    _write_swarm_key(key)
    logger.info("Private network swarm key written to %s", _swarm_key_path())


def get_private_network_key() -> str | None:
    """Return this node's swarm key as a hex string, or None if not configured.

    Use this to retrieve the key from the founder node so you can share it
    with new members who need to call join_private_network().
    """
    path = _swarm_key_path()
    if not path.exists():
        return None
    for line in path.read_text().splitlines():
        line = line.strip()
        # The key line is the only line that doesn't start with '/'.
        if line and not line.startswith("/"):
            return line
    return None


def is_private_network() -> bool:
    """Return True if this node is configured to run as a private network."""
    return _swarm_key_path().exists()


def rotate_identity(oldkey_name: str = "previous-self") -> str:
    """Generate a new libp2p keypair, severing peer-ID linkability with prior runs.

    The old key is preserved under ``oldkey_name`` (default
    ``"previous-self"``) inside the keystore so it can be exported if you
    ever need to re-sign IPNS records published under the old identity.
    Pins, config, and ``swarm.key`` are untouched.

    The daemon must NOT be running. Call before the first IPFS operation,
    or stop a running daemon first (Python process exit stops it cleanly).

    Returns the new peer ID. Raises :class:`IPFSError` if the daemon is
    running, the repo is missing, or the underlying ``ipfs key rotate``
    fails.
    """
    if _daemon_is_running():
        raise IPFSError(
            "Cannot rotate identity while the daemon is running. "
            "Stop it first (let the Python process exit, or call stop())."
        )
    repo = _get_repo_path()
    if not (repo / "config").exists():
        raise IPFSError(
            f"No IPFS repo at {repo}. rotate_identity() requires an existing "
            "repo — run an operation once to initialise it, then rotate."
        )
    binary = _find_or_install_kubo()
    env = os.environ.copy()
    env["IPFS_PATH"] = str(repo)
    try:
        subprocess.run(
            [
                str(binary), "key", "rotate",
                f"--oldkey={oldkey_name}",
                "--type=ed25519",
            ],
            env=env, check=True, capture_output=True, text=True, timeout=30,
        )
    except subprocess.CalledProcessError as exc:
        raise IPFSError(
            f"Failed to rotate identity: {exc.stderr.strip()}"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise IPFSError("`ipfs key rotate` timed out after 30s.") from exc
    try:
        config = json.loads((repo / "config").read_text())
        new_id: str = config["Identity"]["PeerID"]
    except (OSError, KeyError, json.JSONDecodeError) as exc:
        raise IPFSError(f"Could not read new PeerID after rotation: {exc}") from exc
    logger.info(
        "Identity rotated. New peer ID: %s. Old key preserved as %r.",
        new_id, oldkey_name,
    )
    return new_id


def lockdown_mode() -> None:
    """Configure this node to never talk to the public IPFS network.

    Sets, on the on-disk repo:

    - ``Routing.Type = "none"`` — no DHT participation, no provider records.
    - ``Bootstrap = []`` — no auto-dial of Protocol Labs / Cloudflare nodes.
    - ``Swarm.Addresses`` restricted to loopback (``127.0.0.1`` + ``::1``).
    - ``Gateway.NoFetch = true`` — local gateway will not fetch remote CIDs.

    Call BEFORE :func:`start` / the first IPFS operation. The repo must
    already exist (run any operation once to initialise it, or call
    :func:`create_private_network` first if you want a private network
    overlaid).

    This is the right starting point for: encrypted-content stores, local
    caches, air-gapped pipelines, or any workflow where contacting third
    parties is unacceptable.
    """
    if _daemon_is_running():
        raise IPFSError(
            "Cannot apply lockdown_mode while the daemon is running. "
            "Call lockdown_mode() before start() / the first IPFS operation."
        )
    repo = _get_repo_path()
    if not (repo / "config").exists():
        raise IPFSError(
            f"No IPFS repo at {repo}. lockdown_mode() requires an existing "
            "repo — run an operation once to initialise it, or call "
            "create_private_network() first."
        )
    binary = _find_or_install_kubo()
    env = os.environ.copy()
    env["IPFS_PATH"] = str(repo)

    settings: list[tuple[list[str], str]] = [
        (["config", "Routing.Type", "none"], "Routing.Type"),
        (["config", "--json", "Bootstrap", "[]"], "Bootstrap"),
        (
            [
                "config", "--json", "Addresses.Swarm",
                json.dumps(["/ip4/127.0.0.1/tcp/4001", "/ip6/::1/tcp/4001"]),
            ],
            "Addresses.Swarm",
        ),
        (["config", "--json", "Gateway.NoFetch", "true"], "Gateway.NoFetch"),
    ]
    for argv, label in settings:
        try:
            subprocess.run(
                [str(binary), *argv],
                env=env, check=True, capture_output=True, text=True, timeout=15,
            )
        except subprocess.CalledProcessError as exc:
            raise IPFSError(
                f"Failed to set {label} during lockdown_mode: {exc.stderr.strip()}"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise IPFSError(
                f"Timed out setting {label} during lockdown_mode."
            ) from exc
    logger.info("lockdown_mode applied — node will not talk to public IPFS.")


# ---------------------------------------------------------------------------
# Long-name aliases — so code written against OpenMarket-Desktop's
# ipfs_manager.py keeps working after `pip install basic-ipfs`
# ---------------------------------------------------------------------------

add_to_ipfs = add
announce_to_ipfs = announce
get_from_ipfs = get
ipfs_pin = pin
ipfs_stop_pinning = unpin
get_pinned_cids = get_all_pins
start_ipfs_node = start
stop_ipfs_node = stop
get_ipfs_status = status

__all__ = [
    # short API
    "add", "announce", "add_folder", "compute_cid_locally",
    "get", "pin", "unpin", "get_all_pins", "is_pinned",
    "exists", "garbage_collection",
    "peers", "connect_to_node", "connect_to_nodes", "my_node_multiaddress",
    "create_private_network", "join_private_network",
    "get_private_network_key", "is_private_network",
    "rotate_identity", "lockdown_mode",
    "status", "start", "stop", "Node", "node",
    # long aliases
    "add_to_ipfs", "announce_to_ipfs", "get_from_ipfs", "ipfs_pin", "ipfs_stop_pinning",
    "get_pinned_cids", "start_ipfs_node", "stop_ipfs_node", "get_ipfs_status",
    # exceptions
    "IPFSError", "IPFSBinaryNotFound", "IPFSDaemonTimeout", "IPFSOperationError",
    "IPFSPortInUse", "IPFSRepoLocked", "IPFSRepoCorrupt",
    # types
    "StatusDict",
    # power-user internals
    "IPFSManager",
    "install_binary",
]

# Annotations are lazy (PEP 563), so these names exist only for type checkers
# and don't need to live in the module namespace at runtime. Hide them so
# `basic_ipfs.<TAB>` doesn't surface them. (Path / TypedDict / overload are
# kept — they're used at runtime.)
del Any, Iterable, Mapping
