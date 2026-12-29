#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-PABL-FB-NonCommercial
"""Streaming Android A/B OTA payload.bin extractor for remote HTTP(S) ZIPs and local files.

Designed to extract lightweight firmware images (such as uefi, vendor_boot, xbl_config,
boot, init_boot, dtbo, vbmeta, abl, xbl) or ultra-minimal seed inputs (uefi.elf +
stock_dtb.dtb via sparse vendor_boot DTB range reads) directly from multi-gigabyte
Android OTA recovery ZIPs over HTTP Range requests without downloading the full ROM.

Supports:
1. Remote HTTP/HTTPS URLs pointing to an A/B OTA .zip (with uncompressed STORE
   payload.bin) or a raw payload.bin file;
2. Local A/B OTA .zip files or unpacked payload.bin files;
3. Concurrent chunked HTTP Range downloading with Keep-Alive reuse and automatic
   retries (critical for per-connection throttled CDNs such as Xiaomi MIUI/HyperOS);
4. Pure-Python protobuf decoding of DeltaArchiveManifest (zero third-party
   dependencies required) with full per-operation and full-partition SHA-256 checks;
5. Direct handoff to scripts/extract_dxe.py (--device / --export-seed) to build
   verified DXE middleware and deterministic minimal seed bundles in one command.
"""

from __future__ import annotations

import argparse
import base64
import bz2
import concurrent.futures
import hashlib
import http.client
import lzma
import os
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Sequence

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

PAYLOAD_MAGIC = b"CrAU"
PAYLOAD_VERSION_2 = 2
FDT_MAGIC = 0xD00DFEED
VNDRBOOT_MAGIC = b"VNDRBOOT"

ZIP_EOCD_SIG = b"PK\x05\x06"
ZIP64_LOC_SIG = b"PK\x06\x07"
ZIP64_EOCD_SIG = b"PK\x06\x06"
ZIP_CDH_SIG = b"PK\x01\x02"
ZIP_LFH_SIG = b"PK\x03\x04"

# Android update_metadata.proto InstallOperation.Type
OP_REPLACE = 0
OP_REPLACE_BZ = 1
OP_MOVE = 2
OP_BSDIFF = 3
OP_SOURCE_COPY = 4
OP_SOURCE_BSDIFF = 5
OP_ZERO = 6
OP_DISCARD = 7
OP_REPLACE_XZ = 8
OP_PUFFDIFF = 9
OP_BROTLI_BSDIFF = 10
OP_LZ4DIFF_BSDIFF = 11
OP_LZ4DIFF_PUFFDIFF = 12
OP_ZSTD = 14

OP_TYPE_NAMES: dict[int, str] = {
    OP_REPLACE: "REPLACE",
    OP_REPLACE_BZ: "REPLACE_BZ",
    OP_MOVE: "MOVE",
    OP_BSDIFF: "BSDIFF",
    OP_SOURCE_COPY: "SOURCE_COPY",
    OP_SOURCE_BSDIFF: "SOURCE_BSDIFF",
    OP_ZERO: "ZERO",
    OP_DISCARD: "DISCARD",
    OP_REPLACE_XZ: "REPLACE_XZ",
    OP_PUFFDIFF: "PUFFDIFF",
    OP_BROTLI_BSDIFF: "BROTLI_BSDIFF",
    OP_LZ4DIFF_BSDIFF: "LZ4DIFF_BSDIFF",
    OP_LZ4DIFF_PUFFDIFF: "LZ4DIFF_PUFFDIFF",
    OP_ZSTD: "ZSTD",
}

SUPPORTED_FULL_OPS = frozenset({
    OP_REPLACE,
    OP_REPLACE_BZ,
    OP_ZERO,
    OP_DISCARD,
    OP_REPLACE_XZ,
    OP_ZSTD,
})

PRESET_DXE: tuple[str, ...] = (
    "uefi",
    "vendor_boot",
)

PRESET_ADAPTATION: tuple[str, ...] = (
    "uefi",
    "xbl_config",
    "boot",
    "init_boot",
    "vendor_boot",
    "dtbo",
    "vbmeta",
    "vbmeta_system",
    "abl",
    "xbl",
    "pvmfw",
)

DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; PABL-FB-PayloadExtract/1.0)"
DEFAULT_WORKERS = 8
DEFAULT_CHUNK_SIZE = 256 * 1024
DEFAULT_COALESCE_GAP = 64 * 1024
DEFAULT_BATCH_BYTES = 16 * 1024 * 1024
DEFAULT_TIMEOUT = 20.0
DEFAULT_RETRIES = 6


class PayloadExtractError(RuntimeError):
    """Raised when a payload archive, HTTP range read, or integrity check fails."""


def is_http_url(value: str) -> bool:
    low = value.strip().lower()
    return low.startswith("http://") or low.startswith("https://")


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def format_bytes(num: int) -> str:
    if num >= 1024 ** 3:
        return f"{num / (1024 ** 3):.2f} GiB"
    if num >= 1024 ** 2:
        return f"{num / (1024 ** 2):.2f} MiB"
    if num >= 1024:
        return f"{num / 1024:.1f} KiB"
    return f"{num} B"


def _host_matches_no_proxy(host: str, no_proxy: str) -> bool:
    if not no_proxy.strip():
        return False
    host_l = host.lower().strip("[]")
    for raw_item in no_proxy.split(","):
        item = raw_item.strip().lower()
        if not item:
            continue
        if item == "*":
            return True
        if ":" in item and not item.startswith("["):
            item = item.split(":", 1)[0]
        if item.startswith("."):
            if host_l == item[1:] or host_l.endswith(item):
                return True
        elif host_l == item or host_l.endswith("." + item):
            return True
    return False


def _resolve_proxy_for_url(
    url: str,
    explicit_proxy: str | None,
    no_proxy: bool,
) -> str | None:
    if no_proxy:
        return None
    if explicit_proxy:
        return explicit_proxy.strip()
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    env_no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    if _host_matches_no_proxy(host, env_no_proxy):
        return None
    scheme = parsed.scheme.lower()
    if scheme == "https":
        return (
            os.environ.get("HTTPS_PROXY")
            or os.environ.get("https_proxy")
            or os.environ.get("ALL_PROXY")
            or os.environ.get("all_proxy")
            or None
        )
    return (
        os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
        or os.environ.get("ALL_PROXY")
        or os.environ.get("all_proxy")
        or None
    )


def _decompress_zstd(data: bytes) -> bytes:
    try:
        from compression import zstd as std_zstd  # type: ignore[attr-defined]

        return std_zstd.decompress(data)
    except ImportError:
        pass

    try:
        from backports import zstd as bp_zstd  # type: ignore[import-not-found]

        return bp_zstd.decompress(data)
    except ImportError:
        pass

    try:
        import zstandard  # type: ignore[import-not-found]

        dctx = zstandard.ZstdDecompressor()
        try:
            return dctx.decompress(data)
        except zstandard.ZstdError:
            import io

            with dctx.stream_reader(io.BytesIO(data)) as reader:
                return reader.read()
    except ImportError:
        pass

    try:
        import pyzstd  # type: ignore[import-not-found]

        return pyzstd.decompress(data)
    except ImportError:
        pass

    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        proc = subprocess.run(
            [zstd_bin, "-dc"],
            input=data,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout
        raise PayloadExtractError(
            f"zstd CLI decompression failed (rc={proc.returncode}): "
            f"{proc.stderr.decode('utf-8', 'replace').strip()}"
        )

    raise PayloadExtractError(
        "Encountered ZSTD payload operation (type 14), but no zstd decoder is available. "
        "Install 'backports.zstd' or 'zstandard', or ensure the 'zstd' CLI is in PATH."
    )


class ProgressTracker:
    """Thread-safe stderr progress reporter for network transfers."""

    def __init__(self, label: str, total_bytes: int, enabled: bool = True) -> None:
        self.label = label
        self.total_bytes = max(0, total_bytes)
        self.enabled = enabled and total_bytes > 0
        self.done_bytes = 0
        self._t0 = time.perf_counter()
        self._last_print = 0.0
        self._lock = threading.Lock()
        self._printed = False

    def add(self, nbytes: int) -> None:
        if not self.enabled:
            return
        now = time.perf_counter()
        with self._lock:
            self.done_bytes += nbytes
            if now - self._last_print < 0.25 and self.done_bytes < self.total_bytes:
                return
            self._last_print = now
            self._render_locked(now, final=False)

    def finish(self) -> None:
        if not self.enabled:
            return
        with self._lock:
            if self._printed or self.done_bytes > 0:
                self._render_locked(time.perf_counter(), final=True)

    def _render_locked(self, now: float, final: bool) -> None:
        elapsed = max(0.001, now - self._t0)
        speed = self.done_bytes / elapsed
        pct = min(100.0, (self.done_bytes * 100.0) / self.total_bytes) if self.total_bytes else 100.0
        rem = max(0, self.total_bytes - self.done_bytes)
        eta_s = (rem / speed) if speed > 1.0 else 0.0
        eta_str = f"{int(eta_s // 60):02d}:{int(eta_s % 60):02d}" if not final else "00:00"
        line = (
            f"\r[payload_extract] {self.label}: "
            f"{format_bytes(self.done_bytes)} / {format_bytes(self.total_bytes)} "
            f"({pct:5.1f}%) | {format_bytes(int(speed))}/s | ETA {eta_str}   "
        )
        sys.stderr.write(line + ("\n" if final else ""))
        sys.stderr.flush()
        self._printed = True


class ByteSource:
    """Abstract random-access byte range source."""

    def __init__(self) -> None:
        self.size: int = 0
        self.total_bytes_read: int = 0
        self.total_requests: int = 0
        self._stats_lock = threading.Lock()

    def _record_read(self, nbytes: int) -> None:
        with self._stats_lock:
            self.total_bytes_read += nbytes
            self.total_requests += 1

    def read_range(
        self,
        start: int,
        length: int,
        *,
        progress: ProgressTracker | None = None,
    ) -> bytes:
        raise NotImplementedError

    def read_ranges(
        self,
        ranges: Sequence[tuple[int, int]],
        *,
        workers: int = 1,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        progress: ProgressTracker | None = None,
    ) -> dict[tuple[int, int], bytes]:
        """Fetch multiple (start, length) byte spans, returning {span: bytes}."""
        raise NotImplementedError

    def close(self) -> None:
        pass

    def __enter__(self) -> "ByteSource":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class LocalFileSource(ByteSource):
    """Thread-safe local random-access file source."""

    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = path
        self._fp = path.open("rb")
        self.size = path.stat().st_size
        self._lock = threading.Lock()

    def read_range(
        self,
        start: int,
        length: int,
        *,
        progress: ProgressTracker | None = None,
    ) -> bytes:
        if length <= 0:
            return b""
        if start < 0 or start + length > self.size:
            raise PayloadExtractError(
                f"Local range [{start}, {start + length}) out of bounds for {self.path} (size={self.size})"
            )
        with self._lock:
            self._fp.seek(start)
            data = self._fp.read(length)
        if len(data) != length:
            raise PayloadExtractError(
                f"Short read from {self.path}: expected {length} bytes at {start}, got {len(data)}"
            )
        self._record_read(length)
        if progress is not None:
            progress.add(length)
        return data

    def read_ranges(
        self,
        ranges: Sequence[tuple[int, int]],
        *,
        workers: int = 1,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        progress: ProgressTracker | None = None,
    ) -> dict[tuple[int, int], bytes]:
        del workers, chunk_size
        out: dict[tuple[int, int], bytes] = {}
        for span in ranges:
            if span not in out:
                out[span] = self.read_range(span[0], span[1], progress=progress)
        return out

    def close(self) -> None:
        try:
            self._fp.close()
        except OSError:
            pass


class HttpRangeSource(ByteSource):
    """HTTP/HTTPS Range source with Keep-Alive pooling, redirects, proxy & parallel chunks."""

    def __init__(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        proxy: str | None = None,
        no_proxy: bool = False,
        timeout: float = DEFAULT_TIMEOUT,
        retries: int = DEFAULT_RETRIES,
        insecure: bool = False,
    ) -> None:
        super().__init__()
        self.original_url = url.strip()
        self.resolved_url = self.original_url
        self.proxy_arg = proxy
        self.no_proxy = no_proxy
        self.timeout = max(1.0, float(timeout))
        self.retries = max(1, int(retries))
        self.insecure = insecure

        self.headers: dict[str, str] = {"User-Agent": DEFAULT_USER_AGENT}
        if headers:
            self.headers.update(headers)

        self._ssl_ctx = ssl.create_default_context()
        if insecure:
            self._ssl_ctx.check_hostname = False
            self._ssl_ctx.verify_mode = ssl.CERT_NONE

        self._local = threading.local()
        self._conns_lock = threading.Lock()
        self._all_conns: list[http.client.HTTPConnection] = []
        self._url_lock = threading.Lock()

        self._probe_remote()

    def _get_resolved_url(self) -> str:
        with self._url_lock:
            return self.resolved_url

    def _set_resolved_url(self, new_url: str) -> None:
        with self._url_lock:
            self.resolved_url = new_url

    def _make_connection(
        self,
        parsed: urllib.parse.SplitResult,
        proxy_url: str | None,
    ) -> tuple[http.client.HTTPConnection, str, dict[str, str]]:
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise PayloadExtractError(f"Unsupported URL scheme: {parsed.scheme!r}")
        host = parsed.hostname
        if not host:
            raise PayloadExtractError(f"Invalid URL (missing hostname): {parsed.geturl()}")
        port = parsed.port or (443 if scheme == "https" else 80)
        req_path = parsed.path or "/"
        if parsed.query:
            req_path += "?" + parsed.query

        extra_headers: dict[str, str] = {}
        if not proxy_url:
            if scheme == "https":
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    host,
                    port,
                    timeout=self.timeout,
                    context=self._ssl_ctx,
                )
            else:
                conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
            return conn, req_path, extra_headers

        p = urllib.parse.urlsplit(proxy_url)
        pscheme = p.scheme.lower()
        if pscheme not in ("http", "https"):
            raise PayloadExtractError(
                f"Unsupported proxy scheme {p.scheme!r} (only http:// and https:// proxies are supported)"
            )
        phost = p.hostname
        if not phost:
            raise PayloadExtractError(f"Invalid proxy URL: {proxy_url!r}")
        pport = p.port or (443 if pscheme == "https" else 8080)

        proxy_auth_headers: dict[str, str] = {}
        if p.username is not None:
            user = urllib.parse.unquote(p.username)
            pwd = urllib.parse.unquote(p.password or "")
            token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
            proxy_auth_headers["Proxy-Authorization"] = f"Basic {token}"

        if scheme == "https":
            conn = http.client.HTTPSConnection(
                phost,
                pport,
                timeout=self.timeout,
                context=self._ssl_ctx,
            )
            conn.set_tunnel(host, port, headers=proxy_auth_headers or None)
            return conn, req_path, extra_headers

        conn = http.client.HTTPConnection(phost, pport, timeout=self.timeout)
        extra_headers.update(proxy_auth_headers)
        return conn, parsed.geturl(), extra_headers

    def _get_thread_conn(
        self,
        url: str,
    ) -> tuple[http.client.HTTPConnection, str, dict[str, str]]:
        parsed = urllib.parse.urlsplit(url)
        proxy_url = _resolve_proxy_for_url(url, self.proxy_arg, self.no_proxy)
        key = (parsed.scheme.lower(), parsed.hostname, parsed.port, proxy_url)

        cached = getattr(self._local, "conn_entry", None)
        if cached is not None and cached[0] == key:
            conn, _old_path, extra_hdrs = cached[1]
            req_path = parsed.path or "/"
            if parsed.query:
                req_path += "?" + parsed.query
            if proxy_url and parsed.scheme.lower() == "http":
                req_path = parsed.geturl()
            return conn, req_path, extra_hdrs

        self._drop_thread_conn()
        conn, req_path, extra_hdrs = self._make_connection(parsed, proxy_url)
        self._local.conn_entry = (key, (conn, req_path, extra_hdrs))
        with self._conns_lock:
            self._all_conns.append(conn)
        return conn, req_path, extra_hdrs

    def _drop_thread_conn(self) -> None:
        cached = getattr(self._local, "conn_entry", None)
        if cached is not None:
            conn = cached[1][0]
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn_entry = None

    def _raw_request(
        self,
        method: str,
        url: str,
        extra_headers: dict[str, str] | None = None,
        *,
        read_body: bool = True,
        expected_status: tuple[int, ...] = (200, 206),
        max_redirects: int = 8,
    ) -> tuple[int, dict[str, str], bytes, str]:
        cur_url = url
        for _redir in range(max_redirects + 1):
            conn, req_path, proxy_hdrs = self._get_thread_conn(cur_url)
            req_hdrs = dict(self.headers)
            req_hdrs["Connection"] = "keep-alive"
            req_hdrs.update(proxy_hdrs)
            if extra_headers:
                req_hdrs.update(extra_headers)
            conn.request(method, req_path, headers=req_hdrs)
            resp = conn.getresponse()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            status = resp.status

            if status in (301, 302, 303, 307, 308) and "location" in hdrs:
                try:
                    resp.read()
                except Exception:
                    self._drop_thread_conn()
                cur_url = urllib.parse.urljoin(cur_url, hdrs["location"])
                continue

            if status not in expected_status:
                # Close without draining a huge unexpected 200 body
                self._drop_thread_conn()
                return status, hdrs, b"", cur_url

            body = resp.read() if (read_body and method != "HEAD") else b""
            if hdrs.get("connection", "").lower() == "close":
                self._drop_thread_conn()
            return status, hdrs, body, cur_url

        raise PayloadExtractError(f"Too many HTTP redirects while accessing {url}")

    def _probe_remote(self) -> None:
        last_err: Exception | None = None
        for attempt in range(self.retries):
            try:
                status, hdrs, _body, final_url = self._raw_request(
                    "HEAD",
                    self.original_url,
                    read_body=False,
                    expected_status=(200, 206),
                )
                if status in (200, 206) and hdrs.get("content-length"):
                    size = int(hdrs["content-length"])
                    if size > 0:
                        self.size = size
                        self._set_resolved_url(final_url)
                        return

                # Fallback: 1-byte Range GET when HEAD is rejected or omits Content-Length
                status, hdrs, body, final_url = self._raw_request(
                    "GET",
                    self.original_url,
                    extra_headers={"Range": "bytes=0-0"},
                    read_body=True,
                    expected_status=(206,),
                )
                if status == 206 and len(body) == 1:
                    cr = hdrs.get("content-range", "")
                    if "/" in cr:
                        total_str = cr.rsplit("/", 1)[1].strip()
                        if total_str.isdigit():
                            self.size = int(total_str)
                            self._set_resolved_url(final_url)
                            return
                raise PayloadExtractError(
                    f"Remote server returned HTTP {status} during probe (Content-Range={hdrs.get('content-range')!r}); "
                    f"ensure the URL is valid and supports HTTP Range requests."
                )
            except PayloadExtractError:
                raise
            except Exception as exc:
                last_err = exc
                self._drop_thread_conn()
                if attempt + 1 < self.retries:
                    time.sleep(min(0.4 * (1.7 ** attempt), 6.0))
        raise PayloadExtractError(
            f"Failed to probe remote URL {self.original_url} after {self.retries} attempts: {last_err}"
        )

    def _fetch_exact_chunk(self, start: int, length: int) -> bytes:
        end = start + length - 1
        last_err: Exception | None = None
        use_original = False

        for attempt in range(self.retries):
            target_url = self.original_url if use_original else self._get_resolved_url()
            try:
                status, hdrs, data, final_url = self._raw_request(
                    "GET",
                    target_url,
                    extra_headers={"Range": f"bytes={start}-{end}"},
                    read_body=True,
                    expected_status=(206, 200),
                )
                if final_url != self._get_resolved_url():
                    self._set_resolved_url(final_url)

                if status == 200:
                    if start == 0 and length == self.size and len(data) == length:
                        self._record_read(length)
                        return data
                    raise PayloadExtractError(
                        "Remote server returned HTTP 200 instead of 206 Partial Content; "
                        "HTTP Range streaming is not supported by this host."
                    )

                if status == 206:
                    if len(data) != length:
                        raise OSError(
                            f"Truncated HTTP 206 response for bytes={start}-{end}: "
                            f"got {len(data)} of {length} bytes"
                        )
                    self._record_read(length)
                    return data

                if status in (403, 410) and not use_original and target_url != self.original_url:
                    # Signed redirect URL may have expired; re-resolve from original URL
                    use_original = True
                    self._drop_thread_conn()
                    continue

                if status in (408, 429, 500, 502, 503, 504):
                    raise OSError(f"Transient HTTP {status} for bytes={start}-{end}")

                raise PayloadExtractError(
                    f"Unexpected HTTP {status} while fetching bytes={start}-{end} from {target_url}"
                )
            except PayloadExtractError:
                raise
            except Exception as exc:
                last_err = exc
                self._drop_thread_conn()
                if attempt + 1 < self.retries:
                    time.sleep(min(0.4 * (1.7 ** attempt), 6.0))

        raise PayloadExtractError(
            f"Failed to fetch bytes={start}-{end} ({length} bytes) after {self.retries} attempts: {last_err}"
        )

    def read_range(
        self,
        start: int,
        length: int,
        *,
        progress: ProgressTracker | None = None,
    ) -> bytes:
        if length <= 0:
            return b""
        if start < 0 or start + length > self.size:
            raise PayloadExtractError(
                f"HTTP range [{start}, {start + length}) out of bounds (remote size={self.size})"
            )
        data = self._fetch_exact_chunk(start, length)
        if progress is not None:
            progress.add(length)
        return data

    def read_ranges(
        self,
        ranges: Sequence[tuple[int, int]],
        *,
        workers: int = DEFAULT_WORKERS,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        progress: ProgressTracker | None = None,
    ) -> dict[tuple[int, int], bytes]:
        if not ranges:
            return {}
        unique_spans = sorted(set(ranges))
        eff_chunk = max(16 * 1024, int(chunk_size))
        eff_workers = max(1, int(workers))

        # Split spans into bounded chunks so throttled CDNs scale across workers & recover fast
        chunk_jobs: list[tuple[tuple[int, int], int, int, int]] = []
        span_parts: dict[tuple[int, int], list[bytes]] = {}
        for span in unique_spans:
            s_start, s_len = span
            if s_len <= 0:
                span_parts[span] = []
                continue
            parts_count = (s_len + eff_chunk - 1) // eff_chunk
            span_parts[span] = [b""] * parts_count
            for idx in range(parts_count):
                c_off = s_start + idx * eff_chunk
                c_len = min(eff_chunk, s_start + s_len - c_off)
                chunk_jobs.append((span, idx, c_off, c_len))

        if eff_workers == 1 or len(chunk_jobs) <= 1:
            for span, idx, c_off, c_len in chunk_jobs:
                span_parts[span][idx] = self.read_range(c_off, c_len, progress=progress)
        else:
            def _worker(job: tuple[tuple[int, int], int, int, int]) -> tuple[tuple[int, int], int, bytes]:
                span, idx, c_off, c_len = job
                data = self._fetch_exact_chunk(c_off, c_len)
                if progress is not None:
                    progress.add(c_len)
                return span, idx, data

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(eff_workers, len(chunk_jobs))) as pool:
                futs = [pool.submit(_worker, job) for job in chunk_jobs]
                for fut in concurrent.futures.as_completed(futs):
                    span, idx, data = fut.result()
                    span_parts[span][idx] = data

        return {span: b"".join(parts) for span, parts in span_parts.items()}

    def close(self) -> None:
        with self._conns_lock:
            conns = list(self._all_conns)
            self._all_conns.clear()
        for conn in conns:
            try:
                conn.close()
            except Exception:
                pass


@dataclass
class ZipEntry:
    name: str
    compress_method: int
    comp_size: int
    uncomp_size: int
    lfh_offset: int


def parse_remote_zip_directory(source: ByteSource) -> dict[str, ZipEntry]:
    """Read ZIP / ZIP64 central directory from the tail of a ByteSource."""
    if source.size < 22:
        raise PayloadExtractError(f"Source too small to be a ZIP archive ({source.size} bytes)")

    tail_len = min(source.size, 65536 + 22)
    tail_start = source.size - tail_len
    tail = source.read_range(tail_start, tail_len)

    eocd_pos = -1
    search_end = len(tail)
    while True:
        pos = tail.rfind(ZIP_EOCD_SIG, 0, search_end)
        if pos < 0:
            break
        if pos + 22 <= len(tail):
            comment_len = struct.unpack_from("<H", tail, pos + 20)[0]
            if pos + 22 + comment_len == len(tail):
                eocd_pos = pos
                break
        search_end = pos

    if eocd_pos < 0:
        raise PayloadExtractError("Could not locate ZIP End of Central Directory (PK\\x05\\x06)")

    cd_size, cd_off = struct.unpack_from("<II", tail, eocd_pos + 12)

    # Check for ZIP64 End of Central Directory Locator right before EOCD
    if eocd_pos >= 20 and tail[eocd_pos - 20 : eocd_pos - 16] == ZIP64_LOC_SIG:
        z64_eocd_off = struct.unpack_from("<Q", tail, eocd_pos - 12)[0]
        if tail_start <= z64_eocd_off and z64_eocd_off + 56 <= source.size:
            rel = z64_eocd_off - tail_start
            z64_hdr = tail[rel : rel + 56]
        else:
            z64_hdr = source.read_range(z64_eocd_off, 56)
        if z64_hdr[:4] != ZIP64_EOCD_SIG:
            raise PayloadExtractError(f"Invalid ZIP64 EOCD signature at offset {z64_eocd_off}")
        cd_size, cd_off = struct.unpack_from("<QQ", z64_hdr, 40)

    if cd_off + cd_size > source.size:
        raise PayloadExtractError(
            f"ZIP Central Directory [{cd_off}, {cd_off + cd_size}) exceeds archive size {source.size}"
        )

    if cd_off >= tail_start and cd_off + cd_size <= source.size:
        rel = cd_off - tail_start
        cd_bytes = tail[rel : rel + cd_size]
    else:
        cd_bytes = source.read_range(cd_off, cd_size)

    entries: dict[str, ZipEntry] = {}
    p = 0
    end = len(cd_bytes)
    while p + 46 <= end:
        if cd_bytes[p : p + 4] != ZIP_CDH_SIG:
            raise PayloadExtractError(f"Corrupt ZIP Central Directory header at relative offset {p}")
        comp_method = struct.unpack_from("<H", cd_bytes, p + 10)[0]
        comp_sz, uncomp_sz, fn_len, extra_len, cmt_len = struct.unpack_from("<IIHHH", cd_bytes, p + 20)
        lfh_off = struct.unpack_from("<I", cd_bytes, p + 42)[0]
        fn_start = p + 46
        ex_start = fn_start + fn_len
        ex_end = ex_start + extra_len
        if ex_end + cmt_len > end:
            raise PayloadExtractError("Truncated ZIP Central Directory entry")

        fname = cd_bytes[fn_start:ex_start].decode("utf-8", "replace")
        extra = cd_bytes[ex_start:ex_end]

        if uncomp_sz == 0xFFFFFFFF or comp_sz == 0xFFFFFFFF or lfh_off == 0xFFFFFFFF:
            ep = 0
            while ep + 4 <= len(extra):
                hid, hsz = struct.unpack_from("<HH", extra, ep)
                ep += 4
                if hid == 0x0001 and ep + hsz <= len(extra):
                    eoff = ep
                    if uncomp_sz == 0xFFFFFFFF and eoff + 8 <= ep + hsz:
                        uncomp_sz = struct.unpack_from("<Q", extra, eoff)[0]
                        eoff += 8
                    if comp_sz == 0xFFFFFFFF and eoff + 8 <= ep + hsz:
                        comp_sz = struct.unpack_from("<Q", extra, eoff)[0]
                        eoff += 8
                    if lfh_off == 0xFFFFFFFF and eoff + 8 <= ep + hsz:
                        lfh_off = struct.unpack_from("<Q", extra, eoff)[0]
                        eoff += 8
                    break
                ep += hsz

        entries[fname] = ZipEntry(
            name=fname,
            compress_method=comp_method,
            comp_size=comp_sz,
            uncomp_size=uncomp_sz,
            lfh_offset=lfh_off,
        )
        p = ex_end + cmt_len

    return entries


def read_zip_entry_bytes(source: ByteSource, entry: ZipEntry) -> bytes:
    """Read a small ZIP entry (STORE or DEFLATE) via ByteSource."""
    probe_len = min(source.size - entry.lfh_offset, 30 + len(entry.name.encode("utf-8")) + 256)
    lfh = source.read_range(entry.lfh_offset, probe_len)
    if lfh[:4] != ZIP_LFH_SIG:
        raise PayloadExtractError(f"Invalid Local File Header for {entry.name!r}")
    fn_len, extra_len = struct.unpack_from("<HH", lfh, 26)
    data_off = entry.lfh_offset + 30 + fn_len + extra_len
    raw = source.read_range(data_off, entry.comp_size)
    if entry.compress_method == 0:
        return raw
    if entry.compress_method == 8:
        import zlib

        return zlib.decompress(raw, -zlib.MAX_WBITS)
    raise PayloadExtractError(
        f"Unsupported ZIP compression method {entry.compress_method} for {entry.name!r}"
    )


# ---------------------------------------------------------------------------
# Pure-Python protobuf wire decoder for update_metadata.proto
# ---------------------------------------------------------------------------

def _read_varint(buf: memoryview, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 70:
            raise PayloadExtractError("Corrupt protobuf varint (> 10 bytes)")
    raise PayloadExtractError("Truncated protobuf varint")


def _iter_pb_fields(buf: memoryview) -> Iterable[tuple[int, int, int | bytes | memoryview]]:
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 7
        if wire_type == 0:
            val, pos = _read_varint(buf, pos)
            yield field_num, wire_type, val
        elif wire_type == 1:
            if pos + 8 > n:
                raise PayloadExtractError("Truncated protobuf 64-bit fixed field")
            val = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8
            yield field_num, wire_type, val
        elif wire_type == 2:
            ln, pos = _read_varint(buf, pos)
            if pos + ln > n:
                raise PayloadExtractError("Truncated protobuf length-delimited field")
            yield field_num, wire_type, buf[pos : pos + ln]
            pos += ln
        elif wire_type == 5:
            if pos + 4 > n:
                raise PayloadExtractError("Truncated protobuf 32-bit fixed field")
            val = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
            yield field_num, wire_type, val
        else:
            raise PayloadExtractError(f"Unsupported protobuf wire type {wire_type}")


@dataclass
class Extent:
    start_block: int = 0
    num_blocks: int = 0


@dataclass
class InstallOperation:
    op_type: int = OP_REPLACE
    data_offset: int = 0
    data_length: int = 0
    dst_extents: list[Extent] = field(default_factory=list)
    data_sha256_hash: bytes = b""


@dataclass
class PartitionUpdate:
    name: str = ""
    new_size: int = 0
    new_hash: bytes = b""
    operations: list[InstallOperation] = field(default_factory=list)

    @property
    def compressed_data_bytes(self) -> int:
        return sum(op.data_length for op in self.operations)

    @property
    def op_type_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for op in self.operations:
            label = OP_TYPE_NAMES.get(op.op_type, f"OP_{op.op_type}")
            counts[label] = counts.get(label, 0) + 1
        return counts


@dataclass
class PayloadManifest:
    block_size: int = 4096
    minor_version: int = 0
    security_patch_level: str = ""
    partial_update: bool = False
    partitions: dict[str, PartitionUpdate] = field(default_factory=dict)


def parse_delta_archive_manifest(raw: bytes) -> PayloadManifest:
    manifest = PayloadManifest()
    view = memoryview(raw)

    for fn, wt, val in _iter_pb_fields(view):
        if fn == 3 and wt == 0:
            manifest.block_size = int(val)
        elif fn == 12 and wt == 0:
            manifest.minor_version = int(val)
        elif fn == 16 and wt == 0:
            manifest.partial_update = bool(val)
        elif fn == 18 and wt == 2:
            manifest.security_patch_level = bytes(val).decode("utf-8", "replace")
        elif fn == 13 and wt == 2:
            part = PartitionUpdate()
            for pfn, pwt, pval in _iter_pb_fields(val):  # type: ignore[arg-type]
                if pfn == 1 and pwt == 2:
                    part.name = bytes(pval).decode("utf-8", "replace")
                elif pfn == 7 and pwt == 2:
                    for ifn, iwt, ival in _iter_pb_fields(pval):  # type: ignore[arg-type]
                        if ifn == 1 and iwt == 0:
                            part.new_size = int(ival)
                        elif ifn == 2 and iwt == 2:
                            part.new_hash = bytes(ival)
                elif pfn == 8 and pwt == 2:
                    op = InstallOperation()
                    for ofn, owt, oval in _iter_pb_fields(pval):  # type: ignore[arg-type]
                        if ofn == 1 and owt == 0:
                            op.op_type = int(oval)
                        elif ofn == 2 and owt == 0:
                            op.data_offset = int(oval)
                        elif ofn == 3 and owt == 0:
                            op.data_length = int(oval)
                        elif ofn == 6 and owt == 2:
                            ext = Extent()
                            for efn, ewt, eval_ in _iter_pb_fields(oval):  # type: ignore[arg-type]
                                if efn == 1 and ewt == 0:
                                    ext.start_block = int(eval_)
                                elif efn == 2 and ewt == 0:
                                    ext.num_blocks = int(eval_)
                            op.dst_extents.append(ext)
                        elif ofn == 7 and owt == 2:
                            op.data_sha256_hash = bytes(oval)
                    part.operations.append(op)
            if part.name:
                manifest.partitions[part.name] = part

    return manifest


def _coalesce_spans(
    spans: Sequence[tuple[int, int]],
    *,
    max_gap: int = DEFAULT_COALESCE_GAP,
    max_span_bytes: int = DEFAULT_BATCH_BYTES,
) -> list[tuple[int, int]]:
    """Merge adjacent/nearby (offset, length) spans into fewer contiguous fetches."""
    if not spans:
        return []
    ordered = sorted(set((o, l) for o, l in spans if l > 0))
    merged: list[tuple[int, int]] = []
    cur_start, cur_len = ordered[0]
    cur_end = cur_start + cur_len

    for off, ln in ordered[1:]:
        new_end = max(cur_end, off + ln)
        if off <= cur_end + max_gap and (new_end - cur_start) <= max_span_bytes:
            cur_end = new_end
        else:
            merged.append((cur_start, cur_end - cur_start))
            cur_start = off
            cur_end = off + ln
    merged.append((cur_start, cur_end - cur_start))
    return merged


def _decompress_operation(op: InstallOperation, raw_blob: bytes, block_size: int) -> bytes:
    if op.op_type in (OP_ZERO, OP_DISCARD):
        total_blocks = sum(e.num_blocks for e in op.dst_extents)
        return b"\x00" * (total_blocks * block_size)

    if op.data_sha256_hash:
        actual = hashlib.sha256(raw_blob).digest()
        if actual != op.data_sha256_hash:
            raise PayloadExtractError(
                f"Operation SHA-256 mismatch at data_offset={op.data_offset}: "
                f"got {actual.hex()}, expected {op.data_sha256_hash.hex()}"
            )

    if op.op_type == OP_REPLACE:
        return raw_blob
    if op.op_type == OP_REPLACE_BZ:
        return bz2.decompress(raw_blob)
    if op.op_type == OP_REPLACE_XZ:
        return lzma.decompress(raw_blob)
    if op.op_type == OP_ZSTD:
        return _decompress_zstd(raw_blob)

    op_name = OP_TYPE_NAMES.get(op.op_type, f"OP_{op.op_type}")
    raise PayloadExtractError(
        f"Unsupported incremental/delta InstallOperation type {op_name} ({op.op_type}). "
        f"Please supply a full OTA package (ota_full) rather than an incremental delta OTA."
    )


def _validate_ops_supported(part: PartitionUpdate, ops: Sequence[InstallOperation]) -> None:
    bad = sorted({
        OP_TYPE_NAMES.get(op.op_type, f"OP_{op.op_type}")
        for op in ops
        if op.op_type not in SUPPORTED_FULL_OPS
    })
    if bad:
        raise PayloadExtractError(
            f"Partition '{part.name}' uses incremental/delta operation(s) {bad} "
            f"(minor_version>0 delta OTA). Please supply a full OTA package (ota_full)."
        )


def _normalize_uefi_elf_bytes(raw: bytes) -> bytes:
    """Trim pure-zero partition tail beyond ELF64 segment end (matches extract_dxe.py)."""
    if len(raw) < 0x40 or raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        return raw
    e_phoff, e_shoff = struct.unpack_from("<QQ", raw, 0x20)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", raw, 0x36)
    if e_phnum == 0 or e_phoff + e_phnum * e_phentsize > len(raw):
        return raw
    max_end = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        _p_type, _p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz = struct.unpack_from(
            "<IIQQQQ", raw, off
        )
        if p_filesz > 0:
            max_end = max(max_end, p_offset + p_filesz)
    if e_shnum > 0 and e_shoff > 0:
        max_end = max(max_end, e_shoff + e_shnum * e_shentsize)
    if 0 < max_end < len(raw):
        tail = raw[max_end:]
        if tail == b"\x00" * len(tail):
            return raw[:max_end]
    return raw


def _parse_fdt_root_strings(dtb: bytes) -> dict[str, list[str]]:
    """Parse string-list properties ('model', 'compatible') on FDT root node ('/')."""
    if len(dtb) < 40:
        return {}
    magic, total_sz, off_struct, off_strings, _, _, _, _, _, sz_struct = struct.unpack_from(
        ">10I", dtb, 0
    )
    if magic != FDT_MAGIC or total_sz > len(dtb) or off_struct + sz_struct > len(dtb):
        return {}
    props: dict[str, list[str]] = {}
    p = off_struct
    end = off_struct + sz_struct
    depth = 0
    while p + 4 <= end:
        tok = struct.unpack_from(">I", dtb, p)[0]
        p += 4
        if tok == 1:
            nul = dtb.find(b"\x00", p, end)
            if nul < 0:
                break
            p = align_up(nul + 1, 4)
            depth += 1
            if depth > 1:
                break
        elif tok == 2:
            break
        elif tok == 3:
            if p + 8 > end:
                break
            plen, nameoff = struct.unpack_from(">II", dtb, p)
            p += 8
            pval = dtb[p : p + plen]
            p = align_up(p + plen, 4)
            if depth == 1 and off_strings + nameoff < len(dtb):
                snul = dtb.find(b"\x00", off_strings + nameoff)
                if snul >= 0:
                    pname = dtb[off_strings + nameoff : snul].decode("ascii", "replace")
                    if pname in ("model", "compatible"):
                        props[pname] = [
                            s.decode("ascii", "replace")
                            for s in pval.rstrip(b"\x00").split(b"\x00")
                            if s
                        ]
        elif tok == 4:
            continue
        elif tok == 9:
            break
        else:
            break
    return props


class PayloadReader:
    """Random-access reader over an Android A/B OTA payload (inside ZIP or raw payload.bin)."""

    def __init__(
        self,
        source: ByteSource,
        *,
        workers: int = DEFAULT_WORKERS,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        show_progress: bool = True,
    ) -> None:
        self.source = source
        self.workers = max(1, int(workers))
        self.chunk_size = max(16 * 1024, int(chunk_size))
        self.show_progress = show_progress

        self.is_zip: bool = False
        self.zip_entries: dict[str, ZipEntry] = {}
        self.ota_metadata: dict[str, str] = {}
        self.payload_offset: int = 0
        self.payload_size: int = 0
        self.data_blob_offset: int = 0
        self.manifest_size: int = 0
        self.metadata_sig_size: int = 0
        self.manifest: PayloadManifest = PayloadManifest()

        self._open_payload()

    def _open_payload(self) -> None:
        # Detect raw payload.bin vs ZIP archive
        is_raw = False
        if isinstance(self.source, LocalFileSource):
            head4 = self.source.read_range(0, min(4, self.source.size))
            is_raw = head4 == PAYLOAD_MAGIC

        if is_raw:
            self.payload_offset = 0
            self.payload_size = self.source.size
            p_hdr = self.source.read_range(0, 24)
        else:
            try:
                self.zip_entries = parse_remote_zip_directory(self.source)
                self.is_zip = True
            except PayloadExtractError:
                head4 = self.source.read_range(0, min(4, self.source.size))
                if head4 != PAYLOAD_MAGIC:
                    raise
                self.payload_offset = 0
                self.payload_size = self.source.size
                p_hdr = self.source.read_range(0, 24)
            else:
                entry = self.zip_entries.get("payload.bin")
                if entry is None:
                    entry = next(
                        (e for name, e in self.zip_entries.items() if name.lower().endswith("/payload.bin")),
                        None,
                    )
                if entry is None:
                    raise PayloadExtractError(
                        "ZIP archive does not contain payload.bin "
                        "(for Fastboot .tgz/.zip archives, use scripts/firmware_archive.py instead)."
                    )
                if entry.compress_method != 0:
                    raise PayloadExtractError(
                        f"payload.bin inside ZIP uses compression method {entry.compress_method} "
                        f"(must be uncompressed STORE method 0 for streaming Range extraction)."
                    )

                # Read Local File Header + first 24 bytes of payload.bin in a single request
                probe_len = min(
                    self.source.size - entry.lfh_offset,
                    30 + len(entry.name.encode("utf-8")) + 128 + 24,
                )
                lfh_buf = self.source.read_range(entry.lfh_offset, probe_len)
                if lfh_buf[:4] != ZIP_LFH_SIG:
                    raise PayloadExtractError("Invalid Local File Header signature for payload.bin")
                fn_len, extra_len = struct.unpack_from("<HH", lfh_buf, 26)
                rel_payload_off = 30 + fn_len + extra_len
                self.payload_offset = entry.lfh_offset + rel_payload_off
                self.payload_size = entry.uncomp_size

                if rel_payload_off + 24 <= len(lfh_buf):
                    p_hdr = lfh_buf[rel_payload_off : rel_payload_off + 24]
                else:
                    p_hdr = self.source.read_range(self.payload_offset, 24)

        if len(p_hdr) < 24 or p_hdr[:4] != PAYLOAD_MAGIC:
            raise PayloadExtractError(f"Invalid payload.bin magic {p_hdr[:4]!r} (expected {PAYLOAD_MAGIC!r})")

        version, manifest_sz, sig_sz = struct.unpack_from(">QQI", p_hdr, 4)
        if version != PAYLOAD_VERSION_2:
            raise PayloadExtractError(f"Unsupported payload.bin version {version} (expected 2)")

        self.manifest_size = manifest_sz
        self.metadata_sig_size = sig_sz
        self.data_blob_offset = self.payload_offset + 24 + manifest_sz + sig_sz

        prog = ProgressTracker("manifest", manifest_sz, enabled=self.show_progress and isinstance(self.source, HttpRangeSource))
        try:
            manifest_span = (self.payload_offset + 24, manifest_sz)
            fetched = self.source.read_ranges(
                [manifest_span],
                workers=self.workers,
                chunk_size=self.chunk_size,
                progress=prog,
            )
            manifest_raw = fetched[manifest_span]
        finally:
            prog.finish()

        self.manifest = parse_delta_archive_manifest(manifest_raw)

    def load_ota_metadata(self) -> dict[str, str]:
        """Optionally fetch META-INF/com/android/metadata from ZIP."""
        if self.ota_metadata or not self.is_zip:
            return self.ota_metadata
        entry = self.zip_entries.get("META-INF/com/android/metadata")
        if entry is None or entry.comp_size > 256 * 1024:
            return {}
        try:
            text = read_zip_entry_bytes(self.source, entry).decode("utf-8", "replace")
        except Exception:
            return {}
        meta: dict[str, str] = {}
        for line in text.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                meta[k.strip()] = v.strip()
        self.ota_metadata = meta
        return meta

    def _fetch_ops_blobs(
        self,
        ops: Sequence[InstallOperation],
        label: str,
    ) -> dict[int, bytes]:
        """Fetch raw compressed data blobs for a set of ops, returning {op_idx: bytes}."""
        needed = [(i, op) for i, op in enumerate(ops) if op.data_length > 0]
        if not needed:
            return {}

        abs_spans = [
            (self.data_blob_offset + op.data_offset, op.data_length)
            for _i, op in needed
        ]
        coalesced = _coalesce_spans(
            abs_spans,
            max_gap=DEFAULT_COALESCE_GAP,
            max_span_bytes=DEFAULT_BATCH_BYTES,
        )
        total_dl = sum(ln for _off, ln in coalesced)
        prog = ProgressTracker(
            label,
            total_dl,
            enabled=self.show_progress and isinstance(self.source, HttpRangeSource),
        )
        try:
            fetched_spans = self.source.read_ranges(
                coalesced,
                workers=self.workers,
                chunk_size=self.chunk_size,
                progress=prog,
            )
        finally:
            prog.finish()

        # Slice each individual operation blob out of its covering coalesced span
        span_list = sorted(fetched_spans.items())
        op_blobs: dict[int, bytes] = {}
        for i, op in needed:
            abs_off = self.data_blob_offset + op.data_offset
            abs_end = abs_off + op.data_length
            found_blob: bytes | None = None
            for (s_off, s_len), s_buf in span_list:
                if s_off <= abs_off and abs_end <= s_off + s_len:
                    rel = abs_off - s_off
                    found_blob = s_buf[rel : rel + op.data_length]
                    break
            if found_blob is None:
                raise PayloadExtractError(f"Internal span lookup miss for op offset {op.data_offset}")
            op_blobs[i] = found_blob
        return op_blobs

    def extract_partition_bytes(self, part_name: str) -> bytes:
        """Extract a partition completely into memory and verify its manifest SHA-256."""
        part = self.manifest.partitions.get(part_name)
        if part is None:
            raise PayloadExtractError(f"Partition '{part_name}' not found in payload.bin")
        _validate_ops_supported(part, part.operations)

        bs = self.manifest.block_size
        max_end = part.new_size
        for op in part.operations:
            for ext in op.dst_extents:
                max_end = max(max_end, (ext.start_block + ext.num_blocks) * bs)

        out = bytearray(max_end)
        op_blobs = self._fetch_ops_blobs(part.operations, f"{part_name}.img")

        for idx, op in enumerate(part.operations):
            dec = _decompress_operation(op, op_blobs.get(idx, b""), bs)
            cursor = 0
            for ext in op.dst_extents:
                dst_off = ext.start_block * bs
                dst_len = ext.num_blocks * bs
                chunk = dec[cursor : cursor + dst_len]
                if len(chunk) < dst_len:
                    chunk = chunk + b"\x00" * (dst_len - len(chunk))
                out[dst_off : dst_off + dst_len] = chunk
                cursor += dst_len

        final_bytes = bytes(out[: part.new_size]) if part.new_size > 0 else bytes(out)
        if part.new_hash:
            actual = hashlib.sha256(final_bytes).digest()
            if actual != part.new_hash:
                raise PayloadExtractError(
                    f"Partition '{part_name}' SHA-256 verification failed: "
                    f"got {actual.hex()}, expected {part.new_hash.hex()}"
                )
        return final_bytes

    def extract_partition_to_file(self, part_name: str, dest: Path) -> dict:
        """Extract a partition directly to disk with bounded memory and full SHA-256 check."""
        part = self.manifest.partitions.get(part_name)
        if part is None:
            raise PayloadExtractError(f"Partition '{part_name}' not found in payload.bin")
        _validate_ops_supported(part, part.operations)

        bs = self.manifest.block_size
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_dest = dest.with_name(dest.name + ".part")

        # Group operations into memory-bounded batches (~16 MiB compressed per batch)
        batches: list[list[InstallOperation]] = []
        cur_batch: list[InstallOperation] = []
        cur_bytes = 0
        for op in part.operations:
            if cur_batch and cur_bytes + op.data_length > DEFAULT_BATCH_BYTES:
                batches.append(cur_batch)
                cur_batch = []
                cur_bytes = 0
            cur_batch.append(op)
            cur_bytes += op.data_length
        if cur_batch:
            batches.append(cur_batch)

        total_comp = part.compressed_data_bytes
        prog = ProgressTracker(
            f"{part_name}.img",
            total_comp,
            enabled=self.show_progress and isinstance(self.source, HttpRangeSource),
        )
        try:
            with tmp_dest.open("wb") as fp:
                if part.new_size > 0:
                    fp.truncate(part.new_size)
                for batch in batches:
                    needed = [(i, op) for i, op in enumerate(batch) if op.data_length > 0]
                    abs_spans = [
                        (self.data_blob_offset + op.data_offset, op.data_length)
                        for _i, op in needed
                    ]
                    coalesced = _coalesce_spans(
                        abs_spans,
                        max_gap=DEFAULT_COALESCE_GAP,
                        max_span_bytes=DEFAULT_BATCH_BYTES,
                    )
                    fetched_spans = self.source.read_ranges(
                        coalesced,
                        workers=self.workers,
                        chunk_size=self.chunk_size,
                        progress=prog,
                    )
                    span_list = sorted(fetched_spans.items())

                    for op in batch:
                        raw_blob = b""
                        if op.data_length > 0:
                            abs_off = self.data_blob_offset + op.data_offset
                            abs_end = abs_off + op.data_length
                            for (s_off, s_len), s_buf in span_list:
                                if s_off <= abs_off and abs_end <= s_off + s_len:
                                    rel = abs_off - s_off
                                    raw_blob = s_buf[rel : rel + op.data_length]
                                    break
                        dec = _decompress_operation(op, raw_blob, bs)
                        cursor = 0
                        for ext in op.dst_extents:
                            dst_off = ext.start_block * bs
                            dst_len = ext.num_blocks * bs
                            chunk = dec[cursor : cursor + dst_len]
                            if len(chunk) < dst_len:
                                chunk = chunk + b"\x00" * (dst_len - len(chunk))
                            fp.seek(dst_off)
                            fp.write(chunk)
                            cursor += dst_len
                if part.new_size > 0:
                    fp.truncate(part.new_size)
        except Exception:
            tmp_dest.unlink(missing_ok=True)
            raise
        finally:
            prog.finish()

        # Stream-verify full partition SHA-256
        h = hashlib.sha256()
        written_size = 0
        with tmp_dest.open("rb") as fp:
            while True:
                buf = fp.read(1024 * 1024)
                if not buf:
                    break
                h.update(buf)
                written_size += len(buf)

        actual_hex = h.hexdigest()
        if part.new_hash and h.digest() != part.new_hash:
            tmp_dest.unlink(missing_ok=True)
            raise PayloadExtractError(
                f"Partition '{part_name}' SHA-256 verification failed: "
                f"got {actual_hex}, expected {part.new_hash.hex()}"
            )

        tmp_dest.replace(dest)
        return {
            "partition": part_name,
            "path": str(dest),
            "size_bytes": written_size,
            "compressed_bytes": total_comp,
            "sha256": actual_hex,
            "verified": bool(part.new_hash),
        }

    def _read_partition_slice_sparse(
        self,
        part: PartitionUpdate,
        byte_start: int,
        byte_len: int,
        label: str,
        cached_op_dec: dict[int, bytes],
    ) -> bytes:
        """Download and decompress ONLY the operations overlapping [byte_start, byte_start+byte_len)."""
        bs = self.manifest.block_size
        byte_end = byte_start + byte_len
        start_blk = byte_start // bs
        end_blk = (byte_end + bs - 1) // bs

        overlapping: list[tuple[int, InstallOperation]] = []
        for idx, op in enumerate(part.operations):
            for ext in op.dst_extents:
                if ext.start_block < end_blk and (ext.start_block + ext.num_blocks) > start_blk:
                    overlapping.append((idx, op))
                    break

        if not overlapping:
            return b"\x00" * byte_len

        _validate_ops_supported(part, [op for _i, op in overlapping])

        to_fetch = [(idx, op) for idx, op in overlapping if idx not in cached_op_dec]
        if to_fetch:
            fetched_map = self._fetch_ops_blobs([op for _i, op in to_fetch], label)
            for local_i, (orig_idx, op) in enumerate(to_fetch):
                cached_op_dec[orig_idx] = _decompress_operation(
                    op,
                    fetched_map.get(local_i, b""),
                    bs,
                )

        out = bytearray(byte_len)
        for orig_idx, op in overlapping:
            dec = cached_op_dec[orig_idx]
            cursor = 0
            for ext in op.dst_extents:
                ext_byte_start = ext.start_block * bs
                ext_byte_len = ext.num_blocks * bs
                ext_byte_end = ext_byte_start + ext_byte_len

                ov_start = max(byte_start, ext_byte_start)
                ov_end = min(byte_end, ext_byte_end)
                if ov_start < ov_end:
                    src_off = cursor + (ov_start - ext_byte_start)
                    dst_off = ov_start - byte_start
                    seg_len = ov_end - ov_start
                    seg = dec[src_off : src_off + seg_len]
                    out[dst_off : dst_off + len(seg)] = seg
                cursor += ext_byte_len
        return bytes(out)

    def extract_vendor_boot_dtb_sparse(
        self,
        *,
        target_model: str | None = None,
        part_name: str = "vendor_boot",
    ) -> dict:
        """Sparse-extract the target Android DTB from vendor_boot without downloading vendor ramdisk."""
        part = self.manifest.partitions.get(part_name)
        if part is None:
            raise PayloadExtractError(f"Partition '{part_name}' not found in payload.bin")

        cached_dec: dict[int, bytes] = {}
        hdr = self._read_partition_slice_sparse(
            part,
            0,
            4096,
            f"{part_name} header",
            cached_dec,
        )
        if len(hdr) < 28 + 2048 + 28 or hdr[:8] != VNDRBOOT_MAGIC:
            raise PayloadExtractError(
                f"{part_name}: invalid VNDRBOOT magic {hdr[:8]!r}"
            )

        hdr_ver, page_sz, _, _, vram_sz = struct.unpack_from("<5I", hdr, 8)
        hdr_sz, dtb_sz = struct.unpack_from("<II", hdr, 28 + 2048 + 20)
        dtb_off = align_up(hdr_sz, page_sz) + align_up(vram_sz, page_sz)
        if dtb_sz == 0 or (part.new_size > 0 and dtb_off + dtb_sz > part.new_size):
            raise PayloadExtractError(
                f"{part_name}: invalid DTB range (dtb_off=0x{dtb_off:X}, dtb_sz=0x{dtb_sz:X}, "
                f"part_size=0x{part.new_size:X})"
            )

        dtb_blob = self._read_partition_slice_sparse(
            part,
            dtb_off,
            dtb_sz,
            f"{part_name} dtb",
            cached_dec,
        )

        dtbs: list[tuple[bytes, dict[str, list[str]]]] = []
        pos = 0
        while pos + 8 <= len(dtb_blob):
            magic, ts = struct.unpack_from(">II", dtb_blob, pos)
            if magic != FDT_MAGIC or ts == 0 or pos + ts > len(dtb_blob):
                break
            one = dtb_blob[pos : pos + ts]
            dtbs.append((one, _parse_fdt_root_strings(one)))
            pos += ts

        if not dtbs:
            raise PayloadExtractError(f"{part_name}: no valid FDT headers found in DTB payload")

        selected: bytes | None = None
        selected_model = ""
        if target_model:
            for one, props in dtbs:
                if target_model in props.get("model", []):
                    selected = one
                    selected_model = target_model
                    break
            if selected is None:
                found_models = [props.get("model", [""])[0] for _, props in dtbs]
                raise PayloadExtractError(
                    f"{part_name}: target DTB model {target_model!r} not found among {found_models}"
                )
        else:
            selected = dtbs[0][0]
            models = dtbs[0][1].get("model", [])
            selected_model = models[0] if models else ""

        return {
            "dtb_bytes": selected,
            "sha256": hashlib.sha256(selected).hexdigest(),
            "size_bytes": len(selected),
            "dtb_count": len(dtbs),
            "selected_model": selected_model,
            "all_models": [props.get("model", [""])[0] for _, props in dtbs],
            "vendor_boot_header_version": hdr_ver,
            "dtb_offset": dtb_off,
            "dtb_blob_size": dtb_sz,
            "ops_fetched": len(cached_dec),
            "ops_total": len(part.operations),
            "full_compressed_bytes": part.compressed_data_bytes,
        }


def open_byte_source(
    source_str: str,
    *,
    headers: dict[str, str] | None = None,
    proxy: str | None = None,
    no_proxy: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
    retries: int = DEFAULT_RETRIES,
    insecure: bool = False,
) -> ByteSource:
    if is_http_url(source_str):
        return HttpRangeSource(
            source_str,
            headers=headers,
            proxy=proxy,
            no_proxy=no_proxy,
            timeout=timeout,
            retries=retries,
            insecure=insecure,
        )
    path = Path(source_str)
    if not path.is_file():
        raise FileNotFoundError(f"Payload source file does not exist: {path}")
    return LocalFileSource(path)


def extract_seed_inputs_from_payload(
    source_str: str,
    out_dir: Path,
    *,
    need_dtb: bool = True,
    target_dtb_model: str | None = None,
    full_vendor_boot: bool = False,
    workers: int = DEFAULT_WORKERS,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    headers: dict[str, str] | None = None,
    proxy: str | None = None,
    no_proxy: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
    retries: int = DEFAULT_RETRIES,
    insecure: bool = False,
    show_progress: bool = True,
) -> dict:
    """Stream-extract minimal seed inputs (uefi.elf + stock_dtb.dtb or vendor_boot.img) to out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()

    with open_byte_source(
        source_str,
        headers=headers,
        proxy=proxy,
        no_proxy=no_proxy,
        timeout=timeout,
        retries=retries,
        insecure=insecure,
    ) as src:
        reader = PayloadReader(
            src,
            workers=workers,
            chunk_size=chunk_size,
            show_progress=show_progress,
        )

        # 1. Extract & verify uefi partition, then trim ELF64 zero padding
        uefi_raw_part = reader.extract_partition_bytes("uefi")
        uefi_elf = _normalize_uefi_elf_bytes(uefi_raw_part)
        uefi_path = out_dir / "uefi.elf"
        uefi_path.write_bytes(uefi_elf)

        result: dict[str, object] = {
            "out_dir": str(out_dir),
            "source_size_bytes": src.size,
            "uefi_elf_path": str(uefi_path),
            "uefi_raw_size_bytes": len(uefi_raw_part),
            "uefi_elf_size_bytes": len(uefi_elf),
            "uefi_elf_sha256": hashlib.sha256(uefi_elf).hexdigest(),
            "dtb_mode": "none",
        }

        # 2. Extract DTB (sparse stock_dtb.dtb by default, or full vendor_boot.img)
        if need_dtb:
            if full_vendor_boot:
                vb_path = out_dir / "vendor_boot.img"
                vb_info = reader.extract_partition_to_file("vendor_boot", vb_path)
                result["dtb_mode"] = "vendor_boot"
                result["vendor_boot_path"] = str(vb_path)
                result["vendor_boot_size_bytes"] = vb_info["size_bytes"]
                result["vendor_boot_sha256"] = vb_info["sha256"]
            else:
                dtb_info = reader.extract_vendor_boot_dtb_sparse(
                    target_model=target_dtb_model,
                )
                dtb_path = out_dir / "stock_dtb.dtb"
                dtb_path.write_bytes(dtb_info["dtb_bytes"])
                result["dtb_mode"] = "stock_dtb_sparse"
                result["stock_dtb_path"] = str(dtb_path)
                result["stock_dtb_size_bytes"] = dtb_info["size_bytes"]
                result["stock_dtb_sha256"] = dtb_info["sha256"]
                result["selected_dtb_model"] = dtb_info["selected_model"]
                result["dtb_count"] = dtb_info["dtb_count"]
                result["all_dtb_models"] = dtb_info["all_models"]
                result["vendor_boot_ops_fetched"] = dtb_info["ops_fetched"]
                result["vendor_boot_ops_total"] = dtb_info["ops_total"]

        result["bytes_read"] = src.total_bytes_read
        result["requests"] = src.total_requests
        result["elapsed_sec"] = round(time.perf_counter() - t0, 2)
        return result


def is_local_payload_source(path: Path) -> bool:
    """Return True if path is a local raw payload.bin or a ZIP containing payload.bin."""
    if not path.is_file():
        return False
    try:
        with path.open("rb") as fp:
            head4 = fp.read(4)
        if head4 == PAYLOAD_MAGIC:
            return True
        if path.name.lower().endswith(".zip") and head4[:2] == b"PK":
            import zipfile

            with zipfile.ZipFile(path, "r") as zf:
                names = zf.namelist()
                if any(n == "payload.bin" or n.lower().endswith("/payload.bin") for n in names):
                    return True
    except Exception:
        return False
    return False


def _parse_headers(raw_headers: Sequence[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in raw_headers:
        if ":" not in item:
            raise ValueError(f"Invalid --header format {item!r} (expected 'Key: Value')")
        k, v = item.split(":", 1)
        out[k.strip()] = v.strip()
    return out


def _print_manifest_listing(reader: PayloadReader, source_str: str) -> None:
    meta = reader.load_ota_metadata()
    print(f"Source: {source_str}")
    print(
        f"Archive size: {format_bytes(reader.source.size)} ({reader.source.size:,} B) | "
        f"Payload size: {format_bytes(reader.payload_size)} | "
        f"block_size={reader.manifest.block_size}, minor_version={reader.manifest.minor_version}"
    )
    if reader.manifest.security_patch_level:
        print(f"Security patch level: {reader.manifest.security_patch_level}")
    if meta:
        interesting = ("post-device", "pre-device", "post-build", "post-build-incremental", "ota-type")
        shown = [f"{k}={meta[k]}" for k in interesting if k in meta]
        if shown:
            print("OTA metadata: " + " | ".join(shown))

    print(f"\nPartitions ({len(reader.manifest.partitions)}):")
    print(f"  {'Partition':24s} {'Uncompressed':>14s} {'Compressed':>14s}  Operations")
    print(f"  {'-' * 24} {'-' * 14} {'-' * 14}  {'-' * 36}")
    for name, part in reader.manifest.partitions.items():
        ops_str = ", ".join(f"{k}:{v}" for k, v in part.op_type_counts.items())
        print(
            f"  {name:24s} {format_bytes(part.new_size):>14s} "
            f"{format_bytes(part.compressed_data_bytes):>14s}  {ops_str}"
        )

    for label, names in (("dxe", PRESET_DXE), ("adaptation", PRESET_ADAPTATION)):
        present = [reader.manifest.partitions[n] for n in names if n in reader.manifest.partitions]
        comp_sum = sum(p.compressed_data_bytes for p in present)
        raw_sum = sum(p.new_size for p in present)
        print(
            f"\nPreset '{label}' ({len(present)}/{len(names)} present): "
            f"compressed ~{format_bytes(comp_sum)}, raw ~{format_bytes(raw_sum)}"
        )
    print(
        "Preset 'seed': streams uefi (~"
        + format_bytes(reader.manifest.partitions["uefi"].compressed_data_bytes if "uefi" in reader.manifest.partitions else 0)
        + ") + sparse vendor_boot header/DTB only (skips vendor ramdisk)."
    )
    print(
        f"\nMetadata traffic: {format_bytes(reader.source.total_bytes_read)} "
        f"in {reader.source.total_requests} request(s)."
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--source",
        "--url",
        dest="source",
        required=True,
        help="Remote HTTP(S) URL or local path to an Android A/B OTA .zip or raw payload.bin",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="Inspect remote/local payload.bin manifest, list partitions and compressed sizes, then exit",
    )
    parser.add_argument(
        "--out-dir",
        default="",
        help="Output directory for extracted images (optional when --device is set; defaults to a temporary staging directory)",
    )
    parser.add_argument(
        "--preset",
        choices=("seed", "dxe", "adaptation"),
        default="seed",
        help=(
            "Extraction preset when --partitions is omitted: "
            "'seed' (uefi.elf + sparse stock_dtb.dtb, smallest download), "
            "'dxe' (full uefi.img + vendor_boot.img), or "
            "'adaptation' (all porting partitions, skipping super/system/product)"
        ),
    )
    parser.add_argument(
        "--partitions",
        nargs="+",
        default=None,
        help="Explicit partition names to extract (e.g. uefi vendor_boot xbl_config boot init_boot dtbo)",
    )
    parser.add_argument(
        "--allow-missing",
        action="store_true",
        help="Skip requested partitions that are absent from the payload instead of failing",
    )
    parser.add_argument(
        "--dtb-model",
        default="",
        help="Optional FDT root 'model' string to select when using --preset seed",
    )
    parser.add_argument(
        "--full-vendor-boot",
        action="store_true",
        help="Download full vendor_boot.img instead of sparse DTB extraction when using --preset seed or --device",
    )
    parser.add_argument(
        "--device",
        "--device-spec",
        dest="device_spec",
        default="",
        help="Hand off extracted firmware directly to scripts/extract_dxe.py for '<soc>/<device>'",
    )
    parser.add_argument(
        "--dxe-out-dir",
        default="",
        help="Optional middleware output directory passed to extract_dxe.py (default: extracted/<soc>/<device>)",
    )
    parser.add_argument(
        "--export-seed",
        default="",
        help="Export deterministic minimal seed archive (.tar.xz / .tar.gz) via extract_dxe.py (requires --device)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Parallel HTTP Range workers (default: {DEFAULT_WORKERS})",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_CHUNK_SIZE,
        help=f"HTTP Range chunk size in bytes per worker request (default: {DEFAULT_CHUNK_SIZE})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Per-request socket timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=DEFAULT_RETRIES,
        help=f"Max retries per chunk on transient HTTP/TLS errors (default: {DEFAULT_RETRIES})",
    )
    parser.add_argument(
        "--proxy",
        default="",
        help="Explicit HTTP/HTTPS proxy URL (e.g. http://127.0.0.1:7890); default respects HTTP(S)_PROXY env vars",
    )
    parser.add_argument(
        "--no-proxy",
        action="store_true",
        help="Bypass HTTP_PROXY / HTTPS_PROXY environment variables and connect directly",
    )
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        help="Additional HTTP request header 'Key: Value' (may be specified multiple times)",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification (for debugging only)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress stderr transfer progress output",
    )
    args = parser.parse_args(argv)

    if args.export_seed.strip() and not args.device_spec.strip():
        print("[payload_extract] ERROR: --export-seed requires --device <soc>/<device>", file=sys.stderr)
        return 1

    try:
        extra_headers = _parse_headers(args.header)
    except ValueError as exc:
        print(f"[payload_extract] ERROR: {exc}", file=sys.stderr)
        return 1

    proxy_val = args.proxy.strip() or None
    show_progress = not args.quiet

    if args.list:
        try:
            with open_byte_source(
                args.source,
                headers=extra_headers,
                proxy=proxy_val,
                no_proxy=args.no_proxy,
                timeout=args.timeout,
                retries=args.retries,
                insecure=args.insecure,
            ) as src:
                reader = PayloadReader(
                    src,
                    workers=args.workers,
                    chunk_size=args.chunk_size,
                    show_progress=show_progress,
                )
                _print_manifest_listing(reader, args.source)
        except (FileNotFoundError, PayloadExtractError, ValueError) as exc:
            print(f"[payload_extract] ERROR: {exc}", file=sys.stderr)
            return 1
        return 0

    # Mode 1: Direct handoff to scripts/extract_dxe.py (--device)
    if args.device_spec.strip():
        import device_config
        import extract_dxe

        try:
            cfg = device_config.load_device_spec(args.device_spec.strip())
            ext_cfg = cfg.get("firmware_extract") or {}
            need_dtb = extract_dxe.resolve_intermediate_dtb_relpath(cfg) is not None
            dtb_model = args.dtb_model.strip() or ext_cfg.get("android_dtb_model")
            dxe_out = Path(args.dxe_out_dir) if args.dxe_out_dir.strip() else None
            seed_out = Path(args.export_seed) if args.export_seed.strip() else None

            def _run_with_dir(stage_dir: Path) -> int:
                info = extract_seed_inputs_from_payload(
                    args.source,
                    stage_dir,
                    need_dtb=need_dtb,
                    target_dtb_model=dtb_model,
                    full_vendor_boot=args.full_vendor_boot,
                    workers=args.workers,
                    chunk_size=args.chunk_size,
                    headers=extra_headers,
                    proxy=proxy_val,
                    no_proxy=args.no_proxy,
                    timeout=args.timeout,
                    retries=args.retries,
                    insecure=args.insecure,
                    show_progress=show_progress,
                )
                pct_saved = (
                    (1.0 - info["bytes_read"] / info["source_size_bytes"]) * 100.0
                    if info["source_size_bytes"]
                    else 0.0
                )
                print(
                    f"[payload_extract] Streamed {format_bytes(int(info['bytes_read']))} "
                    f"out of {format_bytes(int(info['source_size_bytes']))} "
                    f"({pct_saved:.2f}% skipped) in {info['elapsed_sec']:.2f}s -> {stage_dir}"
                )
                print(
                    f"  - uefi.elf: {info['uefi_elf_size_bytes']:,} B "
                    f"(trimmed from {info['uefi_raw_size_bytes']:,} B), sha256={info['uefi_elf_sha256']}"
                )
                if info["dtb_mode"] == "stock_dtb_sparse":
                    models_note = (
                        f", all_models={info['all_dtb_models']}"
                        if int(info["dtb_count"]) > 1
                        else ""
                    )
                    print(
                        f"  - stock_dtb.dtb: {info['stock_dtb_size_bytes']:,} B "
                        f"(sparse {info['vendor_boot_ops_fetched']}/{info['vendor_boot_ops_total']} vendor_boot ops, "
                        f"dtb_count={info['dtb_count']}, model={info['selected_dtb_model']!r}{models_note}), "
                        f"sha256={info['stock_dtb_sha256']}"
                    )
                elif info["dtb_mode"] == "vendor_boot":
                    print(
                        f"  - vendor_boot.img: {info['vendor_boot_size_bytes']:,} B, "
                        f"sha256={info['vendor_boot_sha256']}"
                    )

                res = extract_dxe.extract_device_bundle(
                    device_spec=args.device_spec.strip(),
                    firmware_source=stage_dir,
                    out_dir=dxe_out,
                    skip_if_cached=False,
                    export_seed=seed_out,
                )
                print(
                    f"[extract_dxe] Extracted {res['stock_dxe_count']} stock DXEs "
                    f"({res['patched_dxe_count']} patched strictly by config) + {res['raw_files_count']} RawFiles "
                    f"+ verified DTB ({res['dtb_source_kind']}) for {res['device_spec']} "
                    f"({res['baseline_version']}) -> {res['out_dir']}"
                )
                if res.get("seed"):
                    seed = res["seed"]
                    print(
                        f"[extract_dxe] Exported deterministic unpatched seed archive: {seed['path']} "
                        f"({seed['size_bytes'] / (1024 * 1024):.2f} MiB, sha256={seed['sha256']})"
                    )
                return 0

            if args.out_dir.strip():
                return _run_with_dir(Path(args.out_dir))
            with tempfile.TemporaryDirectory(prefix="pabl_payload_seed_") as tmp_dir:
                return _run_with_dir(Path(tmp_dir))
        except extract_dxe.BaselineMismatchError as exc:
            print(f"[extract_dxe] ERROR (Baseline Mismatch): {exc}", file=sys.stderr)
            return 2
        except (FileNotFoundError, PayloadExtractError, ValueError) as exc:
            print(f"[payload_extract] ERROR: {exc}", file=sys.stderr)
            return 1

    # Mode 2: Standalone extraction to --out-dir
    if not args.out_dir.strip():
        print("[payload_extract] ERROR: --out-dir is required (or pass --list / --device)", file=sys.stderr)
        return 1

    out_dir = Path(args.out_dir)

    if not args.partitions and args.preset == "seed":
        try:
            info = extract_seed_inputs_from_payload(
                args.source,
                out_dir,
                need_dtb=True,
                target_dtb_model=args.dtb_model.strip() or None,
                full_vendor_boot=args.full_vendor_boot,
                workers=args.workers,
                chunk_size=args.chunk_size,
                headers=extra_headers,
                proxy=proxy_val,
                no_proxy=args.no_proxy,
                timeout=args.timeout,
                retries=args.retries,
                insecure=args.insecure,
                show_progress=show_progress,
            )
        except (FileNotFoundError, PayloadExtractError, ValueError) as exc:
            print(f"[payload_extract] ERROR: {exc}", file=sys.stderr)
            return 1

        pct_saved = (
            (1.0 - info["bytes_read"] / info["source_size_bytes"]) * 100.0
            if info["source_size_bytes"]
            else 0.0
        )
        print(
            f"[payload_extract] Extracted seed inputs in {info['elapsed_sec']:.2f}s -> {out_dir}\n"
            f"  Traffic: {format_bytes(int(info['bytes_read']))} / {format_bytes(int(info['source_size_bytes']))} "
            f"({pct_saved:.2f}% skipped, {info['requests']} request(s))"
        )
        print(
            f"  - uefi.elf: {info['uefi_elf_size_bytes']:,} B "
            f"(trimmed from {info['uefi_raw_size_bytes']:,} B), sha256={info['uefi_elf_sha256']}"
        )
        if info["dtb_mode"] == "stock_dtb_sparse":
            models_note = (
                f", all_models={info['all_dtb_models']}"
                if int(info["dtb_count"]) > 1
                else ""
            )
            print(
                f"  - stock_dtb.dtb: {info['stock_dtb_size_bytes']:,} B "
                f"(sparse {info['vendor_boot_ops_fetched']}/{info['vendor_boot_ops_total']} vendor_boot ops, "
                f"dtb_count={info['dtb_count']}, model={info['selected_dtb_model']!r}{models_note}), "
                f"sha256={info['stock_dtb_sha256']}"
            )
        elif info["dtb_mode"] == "vendor_boot":
            print(
                f"  - vendor_boot.img: {info['vendor_boot_size_bytes']:,} B, "
                f"sha256={info['vendor_boot_sha256']}"
            )
        return 0

    if args.partitions:
        target_parts = list(dict.fromkeys(args.partitions))
        allow_missing = bool(args.allow_missing)
    elif args.preset == "dxe":
        target_parts = list(PRESET_DXE)
        allow_missing = bool(args.allow_missing)
    else:
        target_parts = list(PRESET_ADAPTATION)
        allow_missing = True

    t0 = time.perf_counter()
    try:
        with open_byte_source(
            args.source,
            headers=extra_headers,
            proxy=proxy_val,
            no_proxy=args.no_proxy,
            timeout=args.timeout,
            retries=args.retries,
            insecure=args.insecure,
        ) as src:
            reader = PayloadReader(
                src,
                workers=args.workers,
                chunk_size=args.chunk_size,
                show_progress=show_progress,
            )
            missing = [p for p in target_parts if p not in reader.manifest.partitions]
            if missing and not allow_missing:
                raise PayloadExtractError(
                    f"Requested partition(s) {missing} not found in payload.bin "
                    f"(pass --list to inspect available partitions or --allow-missing to skip)."
                )
            present = [p for p in target_parts if p in reader.manifest.partitions]
            if not present:
                raise PayloadExtractError(
                    f"None of the requested partitions {target_parts} exist in payload.bin"
                )

            results: list[dict] = []
            for pname in present:
                dest = out_dir / f"{pname}.img"
                results.append(reader.extract_partition_to_file(pname, dest))

            elapsed = time.perf_counter() - t0
            pct_saved = (1.0 - src.total_bytes_read / src.size) * 100.0 if src.size else 0.0
            print(
                f"[payload_extract] Extracted {len(results)} partition(s) in {elapsed:.2f}s -> {out_dir}\n"
                f"  Traffic: {format_bytes(src.total_bytes_read)} / {format_bytes(src.size)} "
                f"({pct_saved:.2f}% skipped, {src.total_requests} request(s))"
            )
            for item in results:
                tag = "SHA-256 OK" if item["verified"] else "unverified"
                print(
                    f"  - {item['partition']}.img: {item['size_bytes']:,} B "
                    f"(compressed {format_bytes(item['compressed_bytes'])}), {tag}, sha256={item['sha256']}"
                )
    except (FileNotFoundError, PayloadExtractError, ValueError) as exc:
        print(f"[payload_extract] ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
