"""SSRF-protected read-only `web_fetch` tool with pre-hop redirect validation, streaming byte cap, and HTML-to-text."""

from __future__ import annotations

import asyncio
import codecs
import ipaddress
import re
import socket
import zlib
from html.parser import HTMLParser
from typing import Any, Callable
from urllib.parse import urljoin

import httpcore
import httpx

from forge_agent import __version__
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult

_MAX_FETCH_BYTES = 2 * 1024 * 1024  # 2 MB hard download cap to prevent OOM
_MAX_REDIRECTS = 4
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
}


_SHORTHAND_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]*|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]*|\d+)){0,3}$", re.IGNORECASE)


def _is_unsafe_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _parse_public_url(raw: str) -> tuple[httpx.URL | None, str]:
    """Parse and IDNA/UTS#46-normalize URLs via httpx.URL without ever raising on malformed inputs."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return None, "URL is empty."
    try:
        parsed = httpx.URL(cleaned)
    except (httpx.InvalidURL, ValueError) as exc:
        return None, f"Blocked malformed URL: {exc}"
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        return None, f"Blocked non-HTTP(S) URL scheme '{parsed.scheme}'."
    try:
        port = parsed.port
        if port is not None and not (1 <= port <= 65535):
            return None, f"Blocked invalid URL port '{port}'."
    except ValueError as exc:
        return None, f"Blocked malformed URL port: {exc}"
    host = (parsed.host or "").strip().lower().rstrip(".")
    if not host:
        return None, "URL is missing a valid hostname."
    if parsed.username or parsed.password or _url_has_userinfo(cleaned):
        return None, "Blocked URL containing embedded credentials (userinfo is not allowed)."
    return parsed, ""


def _url_has_userinfo(raw_url: str) -> bool:
    """Detect `user[:pass]@` before the first `/`, `?`, or `#` even if httpx normalizes it away."""
    try:
        without_scheme = raw_url.split("://", 1)[1]
    except IndexError:
        return False
    authority = re.split(r"[/?#]", without_scheme, maxsplit=1)[0]
    return "@" in authority


def _resolve_and_validate_host_ips(host: str, port: int) -> tuple[list[str], str]:
    """Resolve DNS once and verify EVERY returned IP is globally routable (fail-closed SSRF guard)."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return [], f"Blocked host '{host}': DNS resolution failed (fail-closed SSRF guard)."
    if not infos:
        return [], f"Blocked host '{host}': DNS returned no addresses (SSRF guard)."
    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        if _is_unsafe_ip(addr):
            return [], f"Blocked host '{host}' resolving to private/internal IP '{addr}' (SSRF guard)."
        if addr not in ips:
            ips.append(addr)
    return ips, ""


class _SSRFPinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """DNS-rebinding-safe network backend: resolves DNS once, validates every IP, and dials the pinned IP directly."""

    def __init__(self, inner: httpcore.AsyncNetworkBackend | None = None) -> None:
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        clean_host = (host or "").strip().lower().rstrip(".")
        if clean_host in _BLOCKED_HOSTNAMES or clean_host.endswith(".local") or clean_host.endswith(".internal"):
            raise ValueError(f"Blocked internal/metadata host '{clean_host}' (SSRF guard).")
        try:
            ip = ipaddress.ip_address(clean_host)
            if _is_unsafe_ip(str(ip)):
                raise ValueError(f"Blocked non-public IP address '{clean_host}' (SSRF guard).")
            pinned_ips = [str(ip)]
        except ValueError as exc:
            if "SSRF guard" in str(exc):
                raise
            if _SHORTHAND_IPV4_RE.match(clean_host):
                raise ValueError(f"Blocked numeric/shorthand IP literal '{clean_host}' (SSRF guard).")
            pinned_ips, err = await asyncio.to_thread(_resolve_and_validate_host_ips, clean_host, int(port))
            if err or not pinned_ips:
                raise ValueError(err or f"Blocked host '{clean_host}' (SSRF guard).")

        last_exc: Exception | None = None
        for ip_addr in pinned_ips:
            try:
                return await self._inner.connect_tcp(
                    ip_addr,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Any = None
    ) -> httpcore.AsyncNetworkStream:
        raise ValueError("Unix domain sockets are blocked by SSRF guard.")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def validate_public_url(url: str, *, resolve_dns: bool = False) -> tuple[bool, str]:
    """Validate that a URL uses http(s) and does not target private/loopback/CGNAT/metadata hosts (SSRF guard)."""
    parsed, parse_err = _parse_public_url(url)
    if parsed is None:
        return False, parse_err
    host = (parsed.host or "").strip().lower().rstrip(".")
    if host in _BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        return False, f"Blocked internal/metadata host '{host}' (SSRF guard)."

    # Check direct IP literals (IPv4 & IPv6)
    try:
        ip = ipaddress.ip_address(host)
        if _is_unsafe_ip(str(ip)):
            return False, f"Blocked non-public IP address '{host}' (SSRF guard)."
        return True, ""
    except ValueError:
        pass

    # Block obfuscated decimal/hex/octal/shorthand IPv4 literals (e.g. 2130706433, 0x7f000001, 127.1)
    if _SHORTHAND_IPV4_RE.match(host):
        return False, f"Blocked numeric/shorthand IP literal '{host}' (SSRF guard)."

    # Optional DNS resolution check at fetch time
    if resolve_dns:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        _ips, err = _resolve_and_validate_host_ips(host, int(port))
        if err:
            return False, err

    return True, ""


async def _validate_public_url_async(url: str, *, resolve_dns: bool = True) -> tuple[bool, str]:
    """Non-blocking async SSRF validation (offloads DNS lookup to threadpool without blocking event loop)."""
    if not resolve_dns:
        return validate_public_url(url, resolve_dns=False)
    return await asyncio.to_thread(validate_public_url, url, resolve_dns=True)


class _ReadableHTMLParser(HTMLParser):
    """Minimal stdlib HTML-to-readable-text extractor stripping script/style boilerplate."""

    _SKIP_TAGS = {"script", "style", "noscript", "svg", "iframe"}
    _BLOCK_TAGS = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "section", "article"}

    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
        elif self._skip_depth == 0 and t in self._BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif self._skip_depth == 0 and t in self._BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
        compact = "\n".join(ln for ln in lines if ln)
        return re.sub(r"\n{3,}", "\n\n", compact).strip()


def html_to_readable_text(html_str: str) -> str:
    parser = _ReadableHTMLParser()
    parser.feed(html_str)
    parser.close()
    return parser.get_text()


async def _read_bounded_body(resp: httpx.Response, max_bytes: int) -> tuple[bytes, bool]:
    """Stream response bytes with a hard cap on DECOMPRESSED output (prevents gzip/deflate bombs).

    Returns `(decoded_bytes, truncated)`. Live streaming responses (`aiter_raw`) never decode more than
    `max_bytes` in a single zlib call. Preloaded `Response(content=...)` objects are already decoded by httpx.
    """
    limit = max(1, int(max_bytes or 1))
    if resp.is_stream_consumed or hasattr(resp, "_content"):
        content = bytes(resp.content)
        return content[:limit], len(content) > limit

    ce = (resp.headers.get("content-encoding") or "").split(",")[0].split(";")[0].strip().lower()
    out = bytearray()
    truncated = False

    if ce in {"", "identity"}:
        async for chunk in resp.aiter_raw():
            remaining = limit - len(out)
            if remaining <= 0:
                truncated = True
                break
            if len(chunk) > remaining:
                out.extend(chunk[:remaining])
                truncated = True
                break
            out.extend(chunk)
        return bytes(out), truncated

    if ce in {"gzip", "x-gzip", "deflate"}:
        wbits = 16 + zlib.MAX_WBITS if ce in {"gzip", "x-gzip"} else zlib.MAX_WBITS
        decomp = zlib.decompressobj(wbits)
        tried_raw_deflate = False
        async for raw_chunk in resp.aiter_raw():
            data = raw_chunk
            while data and not truncated:
                remaining = limit - len(out)
                if remaining <= 0:
                    truncated = True
                    break
                try:
                    piece = decomp.decompress(data, remaining)
                except zlib.error:
                    if ce == "deflate" and not tried_raw_deflate and len(out) == 0:
                        # Raw DEFLATE without zlib header fallback.
                        tried_raw_deflate = True
                        decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                        continue
                    raise
                out.extend(piece)
                unconsumed = decomp.unconsumed_tail
                data = unconsumed
                if len(out) >= limit:
                    truncated = bool(unconsumed or not decomp.eof)
                    break
                if not unconsumed:
                    break
            if truncated:
                break
        if len(out) > limit:
            del out[limit:]
        return bytes(out), truncated

    # Other encodings (e.g. brotli): use httpx's incremental decoder, still bounded by output byte cap.
    async for chunk in resp.aiter_bytes():
        remaining = limit - len(out)
        if remaining <= 0:
            truncated = True
            break
        if len(chunk) > remaining:
            out.extend(chunk[:remaining])
            truncated = True
            break
        out.extend(chunk)
    return bytes(out), truncated


async def fetch_url_safely(
    url: str,
    *,
    max_bytes: int = _MAX_FETCH_BYTES,
    max_redirects: int = _MAX_REDIRECTS,
    resolve_dns: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
    redirect_policy_check: Callable[..., tuple[bool, str]] | None = None,
    total_timeout: float = 45.0,
) -> tuple[str, str, str, bool]:
    """Fetch a public URL with DNS-pinned SSRF protection, pre-hop redirect policy validation, and bounded streaming.

    Returns `(final_url, content_type, decoded_text, truncated_by_bytes)`.
    Raises `ValueError` on SSRF/policy violation / excessive redirects or `httpx.HTTPError` on network/HTTP failures.

    Environment proxy variables (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`) are deliberately ignored
    (`trust_env=False`) so a proxy cannot fetch internal/metadata URLs on our behalf and bypass DNS pinning.
    `total_timeout` bounds the entire redirect chain + body download wall-clock duration (anti slow-drip DoS).
    """
    initial_url = (url or "").strip()
    current_url = initial_url
    safe_total_timeout = max(1.0, min(180.0, float(total_timeout or 45.0)))
    max_b = max(1024, int(max_bytes or _MAX_FETCH_BYTES))
    max_red = max(0, min(10, int(max_redirects)))
    ok, reason = await _validate_public_url_async(current_url, resolve_dns=resolve_dns)
    if not ok:
        raise ValueError(reason)

    effective_transport = transport
    if effective_transport is None and resolve_dns:
        # Pin validated DNS IP directly at the TCP dial layer to defeat DNS Rebinding (TOCTOU)
        t = httpx.AsyncHTTPTransport()
        if hasattr(t, "_pool") and hasattr(t._pool, "_network_backend"):
            t._pool._network_backend = _SSRFPinnedNetworkBackend(t._pool._network_backend)
        effective_transport = t

    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(15.0, connect=10.0),
        "follow_redirects": False,
        "trust_env": False,
        "headers": {
            "User-Agent": f"ForgeAgent/{__version__} (+https://github.com/yunmoyany/forge-agent)",
            "Accept": "text/html,application/xhtml+xml,text/plain,application/json,application/xml;q=0.9,*/*;q=0.5",
            "Accept-Encoding": "gzip, deflate",
        },
    }
    if effective_transport is not None:
        client_kwargs["transport"] = effective_transport

    try:
        async with asyncio.timeout(safe_total_timeout):
            async with httpx.AsyncClient(**client_kwargs) as client:
                for hop in range(max_red + 1):
                    async with client.stream("GET", current_url) as resp:
                        if resp.status_code in _REDIRECT_STATUSES:
                            loc = (resp.headers.get("location") or "").strip()
                            if not loc:
                                raise ValueError(f"Redirect response ({resp.status_code}) missing Location header.")
                            if hop >= max_red:
                                raise ValueError(f"Too many redirects (exceeded limit of {max_red}).")
                            next_url = urljoin(current_url, loc)
                            # CRITICAL: Validate redirect destination BEFORE sending the next HTTP hop!
                            ok_next, reason_next = await _validate_public_url_async(next_url, resolve_dns=resolve_dns)
                            if not ok_next:
                                raise ValueError(f"Redirect blocked before request — {reason_next}")
                            if redirect_policy_check is not None:
                                pol_ok, pol_reason = _call_redirect_policy(redirect_policy_check, initial_url, next_url)
                                if not pol_ok:
                                    raise ValueError(f"Redirect blocked by permission policy — {pol_reason}")
                            current_url = next_url
                            continue

                        resp.raise_for_status()
                        ctype = (resp.headers.get("content-type") or "").lower()
                        buf, byte_truncated = await _read_bounded_body(resp, max_b)
                        encoding = resp.encoding or "utf-8"
                        try:
                            codecs.lookup(encoding)
                        except (LookupError, ValueError):
                            encoding = "utf-8"
                        raw_text = bytes(buf).decode(encoding, errors="replace")
                        return current_url, ctype, raw_text, byte_truncated
    except TimeoutError as exc:
        raise httpx.ReadTimeout(
            f"web_fetch total timeout exceeded after {safe_total_timeout:.0f}s."
        ) from exc

    raise ValueError(f"Too many redirects (exceeded limit of {max_red}).")


def _call_redirect_policy(
    checker: Callable[..., tuple[bool, str]], initial_url: str, next_url: str
) -> tuple[bool, str]:
    import inspect

    try:
        sig = inspect.signature(checker)
        positional = [
            p for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
        if has_varargs or len(positional) >= 2:
            return checker(initial_url, next_url)
    except (TypeError, ValueError):
        pass
    return checker(next_url)


async def _web_fetch(
    args: dict[str, Any],
    ctx: ToolContext,
    *,
    redirect_policy_check: Callable[..., tuple[bool, str]] | None = None,
) -> ToolExecutionResult:
    url = str(args.get("url", "")).strip()
    max_chars = min(150_000, max(500, int(args.get("max_chars", 24_000))))

    try:
        final_url, ctype, raw_text, byte_truncated = await fetch_url_safely(
            url, redirect_policy_check=redirect_policy_check
        )
    except ValueError as exc:
        return ToolExecutionResult(output=f"Error: {exc}", is_error=True)
    except Exception as exc:
        return ToolExecutionResult(output=f"Error fetching '{url}': {exc}", is_error=True)

    body = html_to_readable_text(raw_text) if "html" in ctype else raw_text.strip()
    truncated = byte_truncated or len(body) > max_chars
    clipped = body[:max_chars] + ("\n... [content truncated]" if truncated else "")
    return ToolExecutionResult(
        output=f"URL: {final_url}\nContent-Type: {ctype or 'unknown'}\n\n{clipped}",
        metadata={"url": final_url, "content_type": ctype, "truncated": truncated},
    )


def build_web_fetch_tool(
    *, redirect_policy_check: Callable[..., tuple[bool, str]] | None = None
) -> Tool:
    async def _handler(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        return await _web_fetch(args, ctx, redirect_policy_check=redirect_policy_check)

    return Tool(
        name="web_fetch",
        description=(
            "Fetch a public HTTP/HTTPS web page or documentation URL and return clean readable text. "
            "Strictly blocks private/loopback/metadata IPs (SSRF protection, including pre-hop redirects) "
            "and caps download size to 2 MB."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public http:// or https:// URL to fetch."},
                "max_chars": {
                    "type": "integer",
                    "description": "Maximum characters to return (500..150000, default 24000; oversized pages spill to .forge/tool_outputs/).",
                    "default": 24000,
                },
            },
            "required": ["url"],
        },
        handler=_handler,
        read_only=True,
    )
