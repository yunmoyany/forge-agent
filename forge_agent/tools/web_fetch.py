"""SSRF-protected read-only `web_fetch` tool with pre-hop redirect validation, streaming byte cap, and HTML-to-text."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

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


def validate_public_url(url: str, *, resolve_dns: bool = False) -> tuple[bool, str]:
    """Validate that a URL uses http(s) and does not target private/loopback/CGNAT/metadata hosts (SSRF guard)."""
    raw = (url or "").strip()
    if not raw:
        return False, "URL is empty."
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, f"Blocked non-HTTP(S) URL scheme '{parsed.scheme}'."
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "URL is missing a valid hostname."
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

    # Optional DNS resolution check at fetch time (prevents DNS rebinding to 127.0.0.1 / 169.254.169.254 / 100.100.100.200)
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
        except OSError:
            return False, f"Blocked host '{host}': DNS resolution failed (fail-closed SSRF guard)."
        if not infos:
            return False, f"Blocked host '{host}': DNS returned no addresses (SSRF guard)."
        for info in infos:
            addr = info[4][0]
            if _is_unsafe_ip(addr):
                return False, f"Blocked host '{host}' resolving to private/internal IP '{addr}' (SSRF guard)."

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


async def fetch_url_safely(
    url: str,
    *,
    max_bytes: int = _MAX_FETCH_BYTES,
    max_redirects: int = _MAX_REDIRECTS,
    resolve_dns: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[str, str, str, bool]:
    """Fetch a public URL with strict pre-hop redirect SSRF validation and bounded streaming download.

    Returns `(final_url, content_type, decoded_text, truncated_by_bytes)`.
    Raises `ValueError` on SSRF violation / excessive redirects or `httpx.HTTPError` on network/HTTP failures.
    """
    current_url = (url or "").strip()
    ok, reason = await _validate_public_url_async(current_url, resolve_dns=resolve_dns)
    if not ok:
        raise ValueError(reason)

    client_kwargs: dict[str, Any] = {
        "timeout": 15.0,
        "follow_redirects": False,
        "headers": {"User-Agent": f"ForgeAgent/{__version__} (+https://github.com/yunmoyany/forge-agent)"},
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        for hop in range(max_redirects + 1):
            async with client.stream("GET", current_url) as resp:
                if resp.status_code in _REDIRECT_STATUSES:
                    loc = (resp.headers.get("location") or "").strip()
                    if not loc:
                        raise ValueError(f"Redirect response ({resp.status_code}) missing Location header.")
                    if hop >= max_redirects:
                        raise ValueError(f"Too many redirects (exceeded limit of {max_redirects}).")
                    next_url = urljoin(current_url, loc)
                    # CRITICAL: Validate redirect destination BEFORE sending the next HTTP hop!
                    ok_next, reason_next = await _validate_public_url_async(next_url, resolve_dns=resolve_dns)
                    if not ok_next:
                        raise ValueError(f"Redirect blocked before request — {reason_next}")
                    current_url = next_url
                    continue

                resp.raise_for_status()
                ctype = (resp.headers.get("content-type") or "").lower()
                buf = bytearray()
                byte_truncated = False
                async for chunk in resp.aiter_bytes():
                    remaining = max_bytes - len(buf)
                    if remaining <= 0:
                        byte_truncated = True
                        break
                    if len(chunk) > remaining:
                        buf.extend(chunk[:remaining])
                        byte_truncated = True
                        break
                    buf.extend(chunk)
                encoding = resp.encoding or "utf-8"
                raw_text = bytes(buf).decode(encoding, errors="replace")
                return current_url, ctype, raw_text, byte_truncated

    raise ValueError(f"Too many redirects (exceeded limit of {max_redirects}).")


async def _web_fetch(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    url = str(args.get("url", "")).strip()
    max_chars = min(150_000, max(500, int(args.get("max_chars", 24_000))))

    try:
        final_url, ctype, raw_text, byte_truncated = await fetch_url_safely(url)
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


def build_web_fetch_tool() -> Tool:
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
        handler=_web_fetch,
        read_only=True,
    )
