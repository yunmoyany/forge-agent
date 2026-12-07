"""SSRF-protected read-only `web_fetch` tool with zero-dependency HTML-to-text extraction."""

from __future__ import annotations

import ipaddress
import re
import socket
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlparse

import httpx

from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
}


def _is_unsafe_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_public_url(url: str, *, resolve_dns: bool = False) -> tuple[bool, str]:
    """Validate that a URL uses http(s) and does not target private/loopback/metadata hosts (SSRF guard)."""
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

    # Optional DNS resolution check at fetch time (prevents DNS rebinding to 127.0.0.1 / 169.254.169.254)
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
        except OSError:
            return True, ""
        for info in infos:
            addr = info[4][0]
            if _is_unsafe_ip(addr):
                return False, f"Blocked host '{host}' resolving to private/internal IP '{addr}' (SSRF guard)."

    return True, ""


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


async def _web_fetch(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    url = str(args.get("url", "")).strip()
    max_chars = min(16000, max(500, int(args.get("max_chars", 6000))))
    ok, reason = validate_public_url(url, resolve_dns=True)
    if not ok:
        return ToolExecutionResult(output=f"Error: {reason}", is_error=True)

    try:
        async with httpx.AsyncClient(
            timeout=15.0,
            follow_redirects=True,
            max_redirects=4,
            headers={"User-Agent": "ForgeAgent/0.15 (+https://github.com/yunmoyany/forge-agent)"},
        ) as client:
            resp = await client.get(url)
            final_url = str(resp.url)
            ok_final, reason_final = validate_public_url(final_url, resolve_dns=True)
            if not ok_final:
                return ToolExecutionResult(output=f"Error: Redirect blocked — {reason_final}", is_error=True)
            resp.raise_for_status()
            ctype = (resp.headers.get("content-type") or "").lower()
            raw_text = resp.text
    except Exception as exc:
        return ToolExecutionResult(output=f"Error fetching '{url}': {exc}", is_error=True)

    body = html_to_readable_text(raw_text) if "html" in ctype else raw_text.strip()
    truncated = len(body) > max_chars
    clipped = body[:max_chars] + ("\n... [content truncated]" if truncated else "")
    return ToolExecutionResult(
        output=f"URL: {final_url}\nContent-Type: {ctype or 'unknown'}\n\n{clipped}",
        metadata={"url": final_url, "chars": len(body), "truncated": truncated},
    )


def build_web_fetch_tool() -> Tool:
    return Tool(
        name="web_fetch",
        description=(
            "Fetch a public HTTP/HTTPS documentation page, RFC, or raw text file and return readable text "
            "(SSRF-protected against localhost/private IPs)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public http:// or https:// URL to fetch."},
                "max_chars": {"type": "integer", "description": "Max readable characters to return (default 6000)."},
            },
            "required": ["url"],
        },
        handler=_web_fetch,
        read_only=False,  # Requires domain approval unless user allows `web_fetch:<host>*`
    )
