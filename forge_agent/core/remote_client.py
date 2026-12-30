"""Remote ForgeAgent SSE client with SSRF/TLS guards and Bearer authentication.

The client talks to a remote ForgeAgent daemon over HTTP(S):

* ``GET  /api/health``
* ``POST /api/sessions``
* ``POST /api/sessions/{session_id}/runs``
* ``GET  /api/runs/{run_id}/events`` (Server-Sent Events)

Security properties:

* Only ``http`` / ``https`` URLs without embedded credentials, query or fragment.
  Plain ``http`` is allowed only for loopback hosts unless the caller
  explicitly opts in with ``allow_insecure_http=True``.
* Hostnames are resolved before connecting; link-local, unspecified, multicast,
  reserved and carrier-grade NAT addresses are rejected (cloud metadata SSRF).
* ``verify_tls=False`` is accepted only for loopback hosts.
* Bearer tokens are sent only in the ``Authorization`` header, never in URLs,
  logs, exception messages or ``repr``.
* Redirects are never followed so the Authorization header cannot leak.
"""

from __future__ import annotations

import inspect
import ipaddress
import json
import socket
from typing import Any, AsyncIterator, Callable
from urllib.parse import quote, urlsplit

import httpx

from forge_agent.core.redaction import redact_text

__all__ = [
    "RemoteClientError",
    "RemoteConfigError",
    "RemoteAuthError",
    "RemoteConnectionError",
    "validate_remote_url",
    "RemoteForgeClient",
]

_TERMINAL_EVENT_TYPES = frozenset({"run_completed", "run_cancelled", "run_failed"})

# Well-known cloud metadata hostnames, rejected before any DNS lookup so a
# permissive resolver or wildcard DNS record cannot map them to a private IP.
_METADATA_HOSTNAMES = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "metadata.public.azure.com",
        "metadata.tencentyun.com",
        "metadata.aliyun.com",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.oraclecloud.com",
        "metadata.yandex.cloud",
    }
)

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_AWS_IPV6_IMDS = ipaddress.ip_address("fd00:ec2::254")

_DEFAULT_PORTS = {"http": 80, "https": 443}


class RemoteClientError(RuntimeError):
    """Base error for remote ForgeAgent client failures."""


class RemoteConfigError(RemoteClientError, ValueError):
    """Invalid remote URL or client configuration."""


class RemoteAuthError(RemoteClientError):
    """Remote server rejected the Bearer token (HTTP 401/403)."""


class RemoteConnectionError(RemoteClientError):
    """Connection failure, timeout, or premature SSE stream termination."""


def _normalize_hostname(host: str) -> str:
    return host.strip().lower().rstrip(".")


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _blocked_ip_reason(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> str | None:
    """Return a short reason when ``ip`` is a forbidden remote target."""
    # Unwrap IPv4-mapped IPv6 (::ffff:169.254.169.254) so it is checked as IPv4.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip == _AWS_IPV6_IMDS:
        return "AWS IPv6 metadata endpoint"
    if ip.is_loopback:
        return None
    if ip.is_link_local:
        return "link-local"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_multicast:
        return "multicast"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
        return "carrier-grade NAT"
    if ip.is_reserved:
        return "reserved"
    return None


def validate_remote_url(
    url: str,
    *,
    verify_tls: bool = True,
    allow_insecure_http: bool = False,
) -> str:
    """Validate and normalize a remote ForgeAgent base URL.

    Returns ``scheme://host[:port]`` without a trailing slash. Raises
    :class:`RemoteConfigError` for malformed URLs, embedded credentials,
    query/fragment components, non-HTTP schemes, unresolvable hostnames and
    SSRF-unsafe destinations (cloud metadata, link-local, unspecified,
    multicast, reserved or CGNAT addresses). Loopback and private LAN
    addresses are allowed for self-hosted deployments; non-loopback hosts
    must use HTTPS unless ``allow_insecure_http=True`` is explicitly passed.
    """
    if not isinstance(url, str):
        raise RemoteConfigError("Remote URL must be a string.")
    if not url:
        raise RemoteConfigError("Remote URL must not be empty.")
    for ch in url:
        if ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch == "\\":
            raise RemoteConfigError("Remote URL contains disallowed whitespace or control characters.")
    raw = url
    if "?" in raw or "#" in raw:
        raise RemoteConfigError("Remote URL must not contain a query string or fragment.")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise RemoteConfigError(f"Invalid remote URL: {redact_text(str(exc))}") from exc
    scheme = (parts.scheme or "").lower()
    if scheme not in _DEFAULT_PORTS:
        raise RemoteConfigError("Remote URL must use http:// or https://.")
    # urlsplit raises ValueError for malformed IPv6 brackets; accessing .hostname
    # can also raise for some malformed inputs.
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise RemoteConfigError(f"Invalid remote URL: {redact_text(str(exc))}") from exc
    if not hostname:
        raise RemoteConfigError("Remote URL must include a hostname.")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise RemoteConfigError("Remote URL must not contain embedded credentials.")
    if parts.path not in ("", "/"):
        raise RemoteConfigError("Remote URL must not contain a path.")
    if port is not None and (port < 1 or port > 65535):
        raise RemoteConfigError("Remote URL port must be between 1 and 65535.")

    host = _normalize_hostname(hostname)
    if not host:
        raise RemoteConfigError("Remote URL must include a hostname.")
    if host in _METADATA_HOSTNAMES:
        raise RemoteConfigError(f"Blocked remote host '{host}' (cloud metadata endpoint).")

    ip_literal = _parse_ip(host)
    if ip_literal is not None:
        addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip_literal]
    else:
        if host == "localhost":
            # Resolve through the system resolver as well; if that fails we
            # still know localhost is loopback by definition.
            try:
                infos = socket.getaddrinfo(
                    host, port or _DEFAULT_PORTS[scheme], type=socket.SOCK_STREAM
                )
            except OSError:
                infos = []
            resolved: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
            for info in infos:
                sockaddr = info[4]
                if not sockaddr:
                    continue
                addr_text = str(sockaddr[0]).split("%", 1)[0]
                parsed = _parse_ip(addr_text)
                if parsed is not None and parsed not in resolved:
                    resolved.append(parsed)
            addresses = resolved or [ipaddress.ip_address("127.0.0.1")]
        else:
            try:
                infos = socket.getaddrinfo(
                    host, port or _DEFAULT_PORTS[scheme], type=socket.SOCK_STREAM
                )
            except (OSError, UnicodeError) as exc:
                raise RemoteConfigError(f"Cannot resolve host '{host}'.") from exc
            resolved = []
            for info in infos:
                sockaddr = info[4]
                if not sockaddr:
                    continue
                addr_text = str(sockaddr[0]).split("%", 1)[0]
                parsed = _parse_ip(addr_text)
                if parsed is not None and parsed not in resolved:
                    resolved.append(parsed)
            if not resolved:
                raise RemoteConfigError(f"Cannot resolve host '{host}'.")
            addresses = resolved

    for ip in addresses:
        reason = _blocked_ip_reason(ip)
        if reason is not None:
            raise RemoteConfigError(f"Blocked remote host '{host}' ({ip}): {reason} address.")
    all_loopback = bool(addresses) and all(ip.is_loopback for ip in addresses)
    if scheme == "http" and not all_loopback and not allow_insecure_http:
        raise RemoteConfigError(
            "Plaintext http:// is only allowed for loopback hosts; use https:// "
            "or explicitly enable allow_insecure_http."
        )
    if not verify_tls and not all_loopback:
        raise RemoteConfigError("TLS verification can only be disabled for loopback hosts")

    host_repr = f"[{host}]" if ":" in host else host
    if port is not None:
        return f"{scheme}://{host_repr}:{port}"
    return f"{scheme}://{host_repr}"


def _safe_int(value: Any) -> int:
    try:
        if value is None or value is False:
            return 0
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return 0


def _safe_float(value: Any) -> float:
    try:
        if value is None or value is False:
            return 0.0
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0


class RemoteForgeClient:
    """Async HTTP/SSE client for a remote ForgeAgent server."""

    def __init__(
        self,
        base_url: str,
        token: str = "",
        *,
        timeout: float = 30.0,
        verify_tls: bool = True,
        allow_insecure_http: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise RemoteConfigError("Remote client timeout must be a positive number.")
        self.base_url = validate_remote_url(
            base_url,
            verify_tls=verify_tls,
            allow_insecure_http=allow_insecure_http,
        )
        self._token = token or ""
        self._verify_tls = bool(verify_tls)
        headers: dict[str, str] = {}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            headers=headers,
            verify=self._verify_tls,
            timeout=httpx.Timeout(float(timeout), connect=min(float(timeout), 10.0)),
            trust_env=False,
            transport=transport,
            follow_redirects=False,
        )

    def __repr__(self) -> str:
        return f"RemoteForgeClient(base_url={self.base_url!r})"

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "RemoteForgeClient":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    # ------------------------------------------------------------------ errors
    def _scrub(self, text: str) -> str:
        scrubbed = redact_text(str(text or ""))
        if self._token:
            scrubbed = scrubbed.replace(self._token, "[REDACTED]")
        return scrubbed

    def _connection_error(self, exc: BaseException) -> RemoteConnectionError:
        detail = self._scrub(str(exc) or exc.__class__.__name__)
        return RemoteConnectionError(
            f"Cannot reach ForgeAgent server at {self.base_url}: {detail}"
        )

    def _status_error(self, code: int, body: str = "") -> RemoteClientError:
        if code in (401, 403):
            return RemoteAuthError(
                f"Remote authentication failed (HTTP {code}). Check FORGE_API_TOKEN/--token."
            )
        return RemoteClientError(
            f"Remote server error (HTTP {code}): {self._scrub(body[:300])}"
        )

    async def _raise_stream_status(self, response: httpx.Response) -> None:
        if response.status_code == 200:
            return
        body = ""
        try:
            await response.aread()
            body = response.text or ""
        except Exception:
            body = ""
        raise self._status_error(response.status_code, body)

    async def _request_json(
        self, method: str, path: str, **kwargs: Any
    ) -> dict[str, Any]:
        try:
            response = await self._client.request(method, path, **kwargs)
        except httpx.HTTPStatusError as exc:
            raise self._status_error(exc.response.status_code, exc.response.text or "") from exc
        except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPError) as exc:
            raise self._connection_error(exc) from exc
        if response.status_code in (401, 403):
            raise self._status_error(response.status_code, response.text or "")
        if response.status_code >= 300:
            raise self._status_error(response.status_code, response.text or "")
        try:
            data = response.json()
        except (ValueError, TypeError) as exc:
            raise RemoteClientError(
                f"Remote server returned invalid JSON from {path}: {self._scrub(str(exc))[:200]}"
            ) from exc
        if not isinstance(data, dict):
            raise RemoteClientError(
                f"Remote server returned an unexpected JSON payload from {path}."
            )
        return data

    # ------------------------------------------------------------------ REST
    async def health(self) -> dict[str, Any]:
        """GET /api/health (does not require a token)."""
        return await self._request_json("GET", "/api/health")

    @staticmethod
    def _session_from_response(data: dict[str, Any]) -> dict[str, Any]:
        inner = data.get("session")
        if isinstance(inner, dict):
            return inner
        return data

    async def create_session(
        self,
        *,
        workspace: str = "",
        title: str = "Remote CLI",
        provider: str | None = None,
        provider_id: str | None = None,
        model: str | None = None,
    ) -> dict[str, Any]:
        """POST /api/sessions and return the created session dict."""
        payload: dict[str, Any] = {}
        if workspace:
            payload["workspace"] = workspace
        if title:
            payload["title"] = title
        if provider:
            payload["provider"] = provider
        if provider_id:
            payload["provider_id"] = provider_id
        if model:
            payload["model"] = model
        data = await self._request_json("POST", "/api/sessions", json=payload)
        return self._session_from_response(data)

    async def start_run(
        self,
        session_id: str,
        prompt: str,
        *,
        permission_mode: str | None = None,
        require_approval_for_edits: bool = True,
        plan_only: bool = False,
        agent_mode: str = "code",
        enable_explorer: bool = True,
        require_verification: bool = False,
        required_task_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """POST /api/sessions/{session_id}/runs -> {"run_id", "session_id", ...}."""
        payload: dict[str, Any] = {
            "prompt": prompt,
            "require_approval_for_edits": bool(require_approval_for_edits),
            "plan_only": bool(plan_only),
            "agent_mode": agent_mode,
            "enable_explorer": bool(enable_explorer),
            "require_verification": bool(require_verification),
            "required_task_ids": list(required_task_ids or []),
        }
        if permission_mode is not None:
            payload["permission_mode"] = permission_mode
        sid = quote(str(session_id), safe="")
        return await self._request_json("POST", f"/api/sessions/{sid}/runs", json=payload)

    async def resolve_approval(
        self,
        approval_id: str,
        *,
        approved: bool = False,
        comment: str = "",
        remember_rule: bool = False,
    ) -> dict[str, Any]:
        """POST /api/approvals/{approval_id} to approve or reject a paused run."""
        clean_id = str(approval_id or "").strip()
        if not clean_id:
            raise RemoteClientError("Remote approval id is required.")
        safe_id = quote(clean_id, safe="")
        payload = {
            "approved": bool(approved),
            "comment": str(comment or ""),
            "remember_rule": bool(remember_rule),
        }
        return await self._request_json("POST", f"/api/approvals/{safe_id}", json=payload)

    @staticmethod
    def _decode_sse_frame(
        raw_data: str, current_name: str | None, event_id: int | None
    ) -> dict[str, Any] | None:
        if raw_data.strip() == "[DONE]":
            return None
        try:
            parsed = json.loads(raw_data)
        except (ValueError, TypeError) as exc:
            raise RemoteConnectionError("Invalid SSE JSON frame") from exc
        if not isinstance(parsed, dict):
            raise RemoteConnectionError("Invalid SSE JSON frame")
        parsed.setdefault("_sse_id", event_id)
        parsed.setdefault("_sse_event", current_name)
        return parsed

    # ------------------------------------------------------------------ SSE
    async def stream_run_events(
        self, run_id: str, *, after_id: int = 0
    ) -> AsyncIterator[dict[str, Any]]:
        """Yield parsed SSE event dicts until a terminal run event is seen.

        Raises :class:`RemoteAuthError` for 401/403, :class:`RemoteClientError`
        for other non-200 responses, and :class:`RemoteConnectionError` for
        malformed JSON frames or a stream that ends before a terminal event.
        """
        safe_run_id = quote(str(run_id), safe="")
        params = {"after_id": after_id} if after_id else None
        event_id: int | None = None
        event_name: str | None = None
        data_lines: list[str] = []
        try:
            async with self._client.stream(
                "GET", f"/api/runs/{safe_run_id}/events", params=params
            ) as response:
                await self._raise_stream_status(response)
                async for raw_line in response.aiter_lines():
                    line = raw_line.rstrip("\r")
                    if line == "":
                        if data_lines:
                            raw_data = "\n".join(data_lines)
                            data_lines = []
                            current_name = event_name
                            event_name = None
                            parsed = self._decode_sse_frame(raw_data, current_name, event_id)
                            if parsed is None:
                                continue
                            yield parsed
                            ev_type = str(
                                parsed.get("type") or parsed.get("_sse_event") or ""
                            )
                            if ev_type in _TERMINAL_EVENT_TYPES:
                                return
                        else:
                            event_name = None
                        continue
                    if line.startswith(":"):
                        continue
                    if ":" in line:
                        field, value = line.split(":", 1)
                        if value.startswith(" "):
                            value = value[1:]
                    else:
                        field, value = line, ""
                    if field == "data":
                        data_lines.append(value)
                    elif field == "event":
                        event_name = value
                    elif field == "id":
                        try:
                            event_id = int(value.strip())
                        except (TypeError, ValueError):
                            pass
                    # retry and unknown fields are ignored.
                # SSE frames are normally terminated by a blank line, but some
                # servers close the connection right after the final data line.
                # Flush that trailing frame before treating EOF as a disconnect.
                if data_lines:
                    raw_data = "\n".join(data_lines)
                    data_lines = []
                    current_name = event_name
                    event_name = None
                    parsed = self._decode_sse_frame(raw_data, current_name, event_id)
                    if parsed is not None:
                        yield parsed
                        ev_type = str(
                            parsed.get("type") or parsed.get("_sse_event") or ""
                        )
                        if ev_type in _TERMINAL_EVENT_TYPES:
                            return
        except httpx.ConnectError as exc:
            raise self._connection_error(exc) from exc
        except (httpx.RemoteProtocolError, httpx.ReadError, httpx.TimeoutException) as exc:
            raise RemoteConnectionError(
                "SSE stream disconnected before run completed"
            ) from exc
        except (httpx.TransportError, httpx.HTTPError) as exc:
            raise self._connection_error(exc) from exc
        raise RemoteConnectionError("SSE stream disconnected before run completed")

    # ------------------------------------------------------------------ run
    @staticmethod
    def _terminal_result(
        run_id: str, session_id: str, event: dict[str, Any]
    ) -> dict[str, Any]:
        ev_type = str(event.get("type") or event.get("_sse_event") or "")
        payload = event.get("payload")
        if not isinstance(payload, dict):
            payload = {}
        if ev_type == "run_failed":
            status = "failed"
            final_answer = str(payload.get("error") or payload.get("final_answer") or "")
        elif ev_type == "run_cancelled":
            status = "cancelled"
            final_answer = str(
                payload.get("reason") or payload.get("final_answer") or ""
            )
        else:
            raw_status = str(payload.get("status") or "completed").strip().lower()
            if raw_status in {"completed", "cancelled", "failed"}:
                status = raw_status
            else:
                status = "failed"
            final_answer = str(payload.get("final_answer") or "")
        return {
            "run_id": run_id,
            "session_id": session_id,
            "status": status,
            "final_answer": final_answer,
            "total_tokens": _safe_int(payload.get("total_tokens")),
            "estimated_cost_usd": _safe_float(payload.get("estimated_cost_usd")),
            "steps": _safe_int(payload.get("steps")),
        }

    async def run(
        self,
        prompt: str,
        *,
        session_id: str | None = None,
        workspace: str = "",
        title: str = "Remote CLI",
        provider: str | None = None,
        provider_id: str | None = None,
        model: str | None = None,
        on_event: Callable[[dict[str, Any]], Any] | None = None,
        **start_kwargs: Any,
    ) -> dict[str, Any]:
        """Create (or reuse) a session, start a run, and stream it to completion."""
        sid = str(session_id).strip() if session_id else ""
        if not sid:
            created = await self.create_session(
                workspace=workspace,
                title=title,
                provider=provider,
                provider_id=provider_id,
                model=model,
            )
            sid = str(created.get("id") or "").strip()
            if not sid:
                inner = created.get("session")
                if isinstance(inner, dict):
                    sid = str(inner.get("id") or "").strip()
            if not sid:
                raise RemoteClientError("Remote server did not return a session id.")
        started = await self.start_run(sid, prompt, **start_kwargs)
        run_id = str(started.get("run_id") or "").strip()
        if not run_id:
            raise RemoteClientError("Remote server did not return a run id.")

        event_count = 0
        terminal_event: dict[str, Any] | None = None
        result: dict[str, Any] = {
            "run_id": run_id,
            "session_id": sid,
            "status": "failed",
            "final_answer": "",
            "total_tokens": 0,
            "estimated_cost_usd": 0.0,
            "steps": 0,
        }
        async for event in self.stream_run_events(run_id):
            event_count += 1
            if on_event is not None:
                maybe = on_event(event)
                if inspect.isawaitable(maybe):
                    await maybe
            ev_type = str(event.get("type") or event.get("_sse_event") or "")
            if ev_type in _TERMINAL_EVENT_TYPES:
                terminal_event = event
                result = self._terminal_result(run_id, sid, event)
        if terminal_event is None:
            raise RemoteConnectionError(
                "SSE stream disconnected before run completed"
            )
        result["terminal_event"] = terminal_event
        result["event_count"] = event_count
        return result
