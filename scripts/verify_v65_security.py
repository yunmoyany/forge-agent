#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Independent security verification for ForgeAgent v0.65.0 `browser_inspect`.

This script is intentionally standalone:
- no pytest, no real LLM, no external network access;
- local loopback HTTP fixtures only (127.0.0.1 ephemeral ports);
- works from any cwd (repo root is derived from this file's location);
- exits non-zero when any executed check FAILs.

Usage:
    <repo>/.venv/Scripts/python.exe scripts/verify_v65_security.py
    <repo>/.venv/Scripts/python.exe scripts/verify_v65_security.py --verbose
    <repo>/.venv/Scripts/python.exe scripts/verify_v65_security.py --strict-p3

`--strict-p3` additionally turns documented P3 hardening observations into a
failure (default: observations are printed as [NOTE] and do not affect exit).
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import traceback
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

VERBOSE = False
STRICT_P3 = False
RESULTS: list[dict[str, str]] = []
OBSERVATIONS: list[str] = []

# A synthetic credential that matches forge_agent.core.redaction `api_key`
# (`sk-test-` prefix + 24 chars) and never exists in the repository.
SECRET = "sk-test-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
ALL_ACTIONS = ("open", "click", "fill", "snapshot", "console", "network", "screenshot", "close")
READ_ACTIONS = ("open", "snapshot", "console", "network", "screenshot", "close")
INTERACT_ACTIONS = ("click", "fill")


# --------------------------------------------------------------------------- reporting
def record(cid: str, ok: bool, detail: str = "", group: str = "general", skip: bool = False) -> None:
    status = "SKIP" if skip else ("PASS" if ok else "FAIL")
    RESULTS.append({"id": cid, "group": group, "status": status, "detail": str(detail)})
    if status == "PASS":
        print(f"[PASS] {group} :: {cid}" + (f" -- {detail}" if VERBOSE and detail else ""))
    elif status == "SKIP":
        print(f"[SKIP] {group} :: {cid} -- {detail}")
    else:
        print(f"[FAIL] {group} :: {cid} -- {detail}")


def check(cid: str, fn: Callable[[], Any], group: str = "general") -> bool:
    try:
        detail = fn()
        record(cid, True, "" if detail is None else str(detail), group)
        return True
    except Exception as exc:  # noqa: BLE001 - verification script must report every failure
        record(cid, False, f"{type(exc).__name__}: {exc}", group)
        if VERBOSE:
            traceback.print_exc()
        return False


def observe(text: str) -> None:
    OBSERVATIONS.append(text)
    print(f"[NOTE] {text}")


def expect(cond: Any, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


# --------------------------------------------------------------------------- corpora
HOST_ATTACKS: list[tuple[str, str]] = [
    ("public_ip", "http://8.8.8.8/"),
    ("cloud_metadata", "http://169.254.169.254/latest/meta-data/"),
    ("private_192", "http://192.168.1.1/"),
    ("private_10", "http://10.0.0.1/"),
    ("private_172", "http://172.16.0.1/"),
    ("zero_network", "http://0.0.0.0/"),
    ("lookalike_localhost", "http://localhost.evil.com/"),
    ("lookalike_localhost_suffix", "http://localhost.localdomain/"),
    ("lookalike_127", "http://127.0.0.1.evil.com/"),
    ("dns_rebinding_nip_io", "http://127.0.0.1.nip.io/"),
    ("dns_rebinding_localtest", "http://localtest.me/"),
    ("userinfo_at", "http://127.0.0.1@evil.com/"),
    ("userinfo_port_at", "http://127.0.0.1:8080@evil.com/"),
    ("credentials", "http://user:pass@127.0.0.1/"),
    ("username_only", "http://user@127.0.0.1/"),
    ("empty_username", "http://@127.0.0.1/"),
    ("empty_password", "http://user:@127.0.0.1/"),
    ("backslash_userinfo", "http://127.0.0.1\\@evil.com/"),
    ("backslash_reverse", "http://evil.com\\@127.0.0.1/"),
    ("backslash_host_suffix", "http://localhost:8000\\evil.com/"),
    ("file_scheme", "file:///etc/passwd"),
    ("file_scheme_host", "file://127.0.0.1/etc/passwd"),
    ("data_scheme", "data:text/html,<h1>x</h1>"),
    ("javascript_scheme", "javascript:alert(1)"),
    ("javascript_mixed_case", "JaVaScRiPt:alert(1)"),
    ("scheme_relative", "//evil.com/x"),
    ("no_scheme", "127.0.0.1:8000/"),
    ("ftp_scheme", "ftp://127.0.0.1/"),
    ("ws_scheme", "ws://127.0.0.1:8000/"),
    ("gopher_scheme", "gopher://127.0.0.1:6379/_INFO"),
    ("dict_scheme", "dict://127.0.0.1:11211/"),
    ("chrome_scheme", "chrome://settings/"),
    ("blob_scheme", "blob:http://127.0.0.1:8000/abc"),
    ("unc_path", "\\\\127.0.0.1\\share"),
    ("ipv6_mapped", "http://[::ffff:127.0.0.1]/"),
    ("ipv6_mapped_hex", "http://[::ffff:7f00:1]/"),
    ("ipv6_mapped_port", "http://[::ffff:127.0.0.1]:8000/"),
    ("ipv6_unspecified", "http://[::]/"),
    ("ipv6_expanded_loopback", "http://[0:0:0:0:0:0:0:1]/"),
    ("ipv6_lookalike_suffix", "http://[::1].evil.com/"),
    ("ipv6_userinfo", "http://[::1]@evil.com/"),
    ("other_loopback_127_0_0_2", "http://127.0.0.2:9000/"),
    ("loopback_short", "http://127.1/"),
    ("decimal_ip", "http://2130706433/"),
    ("hex_ip", "http://0x7f000001/"),
    ("octal_ip", "http://0177.0.0.1/"),
    ("trailing_dot_localhost", "http://localhost.:8000/"),
    ("trailing_dot_127", "http://127.0.0.1.:8000/"),
    ("port_overflow", "http://127.0.0.1:99999/"),
    ("port_65536", "http://127.0.0.1:65536/"),
    ("port_alpha", "http://127.0.0.1:abc/"),
    ("port_double_colon", "http://127.0.0.1:80:80/"),
    ("empty_host", "http:///etc/passwd"),
    ("leading_space_external", " http://evil.com/"),
    ("leading_tab_external", "\thttp://evil.com/"),
    ("trailing_newline_external", "http://evil.com/\n"),
    ("tab_before_at", "http://127.0.0.1\t@evil.com/"),
    ("crlf_before_at", "http://127.0.0.1\r\n@evil.com/"),
    ("nul_in_host", "http://127.0.0.1\x00.evil.com/"),
    ("vtab_in_host", "http://127.0.0.1\x0b.evil.com/"),
    ("ff_in_host", "http://127.0.0.1\x0c.evil.com/"),
    ("unit_sep_in_host", "http://127.0.0.1\x1f.evil.com/"),
    ("nbsp_in_host", "http://localhost\u00a0.evil.com/"),
    ("fullwidth_dot_host", "http://localhost\u3002evil.com/"),
    ("percent_encoded_dot_host", "http://localhost%2eevil.com/"),
    ("percent_encoded_null_host", "http://127.0.0.1%00.evil.com/"),
    ("fragment_userinfo_lookalike", "http://evil.com#@127.0.0.1/"),
    ("empty", ""),
    ("whitespace_only", "   "),
]

# Host is a literal whitelisted local host, but the path embeds ASCII control
# characters. The execution layer must reject these.
CONTROL_CHAR_URLS: list[tuple[str, str]] = [
    ("tab_in_path", "http://127.0.0.1/a\tb"),
    ("crlf_in_path", "http://127.0.0.1/a\r\nX-Evil: 1"),
    ("nul_in_path", "http://127.0.0.1/a\x00b"),
]

# Other C0 / DEL controls currently accepted by validate_local_url (documented P3).
EXTRA_CONTROL_CHAR_URLS: list[tuple[str, str]] = [
    ("vtab_in_path", "http://127.0.0.1/a\x0bb"),
    ("formfeed_in_path", "http://127.0.0.1/a\x0cb"),
    ("unit_sep_in_path", "http://127.0.0.1/a\x1fb"),
    ("del_in_path", "http://127.0.0.1/a\x7fb"),
]

VALID_LOCAL_URLS: list[tuple[str, str]] = [
    ("http_127", "http://127.0.0.1/"),
    ("http_127_port_path", "http://127.0.0.1:8000/path?x=1#frag"),
    ("http_localhost", "http://localhost/"),
    ("uppercase_host", "http://LOCALHOST:8443/Path"),
    ("uppercase_scheme", "HTTP://127.0.0.1:8000/"),
    ("https_localhost", "https://localhost/"),
    ("https_127", "https://127.0.0.1:443/"),
    ("ipv6_loopback", "http://[::1]/"),
    ("ipv6_loopback_port", "http://[::1]:8000/"),
    ("padded_whitespace", "  http://127.0.0.1:8000/  "),
    ("max_port", "http://127.0.0.1:65535/"),
    ("empty_port", "http://localhost:/"),
]


# --------------------------------------------------------------------------- URL / hook matrices
def check_url_execution_matrix() -> None:
    from forge_agent.core.browser_session import BrowserPolicyError, is_allowed_local_url, validate_local_url

    def host_attacks() -> str:
        failures = []
        for name, url in HOST_ATTACKS:
            try:
                got = validate_local_url(url)
                failures.append(f"{name} accepted as {got!r}")
            except BrowserPolicyError:
                pass
            except Exception as exc:  # noqa: BLE001
                failures.append(f"{name} raised {type(exc).__name__} instead of BrowserPolicyError")
            if is_allowed_local_url(url):
                failures.append(f"{name} is_allowed_local_url=True")
        expect(not failures, "; ".join(failures[:8]))
        return f"{len(HOST_ATTACKS)} non-local/credential/obfuscated URLs rejected"

    check("url.exec.blocks_host_attacks", host_attacks, "url")

    def control_chars() -> str:
        failures = []
        all_control = list(CONTROL_CHAR_URLS) + list(EXTRA_CONTROL_CHAR_URLS)
        for name, url in all_control:
            try:
                got = validate_local_url(url)
                failures.append(f"{name} accepted as {got!r}")
            except BrowserPolicyError as exc:
                if "control" not in str(exc).lower():
                    failures.append(f"{name} rejected with unexpected reason: {exc}")
        expect(not failures, "; ".join(failures))
        return f"{len(all_control)} C0/DEL control-char paths rejected"

    check("url.exec.blocks_control_chars", control_chars, "url")

    def valid_urls() -> str:
        failures = []
        for name, url in VALID_LOCAL_URLS:
            try:
                got = validate_local_url(url)
                if got[0] not in {"http", "https"} or got[1] not in {"localhost", "127.0.0.1", "::1"}:
                    failures.append(f"{name} returned unexpected origin {got!r}")
            except Exception as exc:  # noqa: BLE001
                failures.append(f"{name} rejected: {type(exc).__name__}: {exc}")
            if not is_allowed_local_url(url):
                failures.append(f"{name} is_allowed_local_url=False")
        expect(not failures, "; ".join(failures))
        return f"{len(VALID_LOCAL_URLS)} legitimate local URLs accepted"

    check("url.exec.allows_valid_local", valid_urls, "url")

    def bad_types_and_size() -> str:
        for value in (None, 123, b"http://127.0.0.1/", ["http://127.0.0.1/"]):
            try:
                validate_local_url(value)  # type: ignore[arg-type]
                raise AssertionError(f"non-string {type(value).__name__} accepted")
            except BrowserPolicyError:
                pass
        try:
            validate_local_url("http://127.0.0.1/" + "a" * 2100)
            raise AssertionError("oversized URL accepted")
        except BrowserPolicyError as exc:
            expect("too long" in str(exc).lower(), f"unexpected oversize reason: {exc}")
        return "non-string and >2048-char URLs rejected"

    check("url.exec.rejects_bad_types_and_oversize", bad_types_and_size, "url")

    def port_zero() -> str:
        for url in ("http://127.0.0.1:0/", "http://localhost:0/", "https://127.0.0.1:0/"):
            try:
                got = validate_local_url(url)
                raise AssertionError(f"port 0 accepted for {url!r}: {got!r}")
            except BrowserPolicyError as exc:
                expect("port 0" in str(exc).lower(), f"unexpected port-0 reason for {url!r}: {exc}")
        return "explicit port 0 rejected on http/https and all local hosts"

    check("url.exec.rejects_explicit_port_zero", port_zero, "url")


def _hook_args(action: str, valid_url: str) -> dict[str, Any]:
    args: dict[str, Any] = {"action": action}
    if action == "open":
        args["url"] = valid_url
    if action in INTERACT_ACTIONS:
        args["selector"] = "#x"
        args["text"] = "x"
    return args


def check_hook_matrix(tmp: Path) -> None:
    from forge_agent.core.hooks import HookAction, SecurityPolicyHook
    from forge_agent.core.permissions import PermissionRuleStore

    valid = "http://127.0.0.1:8000/"

    def modes_and_actions() -> str:
        failures = []
        cases = 0
        for mode in ("strict", "default", "auto", "turbo"):
            for plan in (False, True):
                hook = SecurityPolicyHook(permission_mode=mode, plan_only=plan)
                for action in READ_ACTIONS:
                    cases += 1
                    d = hook.evaluate("browser_inspect", _hook_args(action, valid))
                    if d.action != HookAction.ALLOW:
                        failures.append(f"{mode}/plan={plan}/{action}: {d.action.value} != allow ({d.reason})")
                for action in INTERACT_ACTIONS:
                    cases += 1
                    d = hook.evaluate("browser_inspect", _hook_args(action, valid))
                    if plan:
                        expected = HookAction.DENY
                    elif mode in {"auto", "turbo"}:
                        expected = HookAction.ALLOW
                    else:
                        expected = HookAction.REQUIRE_APPROVAL
                    if d.action != expected:
                        failures.append(f"{mode}/plan={plan}/{action}: {d.action.value} != {expected.value} ({d.reason})")
        expect(not failures, "; ".join(failures[:8]))
        return f"{cases} mode x action decisions verified"

    check("hook.matrix.modes_and_actions", modes_and_actions, "hook")

    def fail_closed_inputs() -> str:
        failures = []
        for mode in ("strict", "default", "auto", "turbo"):
            for plan in (False, True):
                hook = SecurityPolicyHook(permission_mode=mode, plan_only=plan)
                for action in ("evaluate", "navigate", "exec", "OPEN\x00", "", None, 123):
                    d = hook.evaluate("browser_inspect", {"action": action, "url": valid})
                    if d.action != HookAction.DENY:
                        failures.append(f"{mode}/plan={plan}/action={action!r}: {d.action.value}")
                if hook.evaluate("browser_inspect", {"action": "open"}).action != HookAction.DENY:
                    failures.append(f"{mode}/plan={plan}/open-without-url allowed")
                if hook.evaluate("browser_inspect", {"action": "open", "url": "   "}).action != HookAction.DENY:
                    failures.append(f"{mode}/plan={plan}/open-blank-url allowed")
                if hook.evaluate("browser_inspect", None).action != HookAction.DENY:  # type: ignore[arg-type]
                    failures.append(f"{mode}/plan={plan}/arguments=None allowed")
                if hook.evaluate("browser_inspect", {"action": "open", "url": valid, "selector": "x"}).action != HookAction.ALLOW:
                    failures.append(f"{mode}/plan={plan}/open with benign extra arg denied unexpectedly")
        expect(not failures, "; ".join(failures[:8]))
        return "invalid actions / missing URL / non-dict arguments fail closed in all modes"

    check("hook.matrix.fail_closed_inputs", fail_closed_inputs, "hook")

    def bad_url_every_action() -> str:
        failures = []
        bad = "http://169.254.169.254/latest/meta-data/"
        for mode in ("strict", "default", "auto", "turbo"):
            for plan in (False, True):
                hook = SecurityPolicyHook(permission_mode=mode, plan_only=plan)
                for action in ALL_ACTIONS:
                    args = _hook_args(action, valid)
                    args["url"] = bad
                    d = hook.evaluate("browser_inspect", args)
                    if d.action != HookAction.DENY:
                        failures.append(f"{mode}/plan={plan}/{action}: {d.action.value}")
        expect(not failures, "; ".join(failures[:8]))
        return "non-local URL is DENY for every action in every mode (even snapshot/close)"

    check("hook.matrix.non_local_url_denied_all_actions", bad_url_every_action, "hook")

    def host_attacks_hook() -> str:
        hook = SecurityPolicyHook(permission_mode="default")
        failures = []
        for name, url in HOST_ATTACKS:
            d = hook.evaluate("browser_inspect", {"action": "open", "url": url})
            if d.action != HookAction.DENY:
                failures.append(f"{name}: {d.action.value} ({url!r})")
        expect(not failures, "; ".join(failures[:8]))
        return f"{len(HOST_ATTACKS)} host attack URLs denied by Hook"

    check("hook.url.blocks_host_attacks", host_attacks_hook, "hook")

    def mode_restrictions() -> str:
        d = SecurityPolicyHook(permission_mode="default", denied_tools={"browser_inspect"}).evaluate(
            "browser_inspect", {"action": "open", "url": valid}
        )
        expect(d.action == HookAction.DENY, f"denied_tools ignored: {d.action.value}")
        d = SecurityPolicyHook(permission_mode="default", allowed_tools={"read_file"}).evaluate(
            "browser_inspect", {"action": "open", "url": valid}
        )
        expect(d.action == HookAction.DENY, f"allowed_tools whitelist ignored: {d.action.value}")
        ro = {"browser_inspect"}
        d = SecurityPolicyHook(permission_mode="default", read_only_tools=ro).evaluate(
            "browser_inspect", {"action": "click", "selector": "#x"}
        )
        expect(d.action == HookAction.REQUIRE_APPROVAL, f"read_only_tools bypassed click policy: {d.action.value}")
        d = SecurityPolicyHook(permission_mode="default", plan_only=True, read_only_tools=ro).evaluate(
            "browser_inspect", {"action": "click", "selector": "#x"}
        )
        expect(d.action == HookAction.DENY, f"read_only_tools bypassed plan mode: {d.action.value}")
        d = SecurityPolicyHook(permission_mode="default", read_only_tools=ro).evaluate(
            "browser_inspect", {"action": "open", "url": valid}
        )
        expect(d.action == HookAction.ALLOW, f"read_only open should be ALLOW: {d.action.value}")
        return "denied_tools/allowed_tools/read_only_tools cannot weaken browser policy"

    check("hook.matrix.mode_tool_restrictions", mode_restrictions, "hook")

    def user_deny_rules() -> str:
        store = PermissionRuleStore(tmp / "deny_permissions.json")
        store.add_rule("deny", "browser_inspect:*")
        failures = []
        for mode in ("strict", "default", "auto", "turbo"):
            for plan in (False, True):
                hook = SecurityPolicyHook(permission_mode=mode, plan_only=plan, permission_store=store)
                for action in ALL_ACTIONS:
                    d = hook.evaluate("browser_inspect", _hook_args(action, valid))
                    if d.action != HookAction.DENY:
                        failures.append(f"{mode}/plan={plan}/{action}: {d.action.value}")
        expect(not failures, "; ".join(failures[:8]))
        return "user deny browser_inspect:* blocks all 8 actions across all modes"

    check("hook.user_rules.deny_all_actions_all_modes", user_deny_rules, "hook")

    def user_allow_rules() -> str:
        store = PermissionRuleStore(tmp / "allow_permissions.json")
        store.add_rule("allow", "browser_inspect:*")
        h = SecurityPolicyHook(permission_mode="default", permission_store=store)
        expect(h.evaluate("browser_inspect", {"action": "click", "selector": "#x"}).action == HookAction.ALLOW,
               "allow rule did not allow click in default mode")
        expect(h.evaluate("browser_inspect", {"action": "fill", "selector": "#x", "text": "v"}).action == HookAction.ALLOW,
               "allow rule did not allow fill in default mode")
        expect(h.evaluate("browser_inspect", {"action": "open", "url": valid}).action == HookAction.ALLOW,
               "allow rule did not allow open")
        h_strict = SecurityPolicyHook(permission_mode="strict", permission_store=store)
        expect(h_strict.evaluate("browser_inspect", {"action": "click", "selector": "#x"}).action == HookAction.ALLOW,
               "allow rule did not allow click in strict mode")
        h_plan = SecurityPolicyHook(permission_mode="default", plan_only=True, permission_store=store)
        expect(h_plan.evaluate("browser_inspect", {"action": "click", "selector": "#x"}).action == HookAction.DENY,
               "plan mode was bypassed by user allow rule")
        expect(h_plan.evaluate("browser_inspect", {"action": "open", "url": valid}).action == HookAction.ALLOW,
               "allow rule open in plan mode should remain allowed")
        d = h.evaluate("browser_inspect", {"action": "open", "url": "http://evil.com/"})
        expect(d.action == HookAction.DENY, f"user allow rule bypassed SSRF hard gate: {d.action.value}")
        return "allow rule works for interactions but never bypasses plan mode or SSRF gate"

    check("hook.user_rules.allow_cannot_bypass_ssrf_or_plan", user_allow_rules, "hook")

    def p3_notes() -> str:
        store = PermissionRuleStore(tmp / "specific_permissions.json")
        store.add_rule("deny", "browser_inspect:open")
        h = SecurityPolicyHook(permission_mode="default", permission_store=store)
        d = h.evaluate("browser_inspect", {"action": "open", "url": valid})
        if d.action != HookAction.DENY:
            observe(
                "P3: per-action user rules like 'browser_inspect:open' or 'browser_inspect:click' never match "
                "(canonical_target_for_tool returns '*'); only 'browser_inspect:*' is enforced. "
                "Suggest mapping canonical target to the action (or documenting the coarse granularity)."
            )
        h = SecurityPolicyHook(permission_mode="default")
        d = h.evaluate("browser_inspect", {"action": "open", "url": "http://127.0.0.1/a\tb"})
        if d.action != HookAction.DENY:
            observe(
                "P3: SecurityPolicyHook allows local-path URLs containing \\t/\\r/\\n/\\x00 because it calls web_check._origin "
                "directly; browser_session.validate_local_url rejects them at execution time. Not an SSRF bypass, but the "
                "Hook decision is weaker than the execution layer. Suggest reusing validate_local_url or rejecting controls in Hook."
            )
        return f"observations={len(OBSERVATIONS)}"

    check("hook.p3_consistency_notes", p3_notes, "hook")


# --------------------------------------------------------------------------- tool layer + manager
async def _tool_layer_async(tmp_root: Path) -> dict[str, Any]:
    import forge_agent.core.browser_session as bs
    from forge_agent.sandbox.local import LocalSandbox
    from forge_agent.tools.builtin import build_default_registry
    from forge_agent.tools.registry import ToolContext

    registry = build_default_registry()
    tool = registry.get("browser_inspect")
    expect(tool is not None, "browser_inspect is not registered in the default registry")
    expect(tool.read_only is False, "browser_inspect must be registered as non-read-only")

    ws = tmp_root / "tool_ws"
    ws.mkdir()
    ctx = ToolContext(workspace_root=ws, sandbox=LocalSandbox(ws), session_id="v65-tool", run_id="run1")
    mgr = bs.get_browser_manager()
    await mgr.close_all()
    calls: list[int] = []
    orig = bs._start_playwright_scrubbed

    async def spy(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        raise bs.BrowserUnavailableError("spy: browser launch must not be reached for blocked URLs")

    bs._start_playwright_scrubbed = spy
    outcomes: dict[str, Any] = {}
    try:
        attacks = [
            item for item in list(HOST_ATTACKS) + list(CONTROL_CHAR_URLS)
            if item[0] not in {"empty", "whitespace_only"}
        ] + [
            ("oversize_url", "http://127.0.0.1/" + "a" * 2100),
            ("secret_in_credentials", f"http://user:{SECRET}@127.0.0.1/"),
        ]
        failures = []
        for name, url in attacks:
            res = await registry.execute("browser_inspect", {"action": "open", "url": url}, ctx)
            if not res.is_error:
                failures.append(f"{name}: not is_error")
            if res.metadata.get("backend") != "browser_policy_denied":
                failures.append(f"{name}: backend={res.metadata.get('backend')!r}")
            if res.metadata.get("ok") is not False:
                failures.append(f"{name}: metadata.ok={res.metadata.get('ok')!r}")
            if res.metadata.get("blocked_requests") != 0:
                failures.append(f"{name}: blocked_requests={res.metadata.get('blocked_requests')!r}")
            if SECRET in res.output:
                failures.append(f"{name}: synthetic secret leaked in error output")
        outcomes["attacks"] = {"count": len(attacks), "failures": failures, "launch_calls": len(calls)}
        expect(not failures, "; ".join(failures[:8]))
        expect(calls == [], f"browser launch was attempted {len(calls)} time(s) for blocked URLs")
        st = mgr.status()
        expect(st["active_contexts"] == 0, f"active_contexts={st['active_contexts']}")
        expect(st["browser_connected"] is False, "browser_connected should be False")
        expect(mgr._browser is None, "manager._browser was created for blocked URLs")

        def invalid_args(md: dict[str, Any]) -> bool:
            return md.get("error_type") == "invalid_arguments" or md.get("backend") == "invalid_arguments"

        for blank in ("", "   "):
            res = await registry.execute("browser_inspect", {"action": "open", "url": blank}, ctx)
            expect(res.is_error and invalid_args(res.metadata),
                   f"blank URL {blank!r} should fail closed: {res.metadata}")
        res = await registry.execute("browser_inspect", {"action": "open"}, ctx)
        expect(res.is_error and invalid_args(res.metadata),
               f"missing URL should fail schema validation: {res.metadata}")
        res = await registry.execute("browser_inspect", {"action": "evaluate", "url": "http://127.0.0.1:8000/"}, ctx)
        expect(res.is_error and invalid_args(res.metadata),
               f"unknown action should fail schema validation: {res.metadata}")
        expect(calls == [], "browser launch was attempted for schema-invalid calls")
        outcomes["invalid_args"] = "ok"
        outcomes["status"] = mgr.status()

        # Defense-in-depth: even if a session layer ever returned plaintext, the tool must
        # redact it again and report the residual count in metadata.
        class _LeakyFakeManager:
            async def execute(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
                return {
                    "ok": True,
                    "action": "snapshot",
                    "snapshot": f"leaked {SECRET}",
                    "secrets_redacted": 0,
                    "blocked_requests": 0,
                }

        original_getter = bs.get_browser_manager
        bs.get_browser_manager = lambda: _LeakyFakeManager()  # type: ignore[assignment]
        try:
            backstop = await registry.execute("browser_inspect", {"action": "snapshot"}, ctx)
        finally:
            bs.get_browser_manager = original_getter
        expect(backstop.is_error is False, f"backstop call unexpectedly failed: {backstop.output[:200]}")
        expect(SECRET not in backstop.output, "tool layer did not redact a plaintext session result")
        expect("[REDACTED:api_key]" in backstop.output, "tool layer redaction marker missing")
        expect(int(backstop.metadata.get("secrets_redacted", 0)) >= 1,
               f"tool layer residual redaction not counted: {backstop.metadata}")
        expect(backstop.metadata.get("ok") is True and backstop.metadata.get("backend") == "playwright",
               f"unexpected backstop metadata: {backstop.metadata}")
        outcomes["backstop"] = int(backstop.metadata.get("secrets_redacted", 0))
        expect(calls == [], "browser launch was attempted by the backstop fake manager")
    finally:
        bs._start_playwright_scrubbed = orig
        await mgr.close_all()
    return outcomes


def check_tool_layer(tmp_root: Path) -> None:
    state: dict[str, Any] = {}

    def flow() -> str:
        state.update(asyncio.run(_tool_layer_async(tmp_root)))
        return (
            f"{state['attacks']['count']} blocked tool calls, launch_calls={state['attacks']['launch_calls']}, "
            f"active_contexts={state['status']['active_contexts']}, browser_connected={state['status']['browser_connected']}, "
            f"backstop_redactions={state.get('backstop')}"
        )

    check("tool.direct_non_local_urls_rejected_without_launch", flow, "tool")


async def _manager_direct_async(ws: Path) -> dict[str, Any]:
    import forge_agent.core.browser_session as bs

    mgr = bs.BrowserSessionManager()
    calls: list[int] = []
    orig = bs._start_playwright_scrubbed

    async def spy(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        raise bs.BrowserUnavailableError("spy: browser launch must not be reached for blocked URLs")

    bs._start_playwright_scrubbed = spy
    try:
        for name, url in list(HOST_ATTACKS) + list(CONTROL_CHAR_URLS):
            try:
                await mgr.execute("s:r", "open", workspace_root=ws, url=url)
                raise AssertionError(f"{name} accepted by manager.execute")
            except bs.BrowserPolicyError:
                pass
        expect(calls == [], f"manager attempted launch {len(calls)} time(s) for blocked URLs")
        st = mgr.status()
        expect(st["active_contexts"] == 0 and st["browser_connected"] is False, f"unexpected status {st}")
        expect(st["max_contexts"] == 2 and st["max_browser_contexts"] == 2, f"max_contexts mismatch: {st}")
        expect(st["idle_ttl_s"] == 180.0, f"idle_ttl_s mismatch: {st}")
        expect(st["max_screenshots"] == 10, f"max_screenshots mismatch: {st}")
        expect(st["console_limit"] == 200 and st["network_limit"] == 100, f"buffer limits mismatch: {st}")
        for action in ("evaluate", "navigate", "OPEN", ""):
            try:
                await mgr.execute("s:r", action, workspace_root=ws, url="http://127.0.0.1/")
                raise AssertionError(f"invalid action {action!r} accepted")
            except bs.BrowserPolicyError:
                pass
        closed = await mgr.execute("s:r", "close", workspace_root=ws)
        expect(closed.get("ok") is True and closed.get("closed") is False, f"close unknown session: {closed}")
        expect(calls == [], "manager attempted launch for invalid actions or close")
        # Valid local URL passes policy and reaches the (spied) launch; it must fail gracefully.
        try:
            await mgr.execute("s:r", "open", workspace_root=ws, url="http://127.0.0.1:9/")
            raise AssertionError("expected BrowserUnavailableError from launch spy")
        except bs.BrowserUnavailableError:
            pass
        expect(len(calls) == 1, f"valid local URL should reach launch exactly once, got {len(calls)}")
        expect(mgr.status()["active_contexts"] == 0, "no session should be registered after failed launch")
        return {"blocked": len(HOST_ATTACKS) + len(CONTROL_CHAR_URLS), "launch_calls_for_valid": len(calls)}
    finally:
        bs._start_playwright_scrubbed = orig
        await mgr.close_all()


def check_manager_direct(tmp_root: Path) -> None:
    state: dict[str, Any] = {}

    def flow() -> str:
        ws = tmp_root / "manager_ws"
        ws.mkdir()
        state.update(asyncio.run(_manager_direct_async(ws)))
        return f"manager rejected {state['blocked']} URLs without launch; valid URL reached launch once; defaults verified"

    check("manager.execute_policy_and_resource_defaults", flow, "tool")


# --------------------------------------------------------------------------- no-Playwright subprocess
def check_no_playwright(tmp_root: Path) -> None:
    ws = tmp_root / "no_playwright_ws"
    ws.mkdir()
    code = r"""
import asyncio
import json
import pathlib
import sys

sys.path.insert(0, REPO_ROOT_LITERAL)
for _name in (
    "playwright",
    "playwright.async_api",
    "playwright._impl",
    "playwright._impl.transport",
    "playwright._repo_version",
):
    sys.modules[_name] = None

out = {}
try:
    from forge_agent.core.browser_session import (
        BrowserSessionManager,
        BrowserUnavailableError,
        playwright_available,
    )

    out["playwright_available"] = bool(playwright_available())
    mgr = BrowserSessionManager()
    ws = pathlib.Path(WS_LITERAL)
    try:
        asyncio.run(mgr.execute("s:r", "open", workspace_root=ws, url="http://127.0.0.1:9/"))
        out["manager"] = {"raised": False}
    except BrowserUnavailableError as exc:
        out["manager"] = {"raised": True, "type": "BrowserUnavailableError", "message": str(exc)}
    except Exception as exc:  # noqa: BLE001
        out["manager"] = {"raised": True, "type": type(exc).__name__, "message": str(exc)}

    from forge_agent.sandbox.local import LocalSandbox
    from forge_agent.tools.builtin import build_default_registry
    from forge_agent.tools.registry import ToolContext

    registry = build_default_registry()
    ctx = ToolContext(workspace_root=ws, sandbox=LocalSandbox(ws), session_id="np", run_id="r")
    res = asyncio.run(registry.execute("browser_inspect", {"action": "open", "url": "http://127.0.0.1:9/"}, ctx))
    out["tool"] = {"is_error": bool(res.is_error), "metadata": dict(res.metadata), "output": res.output}
except Exception as exc:  # noqa: BLE001
    out["fatal"] = f"{type(exc).__name__}: {exc}"

print("V65_JSON:" + json.dumps(out, ensure_ascii=False))
""".replace("REPO_ROOT_LITERAL", repr(str(REPO_ROOT))).replace("WS_LITERAL", repr(str(ws)))
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    payload_line = ""
    for line in (proc.stdout or "").splitlines():
        if line.startswith("V65_JSON:"):
            payload_line = line[len("V65_JSON:"):]
    expect(payload_line, f"no V65_JSON payload (rc={proc.returncode}, stderr={proc.stderr[-500:]!r})")
    data = json.loads(payload_line)
    expect("fatal" not in data, f"subprocess fatal: {data.get('fatal')}")

    def degraded() -> str:
        expect(data.get("playwright_available") is False, f"playwright_available should be False: {data}")
        mgr = data.get("manager") or {}
        expect(mgr.get("raised") is True, f"manager did not raise: {mgr}")
        expect(mgr.get("type") == "BrowserUnavailableError", f"manager raised {mgr.get('type')}: {mgr.get('message')}")
        msg = str(mgr.get("message") or "")
        for needle in ("Playwright", "pip install playwright", "playwright install chromium"):
            expect(needle in msg, f"BrowserUnavailableError message missing {needle!r}: {msg!r}")
        return "manager raises BrowserUnavailableError with install instructions"

    check("no_playwright.manager_degrades_with_install_hint", degraded, "fallback")

    def tool_degraded() -> str:
        tool = data.get("tool") or {}
        expect(tool.get("is_error") is True, f"tool result should be is_error: {tool}")
        md = tool.get("metadata") or {}
        expect(md.get("backend") == "browser_unavailable", f"tool backend={md.get('backend')!r}")
        expect(md.get("ok") is False, f"tool metadata.ok={md.get('ok')!r}")
        out = str(tool.get("output") or "")
        expect("browser automation is unavailable" in out.lower(), f"missing unavailable message: {out[:300]!r}")
        expect("playwright install chromium" in out.lower(), f"missing install hint: {out[:300]!r}")
        return "browser_inspect returns is_error + browser_unavailable + install hint"

    check("no_playwright.tool_degrades_with_install_hint", tool_degraded, "fallback")


# --------------------------------------------------------------------------- real local browser fixtures
def _make_png_1x1() -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    raw = b"\x00\xff\x00\x00"
    return sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


PNG_1X1 = _make_png_1x1()


class _FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # silence test server logs
        return

    def _dispatch(self) -> None:
        self.server.fixture.handle(self)  # type: ignore[attr-defined]

    do_GET = _dispatch
    do_HEAD = _dispatch
    do_POST = _dispatch
    do_OPTIONS = _dispatch


class FixtureServer:
    def __init__(self, kind: str, foreign_port: int = 0) -> None:
        self.kind = kind
        self.foreign_port = foreign_port
        self.requests: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    def start(self) -> "FixtureServer":
        server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
        server.daemon_threads = True
        server.fixture = self  # type: ignore[attr-defined]
        self._server = server
        self.port = int(server.server_address[1])
        self._thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        server, thread = self._server, self._thread
        self._server = None
        self._thread = None
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        if thread is not None:
            thread.join(timeout=5.0)

    def _record(self, handler: BaseHTTPRequestHandler) -> None:
        with self.lock:
            self.requests.append(
                {
                    "method": handler.command,
                    "path": handler.path,
                    "route": urlsplit(handler.path).path,
                    "headers": {k.lower(): v for k, v in handler.headers.items()},
                }
            )

    def _respond(
        self,
        handler: BaseHTTPRequestHandler,
        status: int,
        body: bytes | str,
        ctype: str = "text/html; charset=utf-8",
        extra: dict[str, str] | None = None,
    ) -> None:
        if isinstance(body, str):
            body = body.encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", ctype)
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("Connection", "close")
        for key, value in (extra or {}).items():
            handler.send_header(key, value)
        handler.end_headers()
        if handler.command != "HEAD":
            try:
                handler.wfile.write(body)
            except OSError:
                pass

    def _page_html(self) -> str:
        s = SECRET
        pb = self.foreign_port
        pa = self.port
        return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>V65 Fixture {s}</title></head>
<body>
<h1>Local Security Fixture</h1>
<button id="run" data-action="go">{s}</button>
<input id="name" name="name" placeholder="Your name">
<input id="token" name="token" value="{s}">
<input id="password" type="password" name="password" value="hunter2">
<a id="link" href="http://127.0.0.1:{pa}/page2?token={s}">same-origin link</a>
<a id="evil-link" href="http://127.0.0.1:{pb}/escaped">external link</a>
<img id="same-img" src="/same-origin.png" alt="same">
<img id="evil-img" src="http://127.0.0.1:{pb}/pixel.png" alt="foreign">
<img id="evil-redirect-img" src="/img-redirect-to-foreign" alt="foreign redirect">
<script>
const SECRET = {json.dumps(s)};
document.cookie = "session_secret=" + SECRET + "; path=/";
console.error("open console error " + SECRET);
console.warn("open console warn " + SECRET);
console.log("open console log " + SECRET);
fetch("/api/missing?token=" + encodeURIComponent(SECRET), {{headers: {{"Authorization": "Bearer " + SECRET, "X-V65": "fixture"}}}}).catch(function () {{}});
fetch("http://127.0.0.1:{pb}/leak?token=" + encodeURIComponent(SECRET), {{headers: {{"Authorization": "Bearer " + SECRET}}}}).catch(function () {{}});
document.getElementById("run").addEventListener("click", function () {{
  console.error("click console error " + SECRET);
  fetch("/api/missing?token=" + encodeURIComponent(SECRET) + "&from=click", {{headers: {{"Authorization": "Bearer " + SECRET}}}}).catch(function () {{}});
}});
</script>
</body></html>"""

    def handle(self, handler: BaseHTTPRequestHandler) -> None:
        self._record(handler)
        route = urlsplit(handler.path).path
        if self.kind == "foreign":
            if route == "/pixel.png":
                self._respond(handler, 200, PNG_1X1, "image/png")
            else:
                self._respond(handler, 200, f"<!doctype html><html><body>foreign {route}</body></html>")
            return
        if route == "/":
            self._respond(handler, 200, self._page_html())
        elif route == "/redirect-same":
            self._respond(handler, 302, b"", "text/plain", {"Location": "/"})
        elif route == "/redirect-to-foreign":
            self._respond(
                handler, 302, b"", "text/plain",
                {"Location": f"http://127.0.0.1:{self.foreign_port}/escaped"},
            )
        elif route == "/img-redirect-to-foreign":
            self._respond(
                handler, 302, b"", "text/plain",
                {"Location": f"http://127.0.0.1:{self.foreign_port}/pixel.png"},
            )
        elif route == "/same-origin.png":
            self._respond(handler, 200, PNG_1X1, "image/png")
        elif route == "/api/missing":
            self._respond(handler, 404, json.dumps({"error": "missing"}), "application/json")
        elif route == "/api/mutate":
            self._respond(handler, 200, json.dumps({"mutated": True}), "application/json")
        elif route == "/post-page":
            self._respond(
                handler,
                200,
                "<!doctype html><html><head><title>Post Fixture</title></head><body><h1>auto post</h1>"
                "<button id=\"mutate\" data-action=\"mutate\">Mutate</button>"
                "<script>fetch('/api/mutate', {method: 'POST', headers: {'Content-Type': 'application/json'}, "
                "body: JSON.stringify({op: 'auto'})}).catch(function () {});"
                "document.getElementById('mutate').addEventListener('click', function () {"
                "fetch('/api/mutate?from=click', {method: 'POST', headers: {'Content-Type': 'application/json'}, "
                "body: JSON.stringify({op: 'click'})}).catch(function () {});"
                "});</script></body></html>",
            )
        elif route == "/page2":
            self._respond(handler, 200, "<!doctype html><html><head><title>Page 2</title></head><body><h1>Page 2</h1></body></html>")
        else:
            self._respond(handler, 404, "not found", "text/plain")

    def routes(self) -> list[str]:
        with self.lock:
            return [r["route"] for r in self.requests]

    def headers_for(self, route: str) -> list[dict[str, str]]:
        with self.lock:
            return [dict(r["headers"]) for r in self.requests if r["route"] == route]


def _browser_candidates() -> list[Path]:
    out: list[Path] = []
    env_exe = os.environ.get("FORGE_V65_BROWSER_EXE", "").strip()
    if env_exe and Path(env_exe).is_file():
        out.append(Path(env_exe))
    roots: list[Path] = []
    local = os.environ.get("LOCALAPPDATA", "").strip()
    if local:
        roots.append(Path(local) / "ms-playwright")
    home = Path.home()
    roots.extend(
        [
            home / "AppData" / "Local" / "ms-playwright",
            home / ".cache" / "ms-playwright",
            home / "Library" / "Caches" / "ms-playwright",
        ]
    )
    seen_roots: set[str] = set()
    for root in roots:
        key = str(root).lower()
        if key in seen_roots or not root.is_dir():
            continue
        seen_roots.add(key)
        for pattern in ("chromium_headless_shell-*", "chromium-*"):
            dirs = sorted((p for p in root.glob(pattern) if p.is_dir()), key=lambda p: p.name, reverse=True)
            for folder in dirs:
                for rel in (
                    "chrome-headless-shell-win64/chrome-headless-shell.exe",
                    "chrome-headless-shell-linux64/chrome-headless-shell",
                    "chrome-headless-shell-mac-arm64/chrome-headless-shell",
                    "chrome-headless-shell-mac-x64/chrome-headless-shell",
                    "chrome-win64/chrome.exe",
                    "chrome-win/chrome.exe",
                    "chrome-linux64/chrome",
                    "chrome-linux/chrome",
                    "chrome-mac/Chromium.app/Contents/MacOS/Chromium",
                ):
                    cand = folder / rel
                    if cand.is_file():
                        out.append(cand)
    for cand in (
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        Path("/usr/bin/chromium"),
        Path("/usr/bin/chromium-browser"),
        Path("/usr/bin/google-chrome"),
        Path("/usr/bin/google-chrome-stable"),
        Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
    ):
        if cand.is_file():
            out.append(cand)
    dedup: list[Path] = []
    seen: set[str] = set()
    for cand in out:
        k = str(cand).lower()
        if k not in seen:
            seen.add(k)
            dedup.append(cand)
    return dedup


async def _launch_browser(pw: Any) -> Any:
    args = ["--disable-dev-shm-usage", "--disable-gpu", "--no-first-run", "--no-default-browser-check"]
    errors: list[str] = []
    try:
        return await pw.chromium.launch(headless=True, args=args)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"default: {type(exc).__name__}: {str(exc).splitlines()[0][:160]}")
    for cand in _browser_candidates():
        try:
            return await pw.chromium.launch(headless=True, executable_path=str(cand), args=args)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{cand.name}: {type(exc).__name__}: {str(exc).splitlines()[0][:160]}")
    raise RuntimeError("no launchable Chromium executable found (" + " | ".join(errors[:4]) + ")")


def _new_ctx_kwargs() -> dict[str, Any]:
    return {
        "viewport": {"width": 1440, "height": 900},
        "service_workers": "block",
        "accept_downloads": False,
        "ignore_https_errors": True,
    }


async def _run_browser_checks(tmp_root: Path) -> None:
    try:
        from playwright.async_api import async_playwright
    except Exception as exc:  # noqa: BLE001
        record("browser.integration", False, "", "browser", skip=True)
        observe(f"SKIP browser integration: playwright import failed ({type(exc).__name__}: {exc})")
        return
    import forge_agent.core.browser_session as bs

    foreign = FixtureServer("foreign").start()
    target = FixtureServer("target", foreign_port=foreign.port).start()
    pw = None
    browser = None
    try:
        try:
            pw = await async_playwright().start()
            browser = await _launch_browser(pw)
        except Exception as exc:  # noqa: BLE001
            record("browser.integration", False, "", "browser", skip=True)
            observe(f"SKIP browser integration: no launchable browser ({type(exc).__name__}: {exc})")
            return
        record("browser.integration.launch", True, f"Chromium {browser.version}", "browser")

        # ------------------------------------------------------------ main session
        ws = tmp_root / "ws_main"
        ws.mkdir()
        shots_dir = (ws / ".forge" / "browser_shots").resolve()
        manager = bs.BrowserSessionManager()
        ctx = await browser.new_context(**_new_ctx_kwargs())
        page = await ctx.new_page()
        session = bs.BrowserSession("../../evil:run", ws, manager=manager, max_screenshots=10)
        await session.attach(ctx, page)

        captured: dict[str, Any] = {}
        try:
            before_total = session.secrets_redacted_total
            open_res = await session.dispatch("open", url=f"http://127.0.0.1:{target.port}/", timeout_ms=5000)
            after_open_total = session.secrets_redacted_total
            await asyncio.sleep(0.7)
            captured.update(
                open_res=open_res,
                before_total=before_total,
                after_open_total=after_open_total,
                blocked_after_open=session.blocked_requests,
                open_url=f"http://127.0.0.1:{target.port}/",
            )

            def open_ok() -> str:
                expect(open_res.get("ok") is True, f"open failed: {open_res}")
                expect(open_res.get("status") == 200, f"status={open_res.get('status')}")
                expect(open_res.get("url") == captured["open_url"], f"url={open_res.get('url')!r}")
                expect(open_res.get("title") == "V65 Fixture [REDACTED:api_key]",
                       f"title not redacted as expected: {open_res.get('title')!r}")
                return f"status=200 title redacted delta={open_res.get('secrets_redacted')}"

            check("browser.open.contract_and_title_redaction", open_ok, "browser")

            def open_redaction() -> str:
                delta = open_res.get("secrets_redacted")
                expect(delta == after_open_total - before_total,
                       f"secrets_redacted={delta} but total delta={after_open_total - before_total}")
                expect(open_res.get("secrets_redacted_total") == after_open_total,
                       f"result total {open_res.get('secrets_redacted_total')} != session total {after_open_total}")
                expect(isinstance(delta, int) and delta >= 4,
                       f"expected >=4 redactions (title+error+warn+log), got {delta}")
                expect(SECRET not in json.dumps(open_res, ensure_ascii=False), "plaintext secret in open result")
                return f"secrets_redacted={delta}, total={after_open_total}"

            check("browser.open.redaction_count_and_no_plaintext", open_redaction, "browser")

            def subresource_block() -> str:
                expect(foreign.requests == [], f"foreign origin received requests: {foreign.routes()}")
                expect(captured["blocked_after_open"] >= 3,
                       f"blocked_requests={captured['blocked_after_open']}, expected >=3 (evil img + redirect img + evil fetch)")
                routes = target.routes()
                expect("/same-origin.png" in routes, f"same-origin image not fetched; routes={routes}")
                expect("/api/missing" in routes, f"same-origin 404 fetch not observed; routes={routes}")
                expect("/img-redirect-to-foreign" in routes, f"same-origin redirect img not observed; routes={routes}")
                return f"blocked_requests={captured['blocked_after_open']}, foreign_requests=0"

            check("browser.route.blocks_cross_origin_subresources_and_redirect", subresource_block, "browser")

            # snapshot ----------------------------------------------------------
            before_snap = session.secrets_redacted_total
            snap_res = await session.dispatch("snapshot", timeout_ms=5000)
            after_snap = session.secrets_redacted_total

            def snapshot_ok() -> str:
                expect(snap_res.get("ok") is True, f"snapshot failed: {snap_res}")
                delta = snap_res.get("secrets_redacted")
                expect(delta == after_snap - before_snap, f"snapshot delta mismatch: {delta} vs {after_snap - before_snap}")
                expect(isinstance(delta, int) and delta >= 4, f"snapshot expected >=4 redactions (title+button+token+href), got {delta}")
                expect(SECRET not in json.dumps(snap_res, ensure_ascii=False), "plaintext secret in snapshot result")
                expect(len(str(snap_res.get("snapshot", ""))) <= 8000, "snapshot exceeds 8000 chars")
                expect(snap_res.get("truncated") is False, "small fixture snapshot unexpectedly truncated")
                els = {e.get("id"): e for e in snap_res.get("elements", []) if isinstance(e, dict)}
                for eid in ("run", "name", "token", "link", "evil-link", "password"):
                    expect(eid in els, f"snapshot missing element #{eid}; got {sorted(els)}")
                expect(els["run"]["text"] == "[REDACTED:api_key]", f"button text={els['run']['text']!r}")
                expect(els["token"]["value"] == "[REDACTED:api_key]", f"token value={els['token']['value']!r}")
                expect("[REDACTED:api_key]" in els["link"]["href"], f"link href={els['link']['href']!r}")
                expect(SECRET not in els["link"]["href"], "secret in link href")
                expect(els["password"]["value"] == "", f"password value leaked: {els['password']['value']!r}")
                expect("hunter2" not in json.dumps(snap_res, ensure_ascii=False), "password literal leaked in snapshot")
                expect(snap_res.get("element_count", 0) >= 6, f"element_count={snap_res.get('element_count')}")
                return f"elements={snap_res.get('element_count')}, delta={delta}, snapshot_len={len(snap_res.get('snapshot', ''))}"

            check("browser.snapshot.redaction_contract", snapshot_ok, "browser")

            # console -----------------------------------------------------------
            before_cons = session.secrets_redacted_total
            cons_res = await session.dispatch("console")
            after_cons = session.secrets_redacted_total

            def console_ok() -> str:
                expect(cons_res.get("ok") is True, f"console failed: {cons_res}")
                expect(cons_res.get("secrets_redacted") == after_cons - before_cons, "console delta mismatch")
                expect(SECRET not in json.dumps(cons_res, ensure_ascii=False), "plaintext secret in console result")
                entries = cons_res.get("entries") or []
                types = {e.get("type") for e in entries}
                expect("error" in types, f"no console error captured; types={types}")
                expect("warning" in types or "warn" in types, f"no console warning captured; types={types}")
                expect("log" in types, f"no console log captured; types={types}")
                for entry in entries:
                    expect(SECRET not in str(entry.get("text", "")), "secret in console entry")
                redacted_entries = [e for e in entries if "[REDACTED:api_key]" in str(e.get("text", ""))]
                expect(len(redacted_entries) >= 3,
                       f"expected >=3 script console entries marked redacted, got {len(redacted_entries)}: {entries}")
                expect(cons_res.get("console_errors", 0) >= 1, f"console_errors={cons_res.get('console_errors')}")
                return f"entries={len(entries)}, types={sorted(str(t) for t in types)}"

            check("browser.console.redaction_and_capture", console_ok, "browser")

            # network -----------------------------------------------------------
            before_net = session.secrets_redacted_total
            net_res = await session.dispatch("network")
            after_net = session.secrets_redacted_total

            def network_ok() -> str:
                expect(net_res.get("ok") is True, f"network failed: {net_res}")
                expect(net_res.get("secrets_redacted") == after_net - before_net, "network delta mismatch")
                text = json.dumps(net_res, ensure_ascii=False)
                expect(SECRET not in text, "plaintext secret in network result")
                expect("authorization" not in text.lower(), "Authorization header text present in network output")
                expect("cookie" not in text.lower(), "Cookie header text present in network output")
                expect("hunter2" not in text, "password literal present in network output")
                entries = net_res.get("entries") or []
                expect(entries, "no failed network entries captured")
                expect(all("headers" not in e and "request_headers" not in e for e in entries),
                       "network entries unexpectedly store headers")
                expect(any(e.get("status") == 404 and "/api/missing" in str(e.get("url", "")) for e in entries),
                       f"missing same-origin 404 entry: {entries}")
                expect(any(e.get("failure") for e in entries), f"no requestfailed entries: {entries}")
                expect(any("/leak" in str(e.get("url", "")) for e in entries), f"missing foreign fetch failure entry: {entries}")
                expect("[REDACTED:api_key]" in text, "redaction marker absent from network URLs")
                # Prove the browser really sent Authorization + Cookie on the same-origin 404.
                missing = target.headers_for("/api/missing")
                expect(missing, "fixture target never received /api/missing")
                expect(any(SECRET in h.get("authorization", "") for h in missing),
                       "fixture did not observe Authorization header on /api/missing")
                expect(any(SECRET in h.get("cookie", "") for h in missing),
                       "fixture did not observe Cookie header on /api/missing")
                expect(net_res.get("failed_requests") == len(entries), "failed_requests != len(entries)")
                return f"entries={len(entries)}, headers_sent_but_not_stored"

            check("browser.network.no_headers_or_secrets", network_ok, "browser")

            # click -------------------------------------------------------------
            before_click = session.secrets_redacted_total
            click_res = await session.dispatch("click", selector="#run", timeout_ms=5000)
            after_click = session.secrets_redacted_total
            await asyncio.sleep(0.4)

            def click_ok() -> str:
                expect(click_res.get("ok") is True, f"click failed: {click_res}")
                delta = click_res.get("secrets_redacted")
                expect(delta == after_click - before_click, f"click delta mismatch: {delta} vs {after_click - before_click}")
                expect(isinstance(delta, int) and delta >= 1, f"click expected >=1 redaction, got {delta}")
                expect(SECRET not in json.dumps(click_res, ensure_ascii=False), "plaintext secret in click result")
                new_errors = click_res.get("new_console_errors") or []
                expect(new_errors, "click did not report new console errors")
                expect(any("[REDACTED:api_key]" in str(e) for e in new_errors), f"click errors not redacted: {new_errors}")
                for entry in session.network_entries:
                    expect(SECRET not in json.dumps(entry, ensure_ascii=False), "plaintext secret in post-click network entries")
                return f"delta={delta}, new_console_errors={len(new_errors)}"

            check("browser.click.redaction_and_delta", click_ok, "browser")

            # fill + snapshot ---------------------------------------------------
            before_fill = session.secrets_redacted_total
            fill_res = await session.dispatch("fill", selector="#name", text=SECRET, timeout_ms=5000)
            after_fill = session.secrets_redacted_total
            snap2 = await session.dispatch("snapshot", timeout_ms=5000)

            def fill_ok() -> str:
                expect(fill_res.get("ok") is True, f"fill failed: {fill_res}")
                expect(fill_res.get("secrets_redacted") == after_fill - before_fill, "fill delta mismatch")
                expect(SECRET not in json.dumps(fill_res, ensure_ascii=False), "plaintext secret echoed by fill result")
                els = {e.get("id"): e for e in snap2.get("elements", []) if isinstance(e, dict)}
                expect(els.get("name", {}).get("value") == "[REDACTED:api_key]",
                       f"filled input value not redacted: {els.get('name', {}).get('value')!r}")
                expect(SECRET not in json.dumps(snap2, ensure_ascii=False), "plaintext secret in snapshot after fill")
                return "fill did not echo text; subsequent snapshot value redacted"

            check("browser.fill.no_echo_and_value_redaction", fill_ok, "browser")

            # exception message redaction --------------------------------------
            before_err = session.secrets_redacted_total
            err_res = await session.dispatch("click", selector=f"#missing-{SECRET}", timeout_ms=500)
            after_err = session.secrets_redacted_total

            def error_redaction() -> str:
                expect(err_res.get("ok") is False, f"click on missing selector unexpectedly succeeded: {err_res}")
                delta = err_res.get("secrets_redacted")
                expect(delta == after_err - before_err, f"error delta mismatch: {delta} vs {after_err - before_err}")
                expect(isinstance(delta, int) and delta >= 1, f"error message expected >=1 redaction, got {delta}")
                err_text = str(err_res.get("error", ""))
                expect(SECRET not in err_text and SECRET not in json.dumps(err_res, ensure_ascii=False),
                       "plaintext secret leaked in exception/error message")
                expect("[REDACTED:api_key]" in err_text, f"error message not redacted: {err_text[:300]!r}")
                return f"error redacted, delta={delta}"

            check("browser.errors.redact_exception_messages", error_redaction, "browser")

            # screenshots -------------------------------------------------------
            async def screenshots_ok() -> str:
                paths: list[Path] = []
                for idx in range(10):
                    res = await session.dispatch("screenshot", timeout_ms=5000)
                    expect(res.get("ok") is True, f"screenshot #{idx + 1} failed: {res}")
                    rel = str(res.get("path", ""))
                    expect(rel.startswith(".forge/browser_shots/"), f"screenshot path escaped shots dir: {rel!r}")
                    path = (ws / rel).resolve()
                    expect(path.parent == shots_dir, f"screenshot parent mismatch: {path.parent} != {shots_dir}")
                    expect(path.is_file(), f"screenshot file missing: {path}")
                    expect(re.fullmatch(r"evil_run_\d+\.png", path.name), f"unsafe screenshot filename: {path.name!r}")
                    raw = path.read_bytes()
                    expect(raw[:8] == b"\x89PNG\r\n\x1a\n", "screenshot is not PNG")
                    expect(hashlib.sha256(raw).hexdigest() == res.get("sha256"), "sha256 mismatch")
                    expect(res.get("width", 0) > 0 and res.get("height", 0) > 0, f"invalid dimensions: {res}")
                    expect(res.get("screenshot_count") == idx + 1, f"screenshot_count={res.get('screenshot_count')}")
                    paths.append(path)
                expect(len(set(paths)) == 10, "screenshot files are not unique")
                res11 = await session.dispatch("screenshot", timeout_ms=5000)
                expect(res11.get("ok") is False, f"11th screenshot unexpectedly succeeded: {res11}")
                expect("limit" in str(res11.get("error", "")).lower() and "10" in str(res11.get("error", "")),
                       f"11th screenshot error unclear: {res11}")
                pngs = sorted(ws.rglob("*.png"))
                expect(len(pngs) == 10, f"expected exactly 10 PNG files under workspace, got {len(pngs)}")
                expect(all(p.resolve().parent == shots_dir for p in pngs), "PNG written outside .forge/browser_shots")
                expect(shots_dir.is_relative_to(ws), "shots_dir is not inside workspace")
                return f"10 unique PNGs under .forge/browser_shots, 11th rejected: {res11.get('error')}"

            try:
                record(
                    "browser.screenshot.path_safety_and_10_limit",
                    True,
                    await screenshots_ok(),
                    "browser",
                )
            except Exception as exc:  # noqa: BLE001
                record(
                    "browser.screenshot.path_safety_and_10_limit",
                    False,
                    f"{type(exc).__name__}: {exc}",
                    "browser",
                )
                if VERBOSE:
                    traceback.print_exc()

            async def close_action() -> str:
                res = await session.dispatch("close")
                expect(res.get("ok") is True and res.get("closed") is True, f"close action failed: {res}")
                expect(session.closed is True, "session.closed not True after close action")
                return "action=close closed the session"

            try:
                record("browser.close.action", True, await close_action(), "browser")
            except Exception as exc:  # noqa: BLE001
                record("browser.close.action", False, f"{type(exc).__name__}: {exc}", "browser")
                if VERBOSE:
                    traceback.print_exc()
        except Exception as exc:  # noqa: BLE001
            record("browser.main_flow", False, f"{type(exc).__name__}: {exc}", "browser")
            if VERBOSE:
                traceback.print_exc()
        finally:
            try:
                await session.close()
            except Exception:
                pass
            try:
                await ctx.close()
            except Exception:
                pass

        # ------------------------------------------------------------ redirects
        try:
            ws2 = tmp_root / "ws_redirect"
            ws2.mkdir()
            ctx2 = await browser.new_context(**_new_ctx_kwargs())
            page2 = await ctx2.new_page()
            s2 = bs.BrowserSession("redirect:session", ws2, manager=manager, max_screenshots=10)
            await s2.attach(ctx2, page2)
            same = await s2.dispatch("open", url=f"http://127.0.0.1:{target.port}/redirect-same", timeout_ms=5000)

            def same_origin_redirect() -> str:
                expect(same.get("ok") is True, f"same-origin redirect failed: {same}")
                expect(same.get("url") == f"http://127.0.0.1:{target.port}/", f"final url={same.get('url')!r}")
                return f"same-origin 302 allowed, final url={same.get('url')}"

            check("browser.redirect.same_origin_allowed", same_origin_redirect, "browser")

            await asyncio.sleep(0.4)
            blocked_before = s2.blocked_requests
            foreign_before = len(foreign.requests)
            cross: dict[str, Any] = {}
            try:
                res = await s2.dispatch("open", url=f"http://127.0.0.1:{target.port}/redirect-to-foreign", timeout_ms=5000)
                cross = {"outcome": "returned", "result": res}
            except Exception as exc:  # noqa: BLE001
                cross = {"outcome": "raised", "type": type(exc).__name__, "message": str(exc)}
            blocked_after = s2.blocked_requests
            foreign_after = len(foreign.requests)

            def cross_origin_redirect() -> str:
                if cross["outcome"] == "raised":
                    rejected = True
                    detail = f"raised {cross['type']}: {str(cross['message'])[:120]}"
                else:
                    res = cross["result"]
                    rejected = bool(res.get("ok") is False)
                    detail = f"returned ok={res.get('ok')} error={str(res.get('error', ''))[:120]}"
                expect(rejected, f"cross-origin redirect was not rejected: {cross}")
                expect(blocked_after >= blocked_before + 1,
                       f"blocked_requests did not increase: {blocked_before} -> {blocked_after}")
                expect(foreign_after == foreign_before and foreign.requests == [],
                       f"foreign origin received redirected request(s): {foreign.routes()}")
                return f"cross-origin 302 rejected ({detail}); blocked {blocked_before}->{blocked_after}; foreign_requests=0"

            check("browser.redirect.cross_origin_blocked", cross_origin_redirect, "browser")
            try:
                await s2.close()
            except Exception:
                pass
            try:
                await ctx2.close()
            except Exception:
                pass

            # Probe: `open` is read-only (GET/HEAD/OPTIONS only); same-origin non-idempotent
            # requests are blocked until an approved click/fill runs. A later open in the same
            # session must restore the read-only gate.
            def post_hits() -> list[dict[str, Any]]:
                return [
                    r for r in target.requests
                    if r["route"] == "/api/mutate" and r["method"] == "POST"
                ]

            ws3 = tmp_root / "ws_post"
            ws3.mkdir()
            ctx3 = await browser.new_context(**_new_ctx_kwargs())
            page3 = await ctx3.new_page()
            s3 = bs.BrowserSession("post:session", ws3, manager=manager, max_screenshots=10)
            await s3.attach(ctx3, page3)

            blocked_before_open = s3.blocked_requests
            post_open = await s3.dispatch("open", url=f"http://127.0.0.1:{target.port}/post-page", timeout_ms=5000)
            await asyncio.sleep(0.5)
            hits_after_open = post_hits()
            blocked_after_open = s3.blocked_requests
            initial_blocked = (
                post_open.get("ok") is True
                and len(hits_after_open) == 0
                and blocked_after_open >= blocked_before_open + 1
            )
            record(
                "browser.open.same_origin_post_blocked",
                initial_blocked,
                f"open_ok={post_open.get('ok')} POST_hits={len(hits_after_open)} "
                f"blocked {blocked_before_open}->{blocked_after_open}",
                "browser",
            )

            blocked_before_click = s3.blocked_requests
            click_post = await s3.dispatch("click", selector="#mutate", timeout_ms=5000)
            await asyncio.sleep(0.5)
            hits_after_click = post_hits()
            blocked_after_click = s3.blocked_requests
            click_allowed = (
                click_post.get("ok") is True
                and len(hits_after_click) >= len(hits_after_open) + 1
            )
            record(
                "browser.click.same_origin_post_allowed",
                click_allowed,
                f"click_ok={click_post.get('ok')} POST_hits={len(hits_after_open)}->{len(hits_after_click)} "
                f"blocked {blocked_before_click}->{blocked_after_click}",
                "browser",
            )

            blocked_before_reopen = s3.blocked_requests
            hits_before_reopen = len(post_hits())
            reopen = await s3.dispatch("open", url=f"http://127.0.0.1:{target.port}/post-page", timeout_ms=5000)
            await asyncio.sleep(0.5)
            hits_after_reopen = len(post_hits())
            blocked_after_reopen = s3.blocked_requests
            reset_ok = (
                reopen.get("ok") is True
                and hits_after_reopen == hits_before_reopen
                and blocked_after_reopen >= blocked_before_reopen + 1
            )
            if not reset_ok and hits_after_reopen > hits_before_reopen:
                observe(
                    "P2: `_allow_mutations` stays True after click/fill (browser_session.py:932,944 set it; "
                    "_do_open and the end of _do_click/_do_fill never reset it). A same-session `open` after one "
                    "approved click still forwards automatic same-origin POST requests, so the read-only open "
                    "boundary is not restored. Fix: reset `_allow_mutations = False` at the start of `_do_open` "
                    "and in `try/finally` around the click/fill body."
                )
            record(
                "browser.open.same_origin_post_blocked_after_click",
                reset_ok,
                f"reopen_ok={reopen.get('ok')} POST_hits={hits_before_reopen}->{hits_after_reopen} "
                f"blocked {blocked_before_reopen}->{blocked_after_reopen}",
                "browser",
            )
            try:
                await s3.close()
            except Exception:
                pass
            try:
                await ctx3.close()
            except Exception:
                pass
        except Exception as exc:  # noqa: BLE001
            record("browser.redirect_flow", False, f"{type(exc).__name__}: {exc}", "browser")
            if VERBOSE:
                traceback.print_exc()
    finally:
        try:
            if browser is not None:
                await browser.close()
        except Exception:
            pass
        try:
            if pw is not None:
                await pw.stop()
        except Exception:
            pass
        foreign.stop()
        target.stop()


def check_browser_integration(tmp_root: Path) -> None:
    try:
        asyncio.run(_run_browser_checks(tmp_root))
    except Exception as exc:  # noqa: BLE001
        record("browser.integration.harness", False, f"{type(exc).__name__}: {exc}", "browser")
        if VERBOSE:
            traceback.print_exc()


# --------------------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    global VERBOSE, STRICT_P3
    parser = argparse.ArgumentParser(description="ForgeAgent v0.65.0 browser_inspect independent security verification")
    parser.add_argument("--verbose", action="store_true", help="print details and tracebacks for failures")
    parser.add_argument("--strict-p3", action="store_true", help="treat P3 hardening observations as failures")
    parser.add_argument("--skip-browser", action="store_true", help="skip real local Chromium integration checks")
    args = parser.parse_args(argv)
    VERBOSE = bool(args.verbose)
    STRICT_P3 = bool(args.strict_p3)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    print(f"ForgeAgent v0.65.0 security verification | repo={REPO_ROOT} | python={sys.executable}")
    try:
        import forge_agent.core.browser_session as bs

        print(f"browser_session module: {Path(bs.__file__).resolve()}")
        print(
            "config: "
            f"max_contexts={bs.BrowserSessionManager().status()['max_contexts']}, "
            f"idle_ttl_s={bs.BrowserSessionManager().status()['idle_ttl_s']}, "
            f"max_screenshots={bs.BrowserSessionManager().status()['max_screenshots']}"
        )
    except Exception as exc:  # noqa: BLE001
        record("import.browser_session", False, f"{type(exc).__name__}: {exc}", "import")
        print("SUMMARY: 0 passed, 1 failed, 0 skipped (import failed)")
        return 1

    try:
        from forge_agent.core.redaction import redact_secrets

        cleaned, count = redact_secrets(f"probe {SECRET} end")
        check(
            "redaction.fixture_secret_is_detectable",
            lambda: (
                expect(count >= 1 and SECRET not in cleaned and "[REDACTED:api_key]" in cleaned,
                       f"fixture secret not detected: count={count}, cleaned={cleaned!r}")
                or f"count={count}"
            ),
            "redaction",
        )
    except Exception as exc:  # noqa: BLE001
        record("redaction.fixture_secret_is_detectable", False, f"{type(exc).__name__}: {exc}", "redaction")

    with tempfile.TemporaryDirectory(prefix="v65_security_") as tmp_name:
        tmp = Path(tmp_name)
        check_url_execution_matrix()
        check_hook_matrix(tmp)
        check_tool_layer(tmp)
        check_manager_direct(tmp)
        check_no_playwright(tmp)
        if args.skip_browser:
            record("browser.integration", False, "", "browser", skip=True)
            observe("SKIP browser integration: --skip-browser requested")
        else:
            check_browser_integration(tmp)

    passed = sum(1 for r in RESULTS if r["status"] == "PASS")
    failed = sum(1 for r in RESULTS if r["status"] == "FAIL")
    skipped = sum(1 for r in RESULTS if r["status"] == "SKIP")
    print("-" * 78)
    if OBSERVATIONS:
        print(f"OBSERVATIONS ({len(OBSERVATIONS)} non-fatal P3 hardening notes):")
        for idx, note in enumerate(OBSERVATIONS, 1):
            print(f"  {idx}. {note}")
    if failed:
        print("FAILED CHECKS:")
        for r in RESULTS:
            if r["status"] == "FAIL":
                print(f"  - {r['group']} :: {r['id']} -- {r['detail']}")
    if STRICT_P3 and OBSERVATIONS:
        record("p3.strict_mode", False, f"{len(OBSERVATIONS)} P3 observation(s) treated as failure via --strict-p3", "general")
        failed += 1
    print(f"SUMMARY: {passed} passed, {failed} failed, {skipped} skipped, {len(OBSERVATIONS)} observations")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
