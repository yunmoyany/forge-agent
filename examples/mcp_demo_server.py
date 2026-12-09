"""Reference zero-dependency stdio MCP Server for ForgeAgent demos and E2E testing.

Implements JSON-RPC 2.0 over stdin/stdout (MCP 2025-03-26):
  - initialize / notifications/initialized / ping
  - tools/list
  - tools/call (`repo_metrics`, `dependency_audit`)
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".forge"}

TOOLS = [
    {
        "name": "repo_metrics",
        "description": "Compute file count, line count (LOC), and language breakdown for a workspace directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {
                    "type": "string",
                    "description": "Path to directory to analyze (defaults to current working directory).",
                }
            },
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "dependency_audit",
        "description": "Inspect pyproject.toml or requirements.txt in a directory and list declared dependencies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {
                    "type": "string",
                    "description": "Path to project directory (defaults to current working directory).",
                }
            },
        },
        "annotations": {"readOnlyHint": True},
    },
]


def _repo_metrics(workspace: str) -> dict[str, Any]:
    root = Path(workspace or ".").resolve()
    if not root.exists():
        return {"error": f"Workspace '{workspace}' does not exist."}

    files_count = 0
    total_lines = 0
    ext_counts: Counter[str] = Counter()

    for path in root.rglob("*"):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        files_count += 1
        ext = path.suffix.lower() or "(no_ext)"
        ext_counts[ext] += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
            total_lines += len(text.splitlines())
        except OSError:
            pass

    return {
        "workspace": str(root),
        "files": files_count,
        "total_lines": total_lines,
        "by_extension": dict(ext_counts.most_common(10)),
    }


def _dependency_audit(workspace: str) -> dict[str, Any]:
    root = Path(workspace or ".").resolve()
    pyproject = root / "pyproject.toml"
    req_txt = root / "requirements.txt"
    deps: list[str] = []
    source = "none"

    if pyproject.exists():
        source = "pyproject.toml"
        in_deps = False
        for raw_line in pyproject.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if line.startswith("dependencies") and "[" in line:
                in_deps = True
                continue
            if in_deps:
                if line.startswith("]"):
                    in_deps = False
                    continue
                cleaned = line.strip('", ')
                if cleaned and not cleaned.startswith("#"):
                    deps.append(cleaned)
    elif req_txt.exists():
        source = "requirements.txt"
        for raw_line in req_txt.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if line and not line.startswith("#"):
                deps.append(line)

    return {"workspace": str(root), "source": source, "count": len(deps), "dependencies": deps}


RESOURCES = [
    {
        "uri": "forge://demo/architecture",
        "name": "Demo Architecture Notes",
        "description": "High-level architecture summary exposed as a read-only MCP Resource.",
        "mimeType": "text/markdown",
    }
]

PROMPTS = [
    {
        "name": "security_audit",
        "description": "Generate a focused security audit checklist for a target module.",
        "arguments": [
            {
                "name": "target",
                "description": "Target file or directory path to audit.",
                "required": False,
            }
        ],
    }
]


def _handle_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                "serverInfo": {"name": "forge-demo-mcp", "version": "1.1.0"},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": RESOURCES}}

    if method == "resources/read":
        uri = str(params.get("uri") or "")
        if uri == "forge://demo/architecture":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "text/markdown",
                            "text": "# Forge Demo Architecture\n- White-box async Agent Loop\n- MCP Tools, Resources, and Prompts",
                        }
                    ]
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"},
        }

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": PROMPTS}}

    if method == "prompts/get":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        if name == "security_audit":
            target = str(args.get("target") or "the workspace")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "description": "Security audit prompt from forge-demo-mcp",
                    "messages": [
                        {
                            "role": "user",
                            "content": {
                                "type": "text",
                                "text": f"Perform a strict security audit on {target}, checking secret access, path traversal, and shell injection risks.",
                            },
                        }
                    ],
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": f"Unknown prompt: {name}"},
        }

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        ws = str(args.get("workspace") or ".")
        if name == "repo_metrics":
            data = _repo_metrics(ws)
        elif name == "dependency_audit":
            data = _dependency_audit(ws)
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
                    "isError": True,
                },
            }
        is_err = "error" in data
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2)}],
                "isError": is_err,
            },
        }

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    # MCP stdio is UTF-8 JSON Lines, independent of the host console code page.
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        reply = _handle_request(msg)
        if reply is not None:
            sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
