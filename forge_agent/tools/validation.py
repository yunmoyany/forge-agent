"""Validate the schema subset used by built-in tools, without coercing model output.

MCP servers remain authoritative for dialect-specific keywords and references.
Only report field paths and constraints, never the supplied values.
"""

from __future__ import annotations

from typing import Any

_TYPES = {
    "object": (dict,), "array": (list,), "string": (str,), "integer": (int,),
    "number": (int, float), "boolean": (bool,), "null": (type(None),),
}


def argument_error(value: Any, schema: dict[str, Any], path: str = "$") -> str | None:
    """Return the first actionable mismatch, or None for a valid argument tree."""
    expected = schema.get("type")
    kinds = [expected] if isinstance(expected, str) else expected
    if isinstance(kinds, list) and kinds and all(isinstance(k, str) and k in _TYPES for k in kinds):
        if not any(type(value) in _TYPES[k] for k in kinds):
            return f"{path}: expected {' or '.join(kinds)}"
    enum = schema.get("enum")
    if isinstance(enum, list) and value not in enum:
        return f"{path}: expected one of the declared enum values"

    if isinstance(value, dict):
        required = schema.get("required")
        if isinstance(required, list):
            for key in required:
                if isinstance(key, str) and key not in value:
                    return f"{path}.{key}: required field missing"
        fields = schema.get("properties", {})
        if isinstance(fields, dict):
            for key, item in value.items():
                if key not in fields and schema.get("additionalProperties") is False:
                    return f"{path}: unexpected field"
                spec = fields.get(key)
                if isinstance(spec, dict):
                    if error := argument_error(item, spec, f"{path}.{key}"):
                        return error
    elif isinstance(value, list) and isinstance(schema.get("items"), dict):
        for index, item in enumerate(value):
            if error := argument_error(item, schema["items"], f"{path}[{index}]"):
                return error
    return None
