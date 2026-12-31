"""Deterministic validator for the small JSON Schema subset used by tool inputs.

Only the keywords below are supported. Unsupported schema constructs raise
``ValueError`` so that a schema cannot silently weaken validation.

Supported: ``type`` (object, string, integer, boolean, array), ``properties``,
``required``, ``additionalProperties: false``, ``default``, ``description``,
``minLength``, ``maxLength``, ``pattern``, ``enum``, ``minimum``, ``maximum``,
``minItems``, ``maxItems``, ``items``.
"""

from __future__ import annotations

import re
from typing import Any

from .errors import GatewayError

_ALLOWED_KEYS = {
    "type", "properties", "required", "additionalProperties", "default",
    "description", "minLength", "maxLength", "pattern", "enum", "minimum",
    "maximum", "minItems", "maxItems", "items",
}


def _fail(path: str, message: str) -> GatewayError:
    return GatewayError("invalid_request", f"{path}: {message}")


def validate(schema: dict[str, Any], value: Any, path: str = "$") -> Any:
    """Validate ``value`` against ``schema`` and return it with defaults applied."""
    unknown = set(schema) - _ALLOWED_KEYS
    if unknown:
        raise ValueError(f"unsupported schema keywords at {path}: {sorted(unknown)}")
    kind = schema.get("type")

    if kind == "object":
        if not isinstance(value, dict):
            raise _fail(path, "expected an object")
        props: dict[str, Any] = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in value:
                raise _fail(path, f"missing required field '{key}'")
        if schema.get("additionalProperties", True) is not False:
            raise ValueError(f"object schema at {path} must set additionalProperties: false")
        extra = sorted(k for k in value if k not in props)
        if extra:
            raise _fail(path, f"unexpected field(s): {', '.join(map(str, extra))[:200]}")
        out: dict[str, Any] = {}
        for key, sub in props.items():
            if key in value:
                out[key] = validate(sub, value[key], f"{path}.{key}")
            elif "default" in sub:
                out[key] = sub["default"]
        return out

    if kind == "string":
        if not isinstance(value, str):
            raise _fail(path, "expected a string")
        if "maxLength" not in schema:
            raise ValueError(f"string schema at {path} must set maxLength")
        if len(value) > schema["maxLength"]:
            raise _fail(path, f"longer than {schema['maxLength']} characters")
        if len(value) < schema.get("minLength", 0):
            raise _fail(path, f"shorter than {schema['minLength']} characters")
        if "enum" in schema and value not in schema["enum"]:
            raise _fail(path, f"must be one of {schema['enum']}")
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            raise _fail(path, "does not match the required pattern")
        return value

    if kind == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise _fail(path, "expected an integer")
        if "minimum" in schema and value < schema["minimum"]:
            raise _fail(path, f"must be >= {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            raise _fail(path, f"must be <= {schema['maximum']}")
        return value

    if kind == "boolean":
        if not isinstance(value, bool):
            raise _fail(path, "expected a boolean")
        return value

    if kind == "array":
        if not isinstance(value, list):
            raise _fail(path, "expected an array")
        if "maxItems" not in schema:
            raise ValueError(f"array schema at {path} must set maxItems")
        if len(value) > schema["maxItems"]:
            raise _fail(path, f"more than {schema['maxItems']} items")
        if len(value) < schema.get("minItems", 0):
            raise _fail(path, f"fewer than {schema['minItems']} items")
        item_schema = schema["items"]
        return [validate(item_schema, v, f"{path}[{i}]") for i, v in enumerate(value)]

    raise ValueError(f"unsupported schema type at {path}: {kind!r}")
