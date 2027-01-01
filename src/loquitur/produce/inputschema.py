"""The canonical input schema of a profile release: the closed subset of JSON Schema 2020-12 it may use, a validator
of that subset, and the refusal code of a violation (profiles format, section 12).

The subset is small so that two validators written apart give the same result: `type` (one name), `const`, `enum`,
`properties`, `required`, `additionalProperties` (`false`, or the values of a map whose names `propertyNames`
fixes), `propertyNames`, `pattern`, `minLength`, `maxLength`, `items`, `maxItems`, `maxProperties` and `oneOf`. A
`pattern` is anchored by `^` and `$` and matches the whole string, as ECMA-262 reads it without flags: here
`re.fullmatch` of the expression between the anchors, so that a value with a final newline never matches (Python's
`re.search` would let `$` match before it). Lengths count code points.

This module is the producer's own validator; it does not use the `jsonschema` package, which the tests use to
compare the two.
"""

from __future__ import annotations

import re
from typing import Any

from .errors import Refusal

KEYWORDS = frozenset(
    {
        "$schema",
        "$id",
        "type",
        "const",
        "enum",
        "properties",
        "required",
        "additionalProperties",
        "propertyNames",
        "pattern",
        "minLength",
        "maxLength",
        "items",
        "maxItems",
        "maxProperties",
        "oneOf",
    }
)
DIALECT = "https://json-schema.org/draft/2020-12/schema"
_TYPES = ("object", "array", "string", "integer", "null")
# Escapes ECMA-262 and Python read the same way; classes such as \d, \w and \s are refused (Python's \d matches
# every Unicode digit).
_BAD_ESCAPE = re.compile(r"\\[dDwWsSbBpPuxU0-9]")

Violation = tuple[str, str, Any]  # (JSON Pointer of the instance, keyword, the instance there)


def _check_pattern(pattern: object, at: str) -> None:
    if not (isinstance(pattern, str) and pattern.isascii() and pattern.startswith("^") and pattern.endswith("$")):
        raise Refusal("input_schema_subset", f"{at}: a pattern is an ASCII expression anchored by ^ and $")
    body = pattern[1:-1]
    if _BAD_ESCAPE.search(body) or "(?" in body or "$" in body or "^" in body.replace("[^", ""):
        raise Refusal("input_schema_subset", f"{at}: the pattern uses a form ECMA-262 and Python read differently")
    try:
        re.compile(body)
    except re.error as exc:
        raise Refusal("input_schema_subset", f"{at}: the pattern does not compile") from exc


def check_subset(schema: object) -> None:
    """Refuse a schema that uses a keyword or a form outside the closed subset."""

    stack: list[tuple[object, str]] = [(schema, "$")]
    while stack:
        s, at = stack.pop()
        if not isinstance(s, dict):
            raise Refusal("input_schema_subset", f"{at}: a schema is an object")
        extra = sorted(set(s) - KEYWORDS)
        if extra:
            raise Refusal("input_schema_subset", f"{at}: keywords outside the subset: {extra}")
        if at == "$":
            if s.get("$schema") != DIALECT:
                raise Refusal("input_schema_subset", "the input schema is not of dialect 2020-12")
        elif "$schema" in s or "$id" in s:
            raise Refusal("input_schema_subset", f"{at}: $schema and $id belong to the root")
        if "type" in s and s["type"] not in _TYPES:
            raise Refusal("input_schema_subset", f"{at}: type is one type name")
        if "pattern" in s:
            _check_pattern(s["pattern"], at)
        for key in ("minLength", "maxLength", "maxItems", "maxProperties"):
            if key in s and not (isinstance(s[key], int) and not isinstance(s[key], bool) and s[key] >= 0):
                raise Refusal("input_schema_subset", f"{at}: {key} is a non-negative integer")
        if "required" in s and not (isinstance(s["required"], list) and all(isinstance(x, str) for x in s["required"])):
            raise Refusal("input_schema_subset", f"{at}: required is a list of names")
        if "enum" in s and not isinstance(s["enum"], list):
            raise Refusal("input_schema_subset", f"{at}: enum is a list")
        if "additionalProperties" in s and s["additionalProperties"] is not False:
            if not ("propertyNames" in s and isinstance(s["additionalProperties"], dict)):
                raise Refusal("input_schema_subset", f"{at}: additionalProperties is false or the values of a map")
            stack.append((s["additionalProperties"], at + ".additionalProperties"))
        props = s.get("properties", {})
        if not isinstance(props, dict):
            raise Refusal("input_schema_subset", f"{at}: properties is an object")
        stack.extend((v, f"{at}.properties.{k}") for k, v in props.items())
        for key in ("items", "propertyNames"):
            if key in s:
                stack.append((s[key], f"{at}.{key}"))
        if "oneOf" in s:
            branches = s["oneOf"]
            if not isinstance(branches, list) or not branches:
                raise Refusal("input_schema_subset", f"{at}: oneOf is a list")
            nullable = len(branches) == 2 and {"type": "null"} in branches
            by_scheme = all(
                isinstance(b, dict)
                and isinstance(b.get("properties"), dict)
                and isinstance(b["properties"].get("scheme"), dict)
                and set(b["properties"]["scheme"]) == {"const"}
                for b in branches
            )
            if not (nullable or by_scheme):
                raise Refusal("input_schema_subset", f"{at}: oneOf is for a member that may be null or the subject")
            stack.extend((b, f"{at}.oneOf[{i}]") for i, b in enumerate(branches))


def _type_ok(name: str, value: Any) -> bool:
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if name == "integer":
        # JSON Schema counts 1.0 as an integer; the evaluator refuses a fraction where it reads one (section 12.4)
        return (isinstance(value, int) and not isinstance(value, bool)) or (
            isinstance(value, float) and value.is_integer()
        )
    return value is None  # null


def _same(a: Any, b: Any) -> bool:
    """JSON equality: a boolean is never a number, and an integer equals a float of the same value."""

    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return set(a) == set(b) and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b, strict=True))
    return bool(a == b)


def _branch_for(branches: list[dict[str, Any]], instance: Any) -> int | None:
    if len(branches) == 2 and {"type": "null"} in branches:
        return None if instance is None else 1 - branches.index({"type": "null"})
    if isinstance(instance, dict):
        for i, b in enumerate(branches):
            scheme = b.get("properties", {}).get("scheme", {})
            if "const" in scheme and _same(instance.get("scheme"), scheme["const"]):
                return i
    return None


def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def violations(schema: dict[str, Any], instance: Any, pointer: str = "") -> list[Violation]:
    """Every violation of `instance` against `schema`, each with the JSON Pointer of the instance location."""

    out: list[Violation] = []
    if "oneOf" in schema:
        results = [violations(b, instance, pointer) for b in schema["oneOf"]]
        if sum(1 for r in results if not r) != 1:
            # The branch the instance is meant for, when one is (an object where null is the other branch, or the
            # branch of its scheme), reports its own violations, so that the message names the member at fault;
            # every violation inside these branches gives input_shape, as the oneOf itself would.
            chosen = _branch_for(schema["oneOf"], instance)
            out += results[chosen] if chosen is not None and results[chosen] else [(pointer, "oneOf", instance)]
    if "const" in schema and not _same(instance, schema["const"]):
        out.append((pointer, "const", instance))
    if "enum" in schema and not any(_same(instance, v) for v in schema["enum"]):
        out.append((pointer, "enum", instance))
    if "type" in schema and not _type_ok(schema["type"], instance):
        out.append((pointer, "type", instance))
        return out
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            out.append((pointer, "minLength", instance))
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            out.append((pointer, "maxLength", instance))
        if "pattern" in schema and re.fullmatch(schema["pattern"][1:-1], instance) is None:
            out.append((pointer, "pattern", instance))
    elif isinstance(instance, list):
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            out.append((pointer, "maxItems", instance))
        if "items" in schema:
            for i, item in enumerate(instance):
                out += violations(schema["items"], item, f"{pointer}/{i}")
    elif isinstance(instance, dict):
        for name in schema.get("required", []):
            if name not in instance:
                out.append((pointer, "required", instance))
        if "maxProperties" in schema and len(instance) > schema["maxProperties"]:
            out.append((pointer, "maxProperties", instance))
        props = schema.get("properties", {})
        names = schema.get("propertyNames")
        extra = schema.get("additionalProperties", True)
        for key, value in instance.items():
            at = f"{pointer}/{_escape(key)}"
            if names is not None and violations(names, key, at):
                out.append((pointer, "propertyNames", instance))
            if key in props:
                out += violations(props[key], value, at)
            elif extra is False:
                out.append((pointer, "additionalProperties", instance))
            elif isinstance(extra, dict):
                out += violations(extra, value, at)
    return out


def refusal(schema: dict[str, Any], instance: Any) -> tuple[str, str] | None:
    """The refusal code of the first violation and a message with its pointer, or None when the input is valid.

    The first violation is the one whose instance location sorts first by code points, then by keyword. A value of a
    claim gives `input_value_type`; a string outside the classes or the sets of the pack gives
    `document_class_unknown` or `parameter_set_unknown`; any other violation gives `input_shape`.
    """

    found = violations(schema, instance)
    if not found:
        return None
    pointer, keyword, value = min(found, key=lambda v: (v[0], v[1]))
    parts = pointer.split("/")
    message = f"the canonical input does not follow the input schema at {pointer or '/'} ({keyword})"
    if len(parts) >= 4 and parts[1] == "claims" and parts[3] == "value":
        return "input_value_type", message
    if keyword == "enum" and isinstance(value, str):
        if len(parts) == 4 and parts[1] == "documents" and parts[3] == "class":
            return "document_class_unknown", message
        if pointer == "/parameter_set":
            return "parameter_set_unknown", message
    return "input_shape", message
