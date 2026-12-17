#!/usr/bin/env python3
"""Minimal Linux PlistBuddy shim for Kotlin/Native FatFrameworkTask on ubuntu-24.04.

Supports `-c <command>` invocations (`Add`, `Set`, `Delete`, `Print`) over XML or
binary Apple property list files using Python's standard-library `plistlib`.
"""
from __future__ import annotations

from pathlib import Path
import plistlib
import shlex
import sys


def parse_path(raw: str) -> list[str]:
    stripped = raw.strip()
    if stripped.startswith(":"):
        stripped = stripped[1:]
    if not stripped:
        return []
    return stripped.split(":")


def resolve_parent(root: object, parts: list[str]) -> tuple[object, str]:
    cur = root
    for seg in parts[:-1]:
        if isinstance(cur, dict):
            if seg not in cur:
                raise KeyError(f"Entry does not exist: {seg}")
            cur = cur[seg]
        elif isinstance(cur, list):
            idx = int(seg)
            cur = cur[idx]
        else:
            raise KeyError(f"Cannot traverse into {type(cur).__name__} at {seg}")
    return cur, parts[-1]


def coerce_value(value_type: str, raw: str) -> object:
    t = value_type.lower()
    if t == "string":
        return raw
    if t == "integer":
        return int(raw)
    if t == "real":
        return float(raw)
    if t == "bool":
        return raw.lower() in ("true", "yes", "1")
    if t == "array":
        return []
    if t == "dict":
        return {}
    return raw


def execute_command(root: object, cmd_str: str) -> tuple[object, bool]:
    tokens = shlex.split(cmd_str)
    if not tokens:
        return root, False
    verb = tokens[0].lower()
    if verb == "delete":
        if len(tokens) < 2:
            raise ValueError("Delete requires an entry path")
        parts = parse_path(tokens[1])
        if not parts:
            raise ValueError("Cannot delete root")
        parent, key = resolve_parent(root, parts)
        if isinstance(parent, dict):
            if key not in parent:
                raise KeyError(f"Delete: Entry, \":{':'.join(parts)}\", Does Not Exist")
            del parent[key]
        elif isinstance(parent, list):
            idx = int(key)
            if idx < 0 or idx >= len(parent):
                raise KeyError(f"Delete: Index {idx} out of range")
            del parent[idx]
        else:
            raise KeyError(f"Delete: Unsupported container {type(parent).__name__}")
        return root, True

    if verb == "set":
        if len(tokens) < 3:
            raise ValueError("Set requires entry path and value")
        parts = parse_path(tokens[1])
        value = tokens[2]
        parent, key = resolve_parent(root, parts)
        if isinstance(parent, dict):
            if key not in parent:
                raise KeyError(f"Set: Entry, \":{':'.join(parts)}\", Does Not Exist")
            parent[key] = value
        elif isinstance(parent, list):
            idx = int(key)
            parent[idx] = value
        else:
            raise KeyError(f"Set: Unsupported container {type(parent).__name__}")
        return root, True

    if verb == "add":
        if len(tokens) < 3:
            raise ValueError("Add requires entry path and type")
        parts = parse_path(tokens[1])
        value_type = tokens[2]
        raw_val = tokens[3] if len(tokens) >= 4 else ""
        value = coerce_value(value_type, raw_val)
        parent, key = resolve_parent(root, parts)
        if isinstance(parent, dict):
            parent[key] = value
        elif isinstance(parent, list):
            if key == "" or int(key) >= len(parent):
                parent.append(value)
            else:
                parent.insert(int(key), value)
        else:
            raise KeyError(f"Add: Unsupported container {type(parent).__name__}")
        return root, True

    if verb == "print":
        if len(tokens) == 1:
            print(root)
        else:
            parts = parse_path(tokens[1])
            if not parts:
                print(root)
            else:
                parent, key = resolve_parent(root, parts)
                print(parent[int(key)] if isinstance(parent, list) else parent[key])
        return root, False

    raise ValueError(f"Unsupported PlistBuddy command: {tokens[0]}")


def main() -> int:
    commands: list[str] = []
    args = sys.argv[1:]
    plist_arg: str | None = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "-c":
            if i + 1 >= len(args):
                print("PlistBuddy: -c requires a command", file=sys.stderr)
                return 1
            commands.append(args[i + 1])
            i += 2
        elif arg == "-x":
            i += 1
        elif arg.startswith("-"):
            print(f"PlistBuddy: unsupported flag {arg}", file=sys.stderr)
            return 1
        else:
            plist_arg = arg
            i += 1

    if plist_arg is None:
        print("PlistBuddy: missing plist path", file=sys.stderr)
        return 1

    plist_path = Path(plist_arg)
    if plist_path.is_file():
        root: object = plistlib.loads(plist_path.read_bytes())
    else:
        root = {}

    modified = False
    for cmd in commands:
        try:
            root, did_modify = execute_command(root, cmd)
            modified = modified or did_modify
        except (KeyError, IndexError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 1

    if modified:
        plist_path.parent.mkdir(parents=True, exist_ok=True)
        plist_path.write_bytes(plistlib.dumps(root, fmt=plistlib.FMT_XML))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
