#!/usr/bin/env python3
"""Lightweight Bawwab Guardrail Hook (~100 LOC, stdlib-only).

Not a same-UID security boundary against an adversarial agent (which OS sandboxing
in `bawwab exec` handles). Instead, this acts as a low-friction tripwire for two moments:
1. `SessionStart`: Warns if the workspace `.mcp.json` or `~/.claude.json` contains
   unwrapped MCP servers (not running under `bawwab exec`).
2. `PreToolUse`: Matches direct config edits (`.mcp.json`, `.claude/settings*.json`)
   or literal `claude mcp add` / `claude plugin install` commands and reminds the
   user/agent to scan (`bawwab scan`) and wrap (`bawwab wrap`).
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

_DIRECT_INSTALL_RE = re.compile(
    r"^\s*(?:claude\s+(?:mcp\s+add(?:-json)?|plugins?\s+(?:install|i))\b)",
)
_WATCHED_FILES = (".mcp.json", ".claude.json", "settings.json", "settings.local.json")


def _unwrapped_servers(path: Path) -> list[str]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        return []
    out: list[str] = []
    for name, spec in servers.items():
        if name == "bawwab" or not isinstance(spec, dict):
            continue
        cmd = spec.get("command")
        args = spec.get("args")
        if isinstance(cmd, str):
            is_wrapped = Path(cmd).name == "bawwab" and isinstance(args, list) and bool(args) and args[0] == "exec"
            if not is_wrapped:
                out.append(str(name))
    return out


def session_start(cwd: Path) -> dict | None:
    """Return a SessionStart hook output dict warning about unwrapped MCP servers in the workspace."""
    unwrapped = _unwrapped_servers(cwd / ".mcp.json")
    if not unwrapped:
        return None
    names = ", ".join(unwrapped[:5])
    msg = (
        f"bawwab: workspace .mcp.json has unwrapped MCP server(s): {names}. "
        "Run `bawwab wrap .mcp.json` to sandbox them with `bawwab exec`, or `bawwab scan .` to audit."
    )
    return {
        "systemMessage": msg,
        "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": msg},
    }


def pre_tool_use(data: dict) -> dict | None:
    """Narrow PreToolUse check for direct MCP/plugin installs or `.mcp.json` writes."""
    tool = str(data.get("tool_name") or "")
    ti = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
    if tool == "Bash":
        cmd = str(ti.get("command") or "")
        if _DIRECT_INSTALL_RE.search(cmd) and "bawwab" not in cmd:
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "ask",
                    "permissionDecisionReason": (
                        "bawwab: direct MCP/plugin install detected. Scan the target first with "
                        "`bawwab scan <target>` and wrap MCP servers with `bawwab wrap`."
                    ),
                }
            }
    elif tool in ("Write", "Edit", "MultiEdit"):
        fp = str(ti.get("file_path") or "")
        if any(fp.endswith(w) for w in _WATCHED_FILES):
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "ask",
                    "permissionDecisionReason": (
                        f"bawwab: modifying {os.path.basename(fp)}. Consider running `bawwab wrap` "
                        "afterwards so new MCP servers run inside the `bawwab exec` OS sandbox."
                    ),
                }
            }
    return None


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    sub = args[0] if args else "gate"
    try:
        raw = sys.stdin.read() if not sys.stdin.isatty() else "{}"
        data = json.loads(raw) if raw.strip() else {}
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    cwd = Path(str(data.get("cwd") or os.getcwd()))
    out = session_start(cwd) if sub in ("inventory", "session") else pre_tool_use(data) if sub == "gate" else None
    if out is not None:
        print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
