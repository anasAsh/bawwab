from __future__ import annotations

import os
from pathlib import Path


def bawwab_home() -> Path:
    env = os.environ.get("BAWWAB_HOME")
    return Path(env) if env else Path.home() / ".bawwab"


def redirected_config_dir() -> str | None:
    """$CLAUDE_CONFIG_DIR as an absolute, normalised path ("~" expanded), or None when unset or empty."""
    v = os.environ.get("CLAUDE_CONFIG_DIR")
    if not v:
        return None
    return os.path.normpath(os.path.abspath(os.path.expanduser(v)))


def claude_json_files() -> list[Path]:
    """~/.claude.json, then $CLAUDE_CONFIG_DIR/.claude.json when the variable is set."""
    home = str(Path.home())
    out = [os.path.join(home, ".claude.json")]
    d = redirected_config_dir()
    if d and os.path.join(d, ".claude.json") != os.path.normpath(out[0]):
        out.append(os.path.join(d, ".claude.json"))
    return [Path(p) for p in out]


def judge_env(env: dict | None = None) -> dict:
    """A copy of env (default os.environ) for bawwab's own `claude -p` children."""
    out = dict(os.environ if env is None else env)
    out.pop("BAWWAB_CHILD", None)
    return out
