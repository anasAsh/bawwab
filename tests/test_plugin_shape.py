"""Plugin packaging & manifest shape checks for CI (.github/workflows/plugin.yml)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_plugin_manifest_matches_pyproject_version():
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
    pyproj = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert plugin["name"] == "bawwab"
    assert plugin["version"] == pyproj["project"]["version"]
    assert "bawwab" in plugin["mcpServers"]


def test_marketplace_manifest_is_valid():
    mkt = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
    assert isinstance(mkt, dict)
    assert mkt.get("plugins")


def test_hooks_manifest_is_narrow_and_executable():
    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text())
    hmap = hooks["hooks"]
    assert set(hmap) == {"PreToolUse", "SessionStart"}
    assert hmap["PreToolUse"][0]["matcher"] == "Bash|Write|Edit|MultiEdit"
    hook_py = ROOT / "hooks" / "bawwab_hook.py"
    assert hook_py.is_file() and os.access(hook_py, os.X_OK)


def test_build_plugin_produces_runtime_only_tree(tmp_path: Path):
    out = tmp_path / "plugin-out"
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_plugin.py"), str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert (out / ".claude-plugin" / "plugin.json").is_file()
    assert (out / "hooks" / "hooks.json").is_file()
    assert (out / "hooks" / "bawwab_hook.py").is_file()
    assert (out / "bawwab" / "runtime.py").is_file()
    assert not (out / "tests").exists()
    assert not (out / "bench").exists()
    assert not (out / "docs").exists()
