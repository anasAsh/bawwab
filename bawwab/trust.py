"""Trust snapshots: high-level `diff_since_trusted` orchestration + re-exports from `bawwab.snapshots`."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from bawwab.snapshots import (
    CHUNK,
    MAX_DIFF_LINES,
    MAX_SUMMARY_LINES,
    MIN_TOOL_NAME,
    STOPLIST,
    _capped,
    _comparable,
    _has_sandbox,
    _mention_pattern,
    _text_diff,
    _visible,
    _wrapped,
    cmd,
    cross_server_findings,
    diff_snapshots,
    make_snapshot,
    merge_snapshots,
    trust_name,
)
from bawwab.types import Mode, Target, sanitise

if TYPE_CHECKING:
    from bawwab.fetch import FetchOpts
    from bawwab.store import Store


def _target_from_trust_name(name: str) -> Target | None:
    from bawwab.fetch import parse_target, target_from_url

    if name.startswith("npm:"):
        return Target("npm", name[4:], name=name[4:])
    if name.startswith(("pypi:", "docker:")):
        return parse_target(name)
    if name.startswith("git:"):
        return Target("git", name[4:], url=name[4:])
    if name.startswith("remote:"):
        return target_from_url(name[7:], "http")  # recorded as remote: never re-read as a repo
    if name.startswith("local:"):
        return Target("local", name[6:], path=name[6:])
    return None


def diff_since_trusted(name: str, store: Store, fetch_opts: FetchOpts | None = None) -> str:
    from bawwab.config import load_config
    from bawwab.fetch import FetchError, fetch_target, parse_target
    from bawwab.scan import _analyze, _build_snapshot, _Ctx

    name = name.strip()
    tname, target = name, None
    if store.latest_snapshot(name) is not None:
        target = _target_from_trust_name(name)
    if target is None:
        try:
            target = parse_target(name)
        except Exception:  # noqa: BLE001
            return f"no trusted snapshot for {name}"
        tname = trust_name(target)
    got = store.latest_snapshot(tname)
    if got is None:
        return f"no trusted snapshot for {name}"
    try:
        f = fetch_target(target, fetch_opts)
    except FetchError as e:
        return f"cannot fetch {name}: {sanitise(e, 200)}"
    try:
        ctx = _Ctx(load_config(Path.cwd()), Mode.STANDARD, None, fetch_opts, None, judge=False)
        _analyze(f, ctx)
        snap = _build_snapshot(ctx.parts)
    finally:
        f.cleanup()
    _, summary = diff_snapshots(got[1], snap)
    return summary or f"no changes since trusted snapshot for {name}"


__all__ = [
    "CHUNK",
    "MAX_DIFF_LINES",
    "MAX_SUMMARY_LINES",
    "MIN_TOOL_NAME",
    "STOPLIST",
    "cross_server_findings",
    "diff_since_trusted",
    "diff_snapshots",
    "make_snapshot",
    "merge_snapshots",
    "trust_name",
]
