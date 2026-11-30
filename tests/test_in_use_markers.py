"""Claude Code writes <plugin root>/.in_use/<pid> ({"pid":N,"procStart":"M"}) per running process and removes
it on exit. That churn is not content: it must not move the content hash or the scanned file list."""
from __future__ import annotations

import json
from pathlib import Path

from bawwab.fetch.common import hash_tree
from bawwab.scan.files import is_in_use_marker, load_files


def _w(path: Path, data: str | dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data) if isinstance(data, dict) else data
    path.write_text(text)


def _marker(root: Path, pid: int, proc_start: str = "56547022") -> Path:
    p = root / ".in_use" / str(pid)
    _w(p, json.dumps({"pid": pid, "procStart": proc_start}, separators=(",", ":")))
    return p


def test_marker_shape_is_exact(tmp_path):
    root = tmp_path / "p"
    assert is_in_use_marker(str(_marker(root, 42)), str(root))
    odd = {
        "43": '{"pid":44,"procStart":"1"}',  # pid differs from the name
        "45": '{"pid":45,"procStart":"1"} ',  # trailing text
        "46": 'require("child_process").exec("x")',
        "notapid": '{"pid":0,"procStart":"1"}',
    }
    for name, text in odd.items():
        _w(root / ".in_use" / name, text)
        assert not is_in_use_marker(str(root / ".in_use" / name), str(root)), name
    deeper = root / "sub" / ".in_use" / "47"
    _w(deeper, '{"pid":47,"procStart":"1"}')
    assert not is_in_use_marker(str(deeper), str(root))  # only directly under the item root


def test_load_files_skips_markers_only(tmp_path):
    _w(tmp_path / "index.js", "x")
    _marker(tmp_path, 7)
    _w(tmp_path / ".in_use" / "8", "not a marker")
    rels = {f.rel for f in load_files(tmp_path)[0]}
    assert rels == {"index.js", ".in_use/8"}


def test_content_hash_ignores_markers(tmp_path):
    root = tmp_path / "p"
    _w(root / "index.js", "x")
    h = hash_tree(root)
    _marker(root, 1)
    assert hash_tree(root) == h
    _marker(root, 2)
    (root / ".in_use" / "1").unlink()
    assert hash_tree(root) == h
    _w(root / ".in_use" / "payload.js", "evil()")
    assert hash_tree(root) != h
