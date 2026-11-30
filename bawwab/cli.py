from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from bawwab.report import explain, format_report, sanitise


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # usage errors are exit 3 (2 means "malicious" for scan)
        self.print_usage(sys.stderr)
        print(f"error: {message}", file=sys.stderr)
        raise SystemExit(3)


def _build() -> argparse.ArgumentParser:
    p = _Parser(prog="bawwab", description="Static/dynamic scanner and OS sandbox wrapper for MCP servers, skills and plugins.")
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=_Parser)

    s = sub.add_parser("scan", help="scan a package, repo, path or remote MCP URL")
    s.add_argument("target", help="target spec (npm pkg, pypi:pkg, git URL, local path, or remote URL)")
    s.add_argument("--deep", action="store_true", help="also run the Docker sandbox")
    s.add_argument("--no-cache", action="store_true", help="ignore cached results and rescan")
    s.add_argument("--json", action="store_true", help="print the report as JSON")

    ex = sub.add_parser("exec", help="run an MCP server (or agent) inside a rootless OS sandbox + JSON-RPC wire proxy")
    ex.add_argument("--name", default="", help="logical server name for wire snapshots and logs")
    ex.add_argument("--url", default="", help="bridge stdio JSON-RPC to a remote HTTP/SSE MCP server URL through the wire proxy")
    ex.add_argument("--header", action="append", default=[], metavar="KEY:VAL", help="extra HTTP header for --url mode")
    ex.add_argument("--allow-net", action="store_true", help="allow outbound network access (blocked by default on Linux/macOS)")
    ex.add_argument("--rw", action="store_true", help="mount current workspace directory read-write (read-only by default)")
    ex.add_argument("--allow-path", action="append", default=[], metavar="PATH", help="bind-mount additional path read-only")
    ex.add_argument("--allow-write", action="append", default=[], metavar="PATH", help="bind-mount additional path read-write")
    ex.add_argument("--allow-env", action="append", default=[], metavar="KEY[=VAL]", help="pass environment variable into sandbox")
    ex.add_argument("--no-sandbox", action="store_true", help="run JSON-RPC wire proxy without OS namespace/Seatbelt isolation")
    ex.add_argument("command", nargs=argparse.REMAINDER, help="command and arguments to execute (after --)")

    wr = sub.add_parser("wrap", help="wrap stdio MCP servers in .mcp.json or ~/.claude.json with `bawwab exec`")
    wr.add_argument("files", nargs="*", help="config files to wrap (default: ~/.claude.json and ./.mcp.json if present)")
    wr.add_argument("--allow-net", action="store_true", help="grant wrapped servers --allow-net")
    wr.add_argument("--rw", action="store_true", help="grant wrapped servers read-write access to workspace")
    wr.add_argument("--unwrap", action="store_true", help="restore wrapped entries to their original command")
    wr.add_argument("--dry-run", action="store_true", help="show which servers would be wrapped without writing")

    e = sub.add_parser("explain", help="explain a finding by id (Fxxxxxx)")
    e.add_argument("id", nargs="+", help="finding ids (Fxxxxxx)")

    d = sub.add_parser("diff", help="show what changed since the trusted snapshot")
    d.add_argument("name", help="trust name (e.g. npm:pkg) or a target spec")

    a = sub.add_parser("approve", help="record a scanned target as trusted for `bawwab diff`")
    a.add_argument("id", nargs="+", help="one or more pending ids")
    a.add_argument("--force", action="store_true", help="override a malicious verdict")

    r = sub.add_parser("reject", help="reject a scanned target id")
    r.add_argument("id", nargs="+", help="one or more pending ids")

    sb = sub.add_parser("sandbox", help="deep mode: build the Docker sandbox image, or check that it can run")
    sb.add_argument("action", choices=("build", "check"))

    return p


_EXIT = {"clean": 0, "suspicious": 1, "malicious": 2}


def _spec(spec: str) -> str:
    """A bare relative path like tests/x that exists on disk is a local target, not an npm name."""
    if "/" in spec and not spec.startswith(("@", ".", "/", "~")) and ":" not in spec and Path(spec).exists():
        return "./" + spec
    return spec


def _scan(args) -> int:
    from bawwab.config import load_config
    from bawwab.fetch import parse_target
    from bawwab.scan import scan_target
    from bawwab.store import open_store, report_to_dict
    from bawwab.types import Mode, Verdict

    cfg = load_config(Path.cwd())
    store = open_store()
    report = scan_target(
        parse_target(_spec(args.target)),
        mode=Mode.DEEP if args.deep else cfg.mode,
        cfg=cfg,
        store=store,
        no_cache=args.no_cache,
    )
    pid = store.create_pending(report) if report.verdict != Verdict.CLEAN else None
    if args.json:
        d = report_to_dict(report)
        d["approval_id"] = pid
        print(json.dumps(d, indent=2))
    else:
        print(format_report(report, pid))
    return _EXIT[report.verdict.value]


def _decide(args) -> int:
    from bawwab.store import open_store

    store = open_store()
    failed = 0
    for qid in dict.fromkeys(args.id):
        if args.cmd == "approve":
            ok, msg = store.approve(qid, force=args.force)
            verb = "approved"
        else:
            ok, msg = store.reject(qid)
            verb = "rejected"
        if not ok:
            failed += 1
            print(f"error: {sanitise(qid, 8)}: {sanitise(msg, 300)}")
        else:
            print(f"{verb} {sanitise(msg, 300)}")
    return 1 if failed else 0


def _exec(args) -> int:
    from bawwab.runtime import SandboxPolicy, SandboxUnavailableError, run_proxied_process, run_remote_proxy
    from bawwab.store import open_store

    if args.url:
        hdrs: dict[str, str] = {}
        for item in args.header:
            if ":" not in item:
                print(f"error: --header must be 'Name: Value', got {sanitise(item, 60)!r}", file=sys.stderr)
                return 3
            k, v = item.split(":", 1)
            hdrs[k.strip()] = v.strip()
        return run_remote_proxy(args.url, server_name=args.name or args.url, headers=hdrs, store=open_store())

    cmd = list(args.command or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("error: give a command after `bawwab exec -- <cmd> ...` or pass `--url <https://...>`", file=sys.stderr)
        return 3
    policy = SandboxPolicy(
        cwd=Path.cwd(),
        allow_net=args.allow_net,
        allow_paths_ro=[Path(p) for p in args.allow_path],
        allow_paths_rw=[Path(p) for p in args.allow_write],
        allow_env=list(args.allow_env),
        workspace_rw=args.rw,
        no_sandbox=args.no_sandbox,
        server_name=args.name or Path(cmd[0]).name,
    )
    try:
        return run_proxied_process(cmd, policy, store=open_store())
    except SandboxUnavailableError as e:
        print(f"error: {sanitise(str(e), 300)}", file=sys.stderr)
        return 3


def _wrap(args) -> int:
    from bawwab.paths import claude_json_files
    from bawwab.runtime import wrap_mcp_config_file

    targets = [Path(f) for f in args.files] if args.files else [*claude_json_files(), Path.cwd() / ".mcp.json"]
    verb = "unwrapped" if args.unwrap else "wrapped"
    total = 0
    for path in targets:
        if not path.is_file():
            continue
        names = wrap_mcp_config_file(
            path,
            allow_net=args.allow_net,
            workspace_rw=args.rw,
            unwrap=args.unwrap,
            dry_run=args.dry_run,
        )
        if names:
            total += len(names)
            prefix = "[dry-run] would mark" if args.dry_run else verb
            print(f"bawwab: {prefix} {len(names)} server(s) in {path}: {', '.join(names)}")
    if total == 0:
        print(f"bawwab: no eligible MCP server entries found to {'unwrap' if args.unwrap else 'wrap'}")
    return 0


def _sandbox(args) -> int:
    from bawwab.sandbox.docker import DockerRunner, SandboxUnavailable, build_image

    try:
        if args.action == "build":
            print("bawwab: building the sandbox image (this downloads the base image the first time)...")
            iid = build_image()
            print(f"bawwab: sandbox image built and recorded: {iid}")
        else:
            iid = DockerRunner().check()
            print(f"bawwab: Docker is reachable and the sandbox image is ready: {iid}")
        return 0
    except SandboxUnavailable as e:
        print(f"bawwab: sandbox not ready: {sanitise(e, 300)}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    from bawwab.limits import apply_memory_limit

    apply_memory_limit()
    try:
        args = _build().parse_args(argv)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 3
    try:
        if args.cmd == "scan":
            return _scan(args)
        if args.cmd in ("approve", "reject"):
            return _decide(args)
        if args.cmd == "exec":
            return _exec(args)
        if args.cmd == "wrap":
            return _wrap(args)
        if args.cmd == "sandbox":
            return _sandbox(args)
        from bawwab.store import open_store

        if args.cmd == "diff":
            from bawwab.trust import diff_since_trusted

            for line in diff_since_trusted(_spec(args.name), open_store()).splitlines():
                print(sanitise(line, 300))
            return 0
        store, rc = open_store(), 0
        for n, i in enumerate(dict.fromkeys(args.id)):
            out = explain(i, store)
            print(("\n" if n else "") + out)
            rc = 1 if out.startswith("unknown id") else rc
        return rc
    except Exception as e:  # noqa: BLE001
        print(f"error: {sanitise(f'{type(e).__name__}: {e}', 300)}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
