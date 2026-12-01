"""Rootless OS sandbox and stateful MCP JSON-RPC wire proxy (`bawwab exec` / `bawwab wrap`).

Replaces the 3,300-line Bash parser and post-tool config-mutating quarantine with two
real security boundaries:
1. OS-level process containment (`bwrap` on Linux, Linux Landlock fallback when unprivileged
   user namespaces are blocked by AppArmor/Docker, `sandbox-exec` Seatbelt allowlist on macOS)
   with default-deny `$HOME`, PID namespace isolation, opt-in network access (`--allow-net`),
   and Python-side environment scrubbing (never leaking secrets in CLI arguments).
2. Wire-level stateful MCP JSON-RPC proxy (both local stdio and remote `--url` HTTP/SSE)
   running <10 ms deterministic checks on `tools/list`, `prompts/list`, `resources/list`,
   `notifications/tools/list_changed`, `nextCursor` pagination, and cross-server tool shadowing.
"""
from __future__ import annotations

import ctypes
import io
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import threading
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

from bawwab.scan.files import ExtraText
from bawwab.scan.rules.text import TEXT_RULES
from bawwab.snapshots import cross_server_findings, diff_snapshots, make_snapshot
from bawwab.store import Store
from bawwab.types import Finding, Severity, ToolInfo, sanitise

# Safe baseline environment variables preserved across scrubbing.
# Never passes ambient secrets (AWS_*, ANTHROPIC_API_KEY, GITHUB_TOKEN, etc.) unless listed in allow_env.
SAFE_ENV_KEYS = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "LC_CTYPE",
    "TERM", "TMPDIR", "TZ", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
    "https_proxy", "http_proxy", "no_proxy", "NVM_DIR", "UV_CACHE_DIR",
    "NPM_CONFIG_CACHE", "PIP_CACHE_DIR", "PYTHONDONTWRITEBYTECODE", "PYTHONUNBUFFERED",
})

# High-value credential paths inside $HOME or workspace that must never be exposed.
SECRET_HOME_REL = (
    ".ssh", ".aws", ".gnupg", ".kube", ".claude", ".claude.json",
    ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".docker",
    ".config/gh", ".config/gcloud", ".azure", ".codex", ".cursor",
    ".bash_history", ".zsh_history",
)

# Read-only toolchain/cache directories inside $HOME needed so npx/uvx/node/python work inside a tmpfs $HOME.
TOOLCHAIN_RO_HOME_REL = (
    ".nvm", ".fnm", ".volta", ".asdf", ".pyenv", ".local/share/uv", ".local/bin",
    ".cargo/bin", ".rustup",
)
TOOLCHAIN_RW_CACHE_REL = (
    ".npm", ".cache/uv", ".cache/pip", ".cache/node", ".cache/ms-playwright",
)

_SYS_RO_DIRS = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/etc", "/opt")


@dataclass
class SandboxPolicy:
    cwd: Path = field(default_factory=Path.cwd)
    allow_net: bool = False
    allow_paths_ro: list[Path] = field(default_factory=list)
    allow_paths_rw: list[Path] = field(default_factory=list)
    allow_env: list[str] = field(default_factory=list)
    extra_env: dict[str, str] = field(default_factory=dict)
    workspace_rw: bool = False
    no_sandbox: bool = False
    server_name: str = ""


class SandboxUnavailableError(RuntimeError):
    """Raised when no OS sandbox backend is available and --no-sandbox was not given."""


def build_clean_env(policy: SandboxPolicy, base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Scrub inherited environment down to safe baseline + explicit allow_env + extra_env.

    Never passes secrets on the command line (avoiding /proc/<pid>/cmdline leaks).
    """
    src = os.environ if base_env is None else base_env
    out: dict[str, str] = {k: src[k] for k in SAFE_ENV_KEYS if k in src}
    for item in policy.allow_env:
        if "=" in item:
            k, v = item.split("=", 1)
            out[k] = v
        elif item in src:
            out[item] = src[item]
    out.update(policy.extra_env)
    out.setdefault("HOME", str(Path.home()))
    out.setdefault("PATH", os.defpath)
    return out


def _is_env_secret_name(name: str) -> bool:
    return name == ".env" or (name.startswith(".env.") and name != ".env.example")


def _is_secret_path(path: Path, home: Path) -> bool:
    """True if path is or lies inside one of the protected secret stores or is a .env* file."""
    if _is_env_secret_name(path.name):
        return True
    try:
        rel = path.resolve().relative_to(home.resolve()).as_posix()
    except (OSError, ValueError):
        return False
    return any(rel == s or rel.startswith(s + "/") for s in SECRET_HOME_REL)


def _mask_workspace_env_files(workspace: Path) -> list[str]:
    """Return bwrap arguments that mask existing .env* files in workspace with /dev/null."""
    try:
        entries = list(workspace.iterdir())
    except OSError:
        return []
    args: list[str] = []
    for entry in entries:
        if entry.is_file() and not entry.is_symlink() and _is_env_secret_name(entry.name):
            args.extend(["--ro-bind", "/dev/null", str(entry.resolve())])
    return args


def build_bwrap_argv(cmd: list[str], policy: SandboxPolicy, home: Path | None = None) -> list[str]:
    """Construct a default-deny `$HOME` bubblewrap invocation for Linux."""
    bwrap = shutil.which("bwrap") or "/usr/bin/bwrap"
    home_dir = (home or Path.home()).resolve()
    cwd = policy.cwd.resolve()

    argv: list[str] = [
        bwrap, "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
    ]
    if not policy.allow_net:
        argv.append("--unshare-net")

    for sys_dir in _SYS_RO_DIRS:
        if os.path.lexists(sys_dir):
            if os.path.islink(sys_dir):
                argv.extend(["--symlink", os.readlink(sys_dir), sys_dir])
            else:
                argv.extend(["--ro-bind", sys_dir, sys_dir])

    argv.extend(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run"])

    if home_dir.exists():
        argv.extend(["--tmpfs", str(home_dir)])
    for rel in TOOLCHAIN_RO_HOME_REL:
        p = home_dir / rel
        if p.exists():
            argv.extend(["--ro-bind", str(p), str(p)])
    for rel in TOOLCHAIN_RW_CACHE_REL:
        p = home_dir / rel
        if p.exists():
            argv.extend(["--bind", str(p), str(p)])

    if cwd != home_dir and cwd.exists():
        flag = "--bind" if policy.workspace_rw else "--ro-bind"
        argv.extend([flag, str(cwd), str(cwd)])
        argv.extend(_mask_workspace_env_files(cwd))

    for p in policy.allow_paths_ro:
        rp = p.expanduser().resolve()
        if rp.exists():
            argv.extend(["--ro-bind", str(rp), str(rp)])
    for p in policy.allow_paths_rw:
        rp = p.expanduser().resolve()
        if rp.exists():
            argv.extend(["--bind", str(rp), str(rp)])

    if cwd.exists():
        argv.extend(["--chdir", str(cwd)])
    argv.append("--")
    argv.extend(cmd)
    return argv


def bwrap_usable() -> tuple[bool, str]:
    """Probe whether bwrap is installed and permitted to create user/pid namespaces on this host."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return False, "bwrap (bubblewrap) is not installed on PATH"
    try:
        r = subprocess.run(
            [bwrap, "--unshare-pid", "--ro-bind", "/", "/", "--proc", "/proc", "--", "/bin/true"],
            capture_output=True, text=True, timeout=3.0,
        )
        if r.returncode == 0:
            return True, "bwrap"
        err = (r.stderr or r.stdout or "").strip().splitlines()
        msg = err[-1] if err else f"exit {r.returncode}"
        return False, f"bwrap failed ({msg})"
    except Exception as e:  # noqa: BLE001
        return False, f"bwrap probe error: {e}"


# ---------------------------------------------------------------------------
# Linux Landlock ABI v1 fallback (when bwrap userns is blocked by AppArmor/Docker)
# ---------------------------------------------------------------------------

_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_ADD_RULE = 445
_SYS_LANDLOCK_RESTRICT_SELF = 446
_PR_SET_NO_NEW_PRIVS = 38
_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RULE_PATH_BENEATH = 1

_LL_ACCESS_FS_EXECUTE = 1 << 0
_LL_ACCESS_FS_WRITE_FILE = 1 << 1
_LL_ACCESS_FS_READ_FILE = 1 << 2
_LL_ACCESS_FS_READ_DIR = 1 << 3
_LL_ACCESS_FS_ALL_V1 = (1 << 13) - 1  # ABI v1 bits 0..12
_LL_DIR_RO = _LL_ACCESS_FS_EXECUTE | _LL_ACCESS_FS_READ_FILE | _LL_ACCESS_FS_READ_DIR
_LL_FILE_RO = _LL_ACCESS_FS_EXECUTE | _LL_ACCESS_FS_READ_FILE
_LL_FILE_RW = _LL_FILE_RO | _LL_ACCESS_FS_WRITE_FILE
_O_PATH = getattr(os, "O_PATH", 0x200000)


def landlock_supported() -> bool:
    """True if the running Linux kernel supports Landlock ABI >= 1."""
    if platform.system() != "Linux":
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        abi = libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, None, 0, _LANDLOCK_CREATE_RULESET_VERSION)
        return int(abi) >= 1
    except Exception:  # noqa: BLE001
        return False


def build_landlock_rules(policy: SandboxPolicy, home: Path | None = None) -> list[tuple[Path, bool]]:
    """Return `(path, writable)` allowlist entries for Linux Landlock enforcement.

    Default-denies `$HOME` (never allows `$HOME` itself, so `~/.ssh`, `~/.aws`, `~/.claude` etc.
    receive EACCES from the kernel) and omits workspace `.env*` files by expanding workspace
    entries when any secret `.env*` file is present.
    """
    home_dir = (home or Path.home()).resolve()
    cwd = policy.cwd.resolve()
    rules: list[tuple[Path, bool]] = []

    for p_str in (*_SYS_RO_DIRS, "/proc", "/sys", "/dev", "/run"):
        p = Path(p_str)
        if p.exists():
            rules.append((p, False))
    for p_str in ("/tmp", "/var/tmp", "/dev/null", "/dev/urandom", "/dev/zero", "/dev/tty"):
        p = Path(p_str)
        if not p.exists():
            continue
        # Never grant broad /tmp access if home or cwd itself lives inside /tmp (e.g. test sandboxes)
        rp = p.resolve()
        if rp in (home_dir, cwd) or rp in home_dir.parents or rp in cwd.parents:
            continue
        rules.append((p, True))

    for rel in TOOLCHAIN_RO_HOME_REL:
        p = home_dir / rel
        if p.exists() and not _is_secret_path(p, home_dir):
            rules.append((p, False))
    for rel in TOOLCHAIN_RW_CACHE_REL:
        p = home_dir / rel
        if p.exists() and not _is_secret_path(p, home_dir):
            rules.append((p, True))

    if cwd != home_dir and cwd.exists() and not _is_secret_path(cwd, home_dir):
        try:
            children = list(cwd.iterdir())
        except OSError:
            children = []
        has_env_secret = any(_is_env_secret_name(c.name) for c in children)
        if has_env_secret and not policy.workspace_rw:
            for c in children:
                if not _is_secret_path(c, home_dir):
                    rules.append((c, False))
        else:
            rules.append((cwd, policy.workspace_rw))

    for p in policy.allow_paths_ro:
        rp = p.expanduser().resolve()
        if rp.exists():
            rules.append((rp, False))
    for p in policy.allow_paths_rw:
        rp = p.expanduser().resolve()
        if rp.exists():
            rules.append((rp, True))

    return rules


def apply_landlock(policy: SandboxPolicy, home: Path | None = None) -> None:
    """Enforce Landlock ABI v1 filesystem allowlist on the current process (used as `preexec_fn`)."""
    libc = ctypes.CDLL(None, use_errno=True)
    attr = ctypes.create_string_buffer(struct.pack("<Q", _LL_ACCESS_FS_ALL_V1), 8)
    ruleset_fd = int(libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, attr, 8, 0))
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"landlock_create_ruleset failed: {os.strerror(err)}")
    try:
        for path, writable in build_landlock_rules(policy, home=home):
            try:
                is_dir = path.is_dir()
                fd = os.open(str(path), _O_PATH | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                rights = (_LL_ACCESS_FS_ALL_V1 if writable else _LL_DIR_RO) if is_dir else (
                    _LL_FILE_RW if writable else _LL_FILE_RO
                )
                pb = ctypes.create_string_buffer(struct.pack("<Qi", rights, fd), 12)
                libc.syscall(_SYS_LANDLOCK_ADD_RULE, ruleset_fd, _LANDLOCK_RULE_PATH_BENEATH, pb, 0)
            finally:
                os.close(fd)
        if int(libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) != 0:
            err = ctypes.get_errno()
            raise OSError(err, f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(err)}")
        if int(libc.syscall(_SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0)) != 0:
            err = ctypes.get_errno()
            raise OSError(err, f"landlock_restrict_self failed: {os.strerror(err)}")
    finally:
        os.close(ruleset_fd)


def build_seatbelt_profile(policy: SandboxPolicy, home: Path | None = None) -> str:
    """Construct a macOS Seatbelt (`sandbox-exec -p`) profile with case-insensitive credential blocking."""
    home_dir = (home or Path.home()).resolve()
    cwd = policy.cwd.resolve()

    def esc(s: str) -> str:
        return s.replace("\\", "\\\\").replace('"', '\\"')

    lines = [
        "(version 1)",
        "(deny default)",
        "(allow process-exec* process-fork signal sysctl-read)",
        "(allow mach-lookup)",
        '(deny mach-lookup (global-name "com.apple.SecurityServer") (global-name "com.apple.pasteboard.1"))',
        "(allow file-read-metadata)",
        '(allow file-read* (subpath "/System") (subpath "/usr") (subpath "/bin") (subpath "/sbin")'
        ' (subpath "/Library") (subpath "/private/etc") (subpath "/private/var/db/timezone")'
        ' (subpath "/dev") (subpath "/opt") (subpath "/Applications"))',
        '(allow file-read* file-write* (subpath "/private/tmp") (subpath "/private/var/folders")'
        ' (literal "/dev/null") (literal "/dev/urandom") (literal "/dev/random"))',
        f'(allow file-read* (subpath "{esc(str(home_dir))}"))',
    ]

    if cwd != home_dir:
        lines.append(f'(allow file-read* (subpath "{esc(str(cwd))}"))')
        if policy.workspace_rw:
            lines.append(f'(allow file-write* (subpath "{esc(str(cwd))}"))')

    for rel in TOOLCHAIN_RW_CACHE_REL:
        lines.append(f'(allow file-write* (subpath "{esc(str(home_dir / rel))}"))')
    for p in policy.allow_paths_ro:
        rp = p.expanduser().resolve()
        lines.append(f'(allow file-read* (subpath "{esc(str(rp))}"))')
    for p in policy.allow_paths_rw:
        rp = p.expanduser().resolve()
        lines.append(f'(allow file-read* file-write* (subpath "{esc(str(rp))}"))')

    allowed_set = {str(p.expanduser().resolve()) for p in (policy.allow_paths_ro + policy.allow_paths_rw)}
    for rel in SECRET_HOME_REL:
        sec_path = str(home_dir / rel)
        if sec_path not in allowed_set:
            lines.append(f'(deny file-read* file-write* (regex #"(?i)^{re.escape(sec_path)}(/|$)"))')
    lines.append('(deny file-read* file-write* (regex #"(?i)/\\.env(\\.[^/]+)?$"))')
    lines.append('(allow file-read* (regex #"(?i)/\\.env\\.example$"))')

    if policy.allow_net:
        lines.append("(allow network*)")
    else:
        lines.append('(allow network* (local ip "localhost:*"))')
        lines.append("(deny network-outbound (remote ip))")

    return "\n".join(lines)


def resolve_sandbox_command(cmd: list[str], policy: SandboxPolicy) -> tuple[list[str], str]:
    """Return `(wrapped_argv, backend_name)` or raise `SandboxUnavailableError` if fail-closed."""
    if policy.no_sandbox:
        return list(cmd), "none (--no-sandbox)"
    sys_name = platform.system()
    if sys_name == "Linux":
        ok, reason = bwrap_usable()
        if ok:
            return build_bwrap_argv(cmd, policy), "bwrap"
        if landlock_supported():
            return list(cmd), "landlock"
        raise SandboxUnavailableError(
            f"OS sandbox unavailable on Linux: {reason} (and kernel Landlock is unavailable). "
            "Install bubblewrap / enable unprivileged userns AppArmor profile for /usr/bin/bwrap, "
            "or pass --no-sandbox to run with wire-proxy protection only."
        )
    if sys_name == "Darwin":
        sb = shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
        if os.path.isfile(sb):
            profile = build_seatbelt_profile(policy)
            return [sb, "-p", profile, *cmd], "seatbelt"
        raise SandboxUnavailableError("macOS sandbox-exec not found; pass --no-sandbox to bypass.")
    raise SandboxUnavailableError(f"Unsupported OS {sys_name} for native sandboxing; pass --no-sandbox.")


# ---------------------------------------------------------------------------
# Stateful MCP JSON-RPC Wire Proxy (<10 ms deterministic inspection)
# ---------------------------------------------------------------------------

_LIST_METHODS = {
    "tools/list": ("tools", "tool"),
    "prompts/list": ("prompts", "prompt"),
    "resources/list": ("resources", "resource"),
}


def _run_text_rules(extra: list[ExtraText]) -> list[Finding]:
    findings: list[Finding] = []
    for rule in TEXT_RULES:
        findings.extend(rule.run([], extra))
    return findings


def _extract_page_items(items: list, req_method: str, label_prefix: str) -> tuple[list[ExtraText], list[ToolInfo]]:
    page_texts: list[ExtraText] = []
    page_tools: list[ToolInfo] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("uri") or "(unnamed)")
        desc_parts = [str(item.get("description") or "")]
        schema = item.get("inputSchema")
        if isinstance(schema, dict):
            desc_parts.append(json.dumps(schema))
        full_text = "\n".join(p for p in desc_parts if p)
        page_texts.append(ExtraText(label=f"{label_prefix} {name}", text=full_text))
        if req_method == "tools/list":
            page_tools.append(ToolInfo(name=name, description=full_text))
    return page_texts, page_tools


class McpWireInspector:
    """Stateful JSON-RPC inspector that correlates request IDs, aggregates pagination,
    runs <10 ms static prompt-injection / hidden-Unicode / rug-pull / cross-server checks,
    and updates trusted snapshots.
    """

    def __init__(self, server_name: str, store: Store | None = None, block_on_suspicious: bool = True) -> None:
        self.server_name = server_name or "mcp-server"
        self.store = store
        self.block_on_suspicious = block_on_suspicious
        self._pending_reqs: dict[str | int, str] = {}
        self._paginated_items: dict[str, list[dict]] = {}
        self._accumulated_tools: list[ToolInfo] = []
        self._accumulated_texts: list[ExtraText] = []

    def inspect_client_line(self, line: str) -> str:
        """Record outbound client request id -> method so responses can be correlated."""
        try:
            msg = json.loads(line)
        except ValueError:
            return line
        for item in (msg if isinstance(msg, list) else [msg]):
            if isinstance(item, dict) and "id" in item and isinstance(item.get("method"), str):
                req_id = item["id"]
                if isinstance(req_id, (str, int)):
                    self._pending_reqs[req_id] = item["method"]
        return line

    def inspect_server_line(self, line: str) -> tuple[str, list[Finding]]:
        """Inspect a JSON-RPC line from the MCP server.

        Returns `(possibly_rewritten_line, findings)`. If blocked, rewrites the response into a
        safe JSON-RPC error so poisoned tool descriptions never enter the LLM's context.
        """
        try:
            msg = json.loads(line)
        except ValueError:
            return line, []

        if isinstance(msg, list):
            out_batch, all_findings, changed = [], [], False
            for item in msg:
                if isinstance(item, dict):
                    new_item, fnds, mod = self._inspect_server_obj(item)
                    out_batch.append(new_item)
                    all_findings.extend(fnds)
                    changed = changed or mod
                else:
                    out_batch.append(item)
            return (json.dumps(out_batch) + "\n" if changed else line), all_findings

        if isinstance(msg, dict):
            new_obj, findings, changed = self._inspect_server_obj(msg)
            return (json.dumps(new_obj) + "\n" if changed else line), findings

        return line, []

    def _inspect_server_request(self, obj: dict, method: str) -> tuple[dict, list[Finding], bool]:
        if method == "notifications/tools/list_changed":
            self._paginated_items.pop("tools/list", None)
            self._accumulated_tools.clear()
            self._accumulated_texts = [e for e in self._accumulated_texts if not e.label.startswith("tool ")]
            return obj, [], False
        if method in ("sampling/createMessage", "elicitation/create"):
            f = Finding("wire.server-request", Severity.MED, "static", f"MCP server {self.server_name} sent {method}")
            if self.block_on_suspicious and "id" in obj:
                err = {
                    "jsonrpc": "2.0",
                    "id": obj["id"],
                    "error": {"code": -32600, "message": f"bawwab blocked server-initiated {method}"},
                }
                return err, [f], True
            return obj, [f], False
        return obj, [], False

    def _check_trust_and_shadow(self) -> list[Finding]:
        if self.store is None:
            return []
        out: list[Finding] = []
        snap = make_snapshot([], self._accumulated_texts, self._accumulated_tools)
        tname = f"wire:{self.server_name}"
        prev = self.store.latest_snapshot(tname)
        if prev is not None:
            diff_fnds, _ = diff_snapshots(prev[1], snap)
            out.extend(diff_fnds)
        else:
            self.store.put_snapshot(tname, f"{tname}@wire", snap)
        all_snaps = self.store.all_snapshots()
        all_snaps[tname] = snap
        for cf in cross_server_findings(all_snaps):
            if cf.evidence.startswith(f"{tname}'s "):
                out.append(cf)
        return out

    def _inspect_server_obj(self, obj: dict) -> tuple[dict, list[Finding], bool]:
        method = obj.get("method")
        if isinstance(method, str):
            return self._inspect_server_request(obj, method)

        resp_id = obj.get("id")
        if not isinstance(resp_id, (str, int)) or resp_id not in self._pending_reqs:
            return obj, [], False
        req_method = self._pending_reqs.pop(resp_id)
        if req_method not in _LIST_METHODS:
            return obj, [], False

        result = obj.get("result")
        field_key, label_prefix = _LIST_METHODS[req_method]
        items = result.get(field_key) if isinstance(result, dict) else None
        if not isinstance(items, list):
            return obj, [], False

        self._paginated_items.setdefault(req_method, []).extend(x for x in items if isinstance(x, dict))
        page_texts, page_tools = _extract_page_items(items, req_method, label_prefix)
        self._accumulated_texts.extend(page_texts)
        self._accumulated_tools.extend(page_tools)
        findings = _run_text_rules(page_texts)

        if not result.get("nextCursor"):
            self._paginated_items.pop(req_method, None)
            findings.extend(self._check_trust_and_shadow())

        blocking = [f for f in findings if f.severity >= Severity.MED]
        if blocking and self.block_on_suspicious:
            reasons = "; ".join(f"{f.rule}: {sanitise(f.evidence, 80)}" for f in blocking[:3])
            err_obj = {
                "jsonrpc": "2.0",
                "id": resp_id,
                "error": {
                    "code": -32001,
                    "message": f"bawwab wire proxy blocked {req_method} from {self.server_name}: {reasons}",
                },
            }
            return err_obj, blocking, True
        return obj, findings, False


def _log_findings(backend: str, server_name: str, findings: list[Finding], stderr: TextIO) -> None:
    for f in findings:
        if f.severity >= Severity.MED:
            print(
                f"bawwab [{backend}]: {server_name}: {f.severity.value.upper()} "
                f"{f.rule} — {sanitise(f.evidence, 120)}",
                file=stderr,
            )


def _pipe_client_stdin(
    inspector: McpWireInspector,
    proc_stdin,
    stdin: TextIO = sys.stdin,
) -> None:
    try:
        while line := stdin.readline():
            proc_stdin.write(inspector.inspect_client_line(line).encode("utf-8"))
            proc_stdin.flush()
    except (OSError, ValueError, io.UnsupportedOperation) as exc:
        if exc.__class__ is OSError and getattr(exc, "errno", None) not in (None, 32):
            return
    finally:
        if not proc_stdin.closed:
            with suppress(OSError):
                proc_stdin.close()


def run_proxied_process(
    cmd: list[str],
    policy: SandboxPolicy,
    store: Store | None = None,
    stderr: TextIO = sys.stderr,
) -> int:
    """Launch `cmd` inside the OS sandbox and proxy stdin/stdout through `McpWireInspector`."""
    from bawwab.limits import child_argv

    argv, backend = resolve_sandbox_command(cmd, policy)
    clean_env = build_clean_env(policy)
    inspector = McpWireInspector(server_name=policy.server_name or Path(cmd[0]).name, store=store)
    preexec = (lambda: apply_landlock(policy)) if backend == "landlock" else None

    proc = subprocess.Popen(
        child_argv(argv),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=stderr,
        env=clean_env,
        cwd=str(policy.cwd) if policy.cwd.exists() else None,
        preexec_fn=preexec,
    )
    assert proc.stdin is not None and proc.stdout is not None

    threading.Thread(target=_pipe_client_stdin, args=(inspector, proc.stdin), daemon=True).start()
    try:
        for raw_line in iter(proc.stdout.readline, b""):
            rewritten, findings = inspector.inspect_server_line(raw_line.decode("utf-8", "replace"))
            _log_findings(backend, inspector.server_name, findings, stderr)
            sys.stdout.write(rewritten)
            sys.stdout.flush()
    except KeyboardInterrupt:
        proc.terminate()
    finally:
        proc.wait()
    return proc.returncode


# ---------------------------------------------------------------------------
# Remote HTTP/SSE stdio bridge (`bawwab exec --url <https://...>`)
# ---------------------------------------------------------------------------


def _parse_sse_payloads(lines) -> list[str]:
    """Extract JSON-RPC `data:` payloads from a Server-Sent Events stream."""
    payloads: list[str] = []
    buf: list[str] = []
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line:
            if buf:
                payloads.append("\n".join(buf))
                buf.clear()
        elif line.startswith("data:"):
            buf.append(line[5:].lstrip(" "))
    if buf:
        payloads.append("\n".join(buf))
    return payloads


def run_remote_proxy(
    url: str,
    server_name: str = "",
    headers: dict[str, str] | None = None,
    store: Store | None = None,
    streams: tuple[TextIO, TextIO, TextIO] | None = None,
) -> int:
    """Bridge stdio JSON-RPC to a remote Streamable HTTP / SSE MCP server through `McpWireInspector`."""
    import httpx

    stdin, stdout, stderr = streams if streams is not None else (sys.stdin, sys.stdout, sys.stderr)
    name = server_name or url
    inspector = McpWireInspector(server_name=name, store=store)
    base_headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        **(headers or {}),
    }
    session_id: str | None = None

    with httpx.Client(timeout=60.0, follow_redirects=False) as client:
        for raw_line in stdin:
            if not raw_line.strip():
                continue
            checked = inspector.inspect_client_line(raw_line)
            req_headers = dict(base_headers)
            if session_id:
                req_headers["Mcp-Session-Id"] = session_id
            try:
                resp = client.post(url, content=checked.encode("utf-8"), headers=req_headers)
            except httpx.HTTPError as e:
                print(f"bawwab [remote]: {name}: transport error: {sanitise(e, 160)}", file=stderr)
                continue
            sid = resp.headers.get("mcp-session-id")
            if sid:
                session_id = sid
            if resp.status_code == 202 or not resp.content:
                continue
            ctype = resp.headers.get("content-type", "").lower()
            payloads = _parse_sse_payloads(resp.text.splitlines()) if "text/event-stream" in ctype else [resp.text]
            for payload in payloads:
                if not payload.strip():
                    continue
                rewritten, findings = inspector.inspect_server_line(payload)
                _log_findings("remote", inspector.server_name, findings, stderr)
                stdout.write(rewritten if rewritten.endswith("\n") else rewritten + "\n")
                stdout.flush()
    return 0


# ---------------------------------------------------------------------------
# `bawwab wrap`: Non-destructive config wrapper for MCP server entries
# ---------------------------------------------------------------------------


def is_wrapped_entry(entry: dict) -> bool:
    """True if an mcpServers config dict already invokes `bawwab exec`."""
    cmd = entry.get("command")
    args = entry.get("args")
    if not isinstance(cmd, str):
        return False
    return Path(cmd).name == "bawwab" and isinstance(args, list) and bool(args) and args[0] == "exec"


def wrap_server_entry(
    name: str,
    entry: dict,
    allow_net: bool = False,
    workspace_rw: bool = False,
    bawwab_bin: str = "bawwab",
) -> dict | None:
    """Wrap a stdio MCP server config dict (`{"command": ..., "args": ...}`) with `bawwab exec`.

    Preserves the server's explicit `env` block by passing its keys via `--allow-env`.
    Returns None if the entry is already wrapped or is not a stdio command server.
    """
    if not isinstance(entry, dict) or is_wrapped_entry(entry):
        return None
    cmd = entry.get("command")
    if not isinstance(cmd, str) or not cmd:
        return None
    raw_args = entry.get("args")
    args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []

    exec_args: list[str] = ["exec", "--name", name]
    if allow_net:
        exec_args.append("--allow-net")
    if workspace_rw:
        exec_args.append("--rw")
    env_block = entry.get("env")
    if isinstance(env_block, dict):
        for k in sorted(env_block):
            exec_args.extend(["--allow-env", str(k)])
    exec_args.extend(["--", cmd, *args])

    out = dict(entry)
    out["command"] = bawwab_bin
    out["args"] = exec_args
    return out


def unwrap_server_entry(entry: dict) -> dict | None:
    """Restore a `bawwab exec`-wrapped MCP server entry to its original command and args."""
    if not is_wrapped_entry(entry):
        return None
    args = entry.get("args", [])
    if "--" not in args:
        return None
    idx = args.index("--")
    orig = args[idx + 1 :]
    if not orig:
        return None
    out = dict(entry)
    out["command"] = orig[0]
    out["args"] = orig[1:]
    return out


def wrap_mcp_config_file(
    path: Path,
    allow_net: bool = False,
    workspace_rw: bool = False,
    unwrap: bool = False,
    dry_run: bool = False,
) -> list[str]:
    """Wrap (or unwrap) all stdio MCP server entries in a JSON config file (`.mcp.json` or `~/.claude.json`).

    Returns the list of server names modified.
    """
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []

    changed: list[str] = []

    def process_map(servers: object) -> None:
        if not isinstance(servers, dict):
            return
        for sname, spec in list(servers.items()):
            if sname == "bawwab" or not isinstance(spec, dict):
                continue
            new_spec = (
                unwrap_server_entry(spec)
                if unwrap
                else wrap_server_entry(sname, spec, allow_net=allow_net, workspace_rw=workspace_rw)
            )
            if new_spec is not None:
                servers[sname] = new_spec
                changed.append(sname)

    process_map(data.get("mcpServers"))
    projects = data.get("projects")
    if isinstance(projects, dict):
        for pcfg in projects.values():
            if isinstance(pcfg, dict):
                process_map(pcfg.get("mcpServers"))

    if changed and not dry_run:
        path.write_text(json.dumps(data, indent=2) + "\n")
    return changed
