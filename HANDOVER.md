# Bawwab v0.2 Handover (`feat/v0.2-sandbox-pivot`)

- **Branch:** `feat/v0.2-sandbox-pivot` (branched from `main` @ `546e2f3b1`)
- **Ripwire stamp:** `at="546e2f3b1+dirty"`
- **Diff summary:** `81 files changed, +275 insertions, -22,952 deletions`
- **Test suite:** `2,069 tests collected`, core & runtime suites passing (`uv run pytest tests/test_runtime.py tests/test_report.py tests/test_trust.py tests/test_mcp_server.py tests/test_cli.py`)

---

## 1. Architectural Pivot Summary (Why & What)

### Why We Pivoted
Using `ripwire` (`--report`, `--hotspots`, `--quality-panel`, `--clones`) and a Principal Security Architect review, we identified that **~11,401 runtime LOC (40.5% of the codebase)** was trying to enforce a security boundary inside the **same OS UID** as the untrusted agent:
1. **`bawwab/gate/detect.py` (3,323 LOC, `ccx=1,833`, hotspot #1 `score=69,654`):** Simulated Bash quoting, heredocs, brace expansion, Makefiles, git aliases, and script contents to block `bawwab approve` and detect installs—yet had 14/16 replayable same-UID approval bypasses and 7 parked Bash evasion routes (`eval/RESULTS.md` §2–§4).
2. **`bawwab/effects.py` (1,265 LOC, `ccx=406`) & `bawwab/agents/claude_code.py` (916 LOC, `ccx=508`):** Mutated `~/.claude.json` and `settings.json` *after* tool calls ran (too late to stop `postinstall` or `setup.py` credential exfiltration).
3. **`hooks/fingerprint.py` & `bawwab/_fingerprint.py` (636 LOC each):** 20 exact Type-2 duplicated functions (`ripwire --clones` #1 cluster).

### The New 3-Pillar Architecture
1. **Pillar 1 — Zero-Execution Pre-Flight Scanner (`bawwab scan`, `bawwab diff`, `bawwab explain`, `bawwab mcp`):**
   - Kept `bawwab/fetch/*`, `bawwab/scan/*` (static AST/text/envflow/proximity/dropper rules, OSV malware check, typosquat check, LLM Judge & Reviewer), `bawwab/sandbox/*` (`--deep` Docker sandbox), `bawwab/trust.py`, `bawwab/store.py`, `bawwab/mcp_server.py`, `bench/`, and `report/`.
   - **Scanner fixes applied:**
     - Replaced non-deterministic 2.0s wall-clock timer (`time.monotonic()`) in `bawwab/scan/rules/envflow.py` (`_Budget.tick`) with a deterministic `BUDGET_STEPS = 500_000` counter so CPU load no longer flips clean packages to `SUSPICIOUS` (`files.truncated`).
     - Fixed `_child_target` `ENAMETOOLONG` crash in `bawwab/scan/__init__.py` by enforcing `len(part.encode()) <= 255` per path component.
     - Extracted `is_in_use_marker` into `bawwab/scan/files.py`.
2. **Pillar 2 — Rootless OS Sandbox + Stateful MCP Wire Proxy (`bawwab/runtime.py` — `bawwab exec`, `bawwab wrap`):**
   - **`bawwab exec` (`SandboxPolicy`, `build_bwrap_argv`, `build_seatbelt_profile`, `build_clean_env`):**
     - **Linux (`bwrap`):** Default-deny `$HOME` (`--tmpfs $HOME --tmpfs /tmp`), `--unshare-pid --proc /proc` (prevents reading `/proc/<parent_pid>/environ`), `--unshare-ipc`, `--die-with-parent`, `--unshare-net` by default (opt-in `--allow-net`), read-only toolchain mounts (`~/.nvm`, `~/.local/share/uv`, etc.), and `/dev/null` masking of workspace `.env*` files.
     - **macOS (`sandbox-exec`):** Default-deny `(deny default)` Seatbelt profile with case-insensitive `(?i)` regex blocks on all credential stores (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.claude`, `.env*`, etc.) and Mach lookup blocks on `com.apple.SecurityServer` (Keychain) and `com.apple.pasteboard.1`.
     - **Environment Scrubbing:** Scrubs inherited `os.environ` in Python (`SAFE_ENV_KEYS` + explicit `--allow-env`) and passes `env=` directly to `subprocess.Popen` (never exposing secrets in `/proc/<pid>/cmdline`).
   - **Stateful JSON-RPC Wire Proxy (`McpWireInspector`, `run_proxied_process`):**
     - Tracks outbound client `id -> method` across requests and batches.
     - Aggregates multi-page `nextCursor` responses for `tools/list`, `prompts/list`, and `resources/list`.
     - Resets state on `notifications/tools/list_changed` to catch mid-session dynamic rug-pulls.
     - Blocks unsolicited server-initiated `sampling/createMessage` and `elicitation/create` requests.
     - Runs `<10 ms` deterministic `TEXT_RULES` + `diff_snapshots` + SQLite WAL `cross_server_findings` on the wire.
   - **`bawwab wrap` (`wrap_mcp_config_file`, `wrap_server_entry`, `unwrap_server_entry`):**
     - Idempotently wraps (and `--unwrap`s) stdio MCP server entries in `.mcp.json` and `~/.claude.json` with `bawwab exec`, preserving each server's declared `env` keys via `--allow-env`.
3. **Pillar 3 — Lightweight Guardrail Hook (`hooks/bawwab_hook.py`, ~115 LOC):**
   - `SessionStart` (`session_start`): Checks workspace `.mcp.json` for unwrapped MCP servers and warns the user.
   - `PreToolUse` (`pre_tool_use`): Prompts (`permissionDecision: "ask"`) on direct `claude mcp add` / `claude plugin install` or writes to `.mcp.json` / `settings*.json` (`ccx` reduced from `271` → `37`).

---

## 2. Key Entry Points & Files

| File | Role | Key Symbols |
|---|---|---|
| `bawwab/runtime.py` | Rootless OS sandbox (`bwrap`/`sandbox-exec`), env scrubber, stateful MCP JSON-RPC wire proxy, and config wrapper | `SandboxPolicy`, `build_clean_env`, `build_bwrap_argv`, `build_seatbelt_profile`, `McpWireInspector`, `run_proxied_process`, `wrap_mcp_config_file` |
| `bawwab/cli.py` | CLI entry point (`scan`, `exec`, `wrap`, `diff`, `explain`, `approve`, `reject`, `sandbox`) | `_build`, `_scan`, `_exec`, `_wrap`, `main` |
| `hooks/bawwab_hook.py` | Lightweight `SessionStart` + narrow `PreToolUse` guardrail hook | `session_start`, `pre_tool_use`, `main` |
| `bawwab/scan/__init__.py` | Static + LLM Judge + Docker Sandbox scan orchestrator | `scan_target`, `_analyze`, `_child_target` |
| `tests/test_runtime.py` | Unit & integration tests for OS sandbox policies, wire proxy correlation/pagination/rug-pulls, `bawwab wrap`, and guardrail hook | `test_wire_inspector_*`, `test_bwrap_argv_*`, `test_wrap_and_unwrap_mcp_config` |

---

## 3. Remaining Backlog / Next Steps for Next Session

1. **Break the Remaining Scanner Import Cycle & Single-Pass `ParsedUnit`:**
   - `bawwab/scan/*` still parses Python/JS files multiple times across `code.py` (`ccx=1,469`), `envflow.py` (`ccx=1,592`), `dropper.py` (`ccx=986`), and `reach.py` (`ccx=811`), and has a 22-module import cycle across `scan/*`, `sandbox/*`, `config.py`, `store.py`, `trust.py`, and `report.py`.
2. **False-Positive & Recall Triage on `bawwab/scan/rules/*`:**
   - Use `bench/fp_corpus.json` (807 reviewed false positives across 231 popular packages in `eval/RESULTS.md` §8) and the 53 DataDog malware misses to tighten noisy static rules and add the missing `config-command-write` (`cat ~/.ssh/id_rsa` in `.claude/commands/*.md`) pattern.
3. **Wire Proxy Extensions (`bawwab/runtime.py`):**
   - Add `--url <https://...>` stdio-to-HTTP/SSE bridge to `bawwab exec` so remote HTTP/SSE MCP servers also get live wire-level `tools/list` rug-pull and tool-poisoning protection.
   - Implement active Linux Landlock ruleset enforcement (`landlock_create_ruleset` / `landlock_add_rule` / `landlock_restrict_self`) as an automatic fallback when `bwrap` is blocked by Ubuntu 24.04+ AppArmor unprivileged userns restrictions inside containers.
4. **Update Documentation & Packaging Scripts for v0.2:**
   - Update `README.md`, `SECURITY.md`, `docs/threat-model.md`, and `scripts/build_plugin.py` (plus `tests/test_e2e.py` / `tests/test_plugin_workflow.py` if they reference deleted hook files) to reflect the v0.2 `bawwab scan` + `bawwab exec` / `bawwab wrap` architecture.

---

## 4. Quick Resume Commands

```bash
# 1. Orient & check working tree state with ripwire
ripwire . --situ
ripwire . --notes

# 2. Run the new runtime + core scanner test suite
uv run pytest tests/test_runtime.py tests/test_scan.py tests/test_rules_code.py tests/test_rules_text.py tests/test_trust.py tests/test_mcp_server.py tests/test_cli.py -q

# 3. Check quality delta against baseline
ripwire . --quality-delta --legend=compact
```
