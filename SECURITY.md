# Security Policy

Bawwab is a security tool, so a weakness in Bawwab is a weakness in everyone who relies on it.
Thank you for helping keep the gate shut.

## What counts as a security issue

- **OS sandbox escapes (`bawwab exec`).** A sandboxed MCP server reading protected credentials (`~/.ssh`, `~/.aws`, `~/.claude`, workspace `.env*`, macOS Keychain) or leaking scrubbed environment secrets under `bwrap`, Linux Landlock, or macOS Seatbelt without `--no-sandbox` / `--allow-path` / `--allow-env`.
- **Wire proxy bypasses (`bawwab exec` / `bawwab exec --url`).** A poisoned `tools/list`, `prompts/list`, or `resources/list` response, mid-session `notifications/tools/list_changed` rug-pull, or unsolicited `sampling/createMessage` / `elicitation/create` request reaching the client unblocked.
- **False "clean" on the scanner (`bawwab scan`).** Malicious code that Bawwab scans as *clean*—especially credential exfiltration, obfuscated eval, remote download-and-execute, or prompt-injection payloads.
- **Execution during a scan.** Any way `bawwab scan` (standard mode) executes scanned package code outside `--deep` Docker isolation.
- **Injection through reports.** Scanned text that steers Claude or injects terminal escapes through Bawwab's own CLI or MCP output.

False positives (a legitimate package flagged as suspicious) are bugs, not security issues. Please open a normal issue for those.

## How to report

**Please don't open a public issue for an unfixed bypass.**

Report it privately through GitHub's **[Report a vulnerability](https://github.com/anasAsh/bawwab/security/advisories/new)** button
(Security tab → Advisories). Include:

1. The Bawwab version or commit (`git rev-parse HEAD`).
2. A **minimal, harmless** reproduction. Use canary values such as `BAWWAB-CANARY` and `.invalid` hosts. Never use live malware or real credentials.
3. What you expected Bawwab to do, and what it did.

## What to expect

- An acknowledgement within **7 days**.
- A fix, or a documented limitation, usually within **30 days**, depending on severity.
- Credit in the release notes and the **Bypass Hall of Fame** below, unless you'd rather stay anonymous.

## Architecture & known limitations (v0.2)

Starting in **v0.2**, Bawwab enforces runtime isolation at the **operating-system and wire-protocol boundaries** rather than attempting same-UID Bash parsing inside Claude Code's own shell:

1. **OS process sandbox (`bawwab exec`):**
   - **Linux (`bwrap`, preferred):** Default-deny `$HOME` (`--tmpfs $HOME --tmpfs /tmp`), `--unshare-pid --proc /proc`, `--unshare-ipc`, `--unshare-uts`, `--die-with-parent`, `--unshare-net` by default (opt-in `--allow-net`), `/dev/null` masking of workspace `.env*` files, and Python-side environment scrubbing (never passing secrets on argv).
   - **Linux Landlock fallback:** Automatically engages kernel Landlock ABI v1 filesystem allowlisting (default-denying `$HOME` and workspace `.env*`) when unprivileged user namespaces for `bwrap` are restricted by AppArmor or container policies. Note that Landlock ABI v1 restricts filesystem access only (it does not provide network or PID namespace isolation; enable `bwrap` userns for full network/PID isolation).
   - **macOS (`sandbox-exec` Seatbelt):** Default-deny `(deny default)` profile with case-insensitive `(?i)` regex blocks on credential paths and `.env*` files, Mach lookup blocks on `com.apple.SecurityServer` (Keychain) and `com.apple.pasteboard.1`, and opt-in outbound networking.
2. **Stateful MCP JSON-RPC wire proxy (`bawwab exec` and `bawwab exec --url`):**
   - Correlates client `id -> method`, aggregates `nextCursor` pagination, resets on `notifications/tools/list_changed`, blocks unsolicited `sampling/createMessage` and `elicitation/create`, and runs deterministic `<10 ms` prompt-injection, rug-pull diff, and cross-server shadowing checks on the wire.
3. **Lightweight guardrail hook (`hooks/bawwab_hook.py`):**
   - Explicitly **not** a same-UID security boundary against an adversarial agent running as your OS user. It is a low-friction tripwire that warns at `SessionStart` about unwrapped `.mcp.json` servers and prompts on direct `claude mcp add` / `claude plugin install` or config edits.
4. **Static analysis limits:**
   - Static rules can still be evaded by determined obfuscation; combine `bawwab scan` (and `--deep` Docker sandboxing) with running installed MCP servers inside `bawwab exec` / `bawwab wrap`.

## Bypass Hall of Fame

*Be the first.*
