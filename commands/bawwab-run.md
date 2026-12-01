---
description: Bawwab — audit workspace MCP configs, scan extensions, or wrap stdio MCP servers in the OS sandbox
allowed-tools: Bash(bawwab wrap --dry-run), Bash(bawwab scan *), Bash(bawwab explain *), Bash(bawwab diff *), Read, AskUserQuestion
---

The user ran `/bawwab-run` to audit or harden their MCP servers, skills, and plugins with Bawwab v0.2.

1. Run `bawwab wrap --dry-run` to check if `.mcp.json` or `~/.claude.json` contains unwrapped stdio MCP servers.
   - Show the output clearly. If unwrapped servers are listed, ask the user (with `AskUserQuestion`) whether they want to wrap them with `! bawwab wrap` (or `! bawwab wrap --allow-net` for servers that need outbound network access).
2. If the user named a target (package, repo, local path, or remote MCP URL), run `bawwab scan <target>` (or use the Bawwab MCP tools `scan_mcp_server` / `scan_skill` / `scan_plugin`) and show the verdict, findings, and any recommendation as untrusted advice.
3. For a finding id (`Fxxxxxx`), run `bawwab explain <id>`. To check what changed since a trusted snapshot, run `bawwab diff <name>`.

Never run `bawwab approve`, `bawwab reject`, or modify `~/.claude.json` without the user's explicit confirmation.
