# Changelog

All notable changes to `boobyte-mcp-audit` are documented in this file.

## [1.0.0] - 2026-12-30

### Added
- Standalone zero-dependency ESM CLI (`boobyte-mcp-audit`) requiring Node.js `>=22.13.0`.
- `--cmd` isolated temporary sandbox harness executing Probe Groups A, B, C, and D:
  - **Group A:** JSON-RPC 2.0 protocol strictness (`-32700`, `-32600`, `-32601`, `-32602`), startup & runtime stdout purity monitoring (NDJSON + `Content-Length`), notification silence, and strict type validation (boolean-to-int coercion checks).
  - **Group B:** Tool safety annotation (`readOnlyHint`, `destructiveHint`) & schema strictness audit, deceptive annotation detection, and dangerous shell/exec tool inventory.
  - **Group C:** Passive unsolicited output/stderr leak scan plus 44-probe dynamically assembled synthetic secret, OTP/2FA, JWT, PEM key, and URL-token reflection audit.
  - **Group D:** Isolated path-safety suite testing traversal, Windows NTFS Alternate Data Streams (`:Zone.Identifier`, `:$DATA`), UNC paths (`\\`, `//`), Win32/NT prefixes, reserved DOS device names (`CON`, `NUL`, `COM1`), null bytes, trailing dots, and symlink/junction escapes.
- `--config` strictly read-only auditor supporting `mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, and `opencode.json` (JSON + JSONC) with automatic secret redaction, non-loopback endpoint checks, unpinned runner checks, and overly broad filesystem root checks.
- Objective `A+` to `F` scoring engine, crisp CLI summary table, `--json` output, and `--markdown` report with `boobyte.com/mcp-audit` badge generator.
- Full `node --test` suite including reference hardened (`A+` PASS) and synthetic leaky (`F` FAIL) stdio MCP server fixtures plus repository hygiene checks.
