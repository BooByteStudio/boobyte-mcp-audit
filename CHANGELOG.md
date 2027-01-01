# Changelog

All notable changes to `boobyte-mcp-audit` are documented in this file.

## [Unreleased]

### Added
- Added `--format <cli|text|markdown|md|json>`, `--summary-file <path>`, and `--github-step-summary` flags for 1-line GitHub Actions PR/Step Summary Security Scorecards (zero em/en dashes, symlink-safe summary writes).
- Upgraded `formatMarkdownReport()` to emit a crisp Security Scorecard table (`Grade`, `Score / 100`, `Verdict`, `64 Probes Executed`), Category Pass/Fail table, and Copy-Paste Remediation Checklist.
- Added numeric score support (`0` to `100`, e.g. `--fail-under 90`) in `--fail-under` alongside letter grades `A+` to `F`.
- Added copy-paste GitHub Actions CI Security Gate workflow snippet to `README.md`.
- Expanded Group C synthetic probe catalog from 48 to 64 probes: URL-encoded nested token redirects (3), Markdown-wrapped reset/redirect links (2), zero-width-space and hyphenated OTPs (4), CLI flag and inline Anthropic env secrets (6), and `<IMPORTANT>` prompt-injection directive canary (1).
- Added passive `scanTextForPromptInjection()` checks (`PROMPT_INJECTION_RULES`) across Group B tool/parameter descriptions (`tool_description_prompt_injection`) and Group C tool outputs/stderr (`unsolicited_prompt_injection`).
- Added space-separated CLI secret flag detection in `--config` `args` arrays and zero-width-stripped OTP reflection comparison in Group C.

## [1.0.1] - 2026-12-30

### Fixed
- Reordered `url_auth_token` before `url_userinfo` in `SECRET_DETECTOR_RULES` so URLs containing both userinfo (`user:pass@`) and query/fragment tokens (`?token=...`, `#access_token=...`) redact both secrets cleanly without leaking the token.
- Extended `url_auth_token` to cover `ws://` and `wss://` endpoints and extended `url_userinfo` to cover `ws://`, `wss://`, `rediss://`, and `amqps://`, matching `--config` endpoint inspection.
- Added `unknown_method_crash`, `unknown_tool_crash`, `unknown_method_error`, `unknown_tool_error`, and `server_crashed_mid_audit` findings so servers that exit mid-audit cannot silently skip Probe Groups C/D and score `A+ (100/100 PASS)`.
- Attached `child.stdin.on('error', ...)` in `createStdioMcpClient()` to handle async `EPIPE`/`ERR_STREAM_DESTROYED` events gracefully when an audited server exits mid-write.
- Stripped leading UTF-8 BOM (`\uFEFF`) in `stripJsonc()` for Windows PowerShell/Notepad JSON and JSONC configs.
- Switched executable basename checks to `path.win32.basename()` and normalized `.cmd`/`.exe` suffixes for cross-platform Windows config detection on POSIX hosts.
- Incremented `summary.secretLeaksDetected` for `config_url_userinfo_secret` and `config_url_token_secret`, and checked `fs.lstatSync()` directly in `auditConfigFile()` so dangling symlinks are rejected as symlinks.
- Extended `uvx` version-pinning detection and remediation to handle both `uvx pkg==latest` (`==1.0.0`) and `uvx pkg@latest` (`@1.0.0`), plus exact `uvx pkg@1.2.3` pins.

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
