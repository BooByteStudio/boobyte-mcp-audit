# BooByte MCP Audit

[![CI](https://github.com/BooByteStudio/boobyte-mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/BooByteStudio/boobyte-mcp-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-FF4F17.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-22C55E.svg)](./package.json)
[![MCP Audit](https://img.shields.io/badge/MCP%20Audit-A%2B%20%28100%2F100%29-22C55E.svg)](https://boobyte.com/mcp-audit)

**SSL Labs CLI for Local MCP: neutral, reproducible, zero-dependency security auditor for local stdio MCP servers and client configs.**

Local Model Context Protocol (MCP) servers run with your user privileges and pipe structured output straight into AI agent context windows. A single debug `console.log` breaks stdio framing, a missing redactor leaks live API keys or 2FA/OTP codes into prompts, and an unvalidated file path allows `../`, NTFS Alternate Data Streams (`:Zone.Identifier`), UNC (`\\`), DOS device (`CON`/`NUL`), or symlink escapes.

`boobyte-mcp-audit` audits both live stdio MCP servers (`--cmd`) and MCP client configs (`--config`) locally with **zero runtime dependencies** (`dependencies: {}`), **zero telemetry**, **zero cloud uploads**, and **zero real user files touched**.

---

## 2-Minute Plain-English Video Walkthrough

[![Watch BooByte MCP Audit 2-Minute Plain-English How-To](https://i.ytimg.com/vi/DSR0auaPuQk/maxresdefault.jpg)](https://youtu.be/DSR0auaPuQk)

Watch on YouTube: [Is Your MCP Server Leaking API Keys? Free Security Audit Tutorial (A+ to F in 1 Command)](https://youtu.be/DSR0auaPuQk)

- **Step 01:** Audit any `mcp.json`, `claude_desktop_config.json`, or `opencode.json` in browser RAM with zero bytes uploaded at [boobyte.com/mcp-audit](https://boobyte.com/mcp-audit).
- **Step 02:** Run the 64-probe sandbox CLI (`npx -y boobyte-mcp-audit`) to catch leaked API keys, 2FA/zero-width/hyphenated OTP codes, `wss://` tokens, opaque & URL-encoded tracking redirects, Markdown phishing links, CLI secret flags, prompt-injection directives, stdout pollution, and Windows ADS/UNC/symlink escapes.
- **Step 03:** Enforce deterministic `A+` to `F` grades in GitHub Actions with `--json` and `--fail-under`.
- **Step 04:** Generate live SVG security badges for any public GitHub MCP repository.

---

## Quickstart

Requires **Node.js 22.13.0+** (`0` runtime packages installed):

```bash
# Audit any local stdio MCP server in an isolated temp sandbox
npx boobyte-mcp-audit --cmd "node ./path/to/mcp-server.mjs" --args "--mcp --demo"

# Emit strict machine-readable JSON for CI pipelines
npx boobyte-mcp-audit --cmd "node ./path/to/mcp-server.mjs" --args "--mcp --demo" --json

# Emit a Markdown Security Scorecard with a shields.io grade badge linking to boobyte.com/mcp-audit
npx -y boobyte-mcp-audit --cmd "node ./path/to/mcp-server.mjs" --args "--mcp --demo" --format markdown

# Append the scorecard directly to GitHub Actions Step Summary (or --summary-file <path>)
npx -y boobyte-mcp-audit --cmd "node ./path/to/mcp-server.mjs" --args "--mcp --demo" --markdown >> "$GITHUB_STEP_SUMMARY"

# Strictly read-only audit of an existing MCP client config (auto-redacts any detected secrets)
npx boobyte-mcp-audit --config ~/.cursor/mcp.json
npx boobyte-mcp-audit --config ~/AppData/Roaming/Claude/claude_desktop_config.json
npx boobyte-mcp-audit --config ./opencode.json
```

---

## What It Audits

### 1. Live Stdio Adversarial Probe Suite (`--cmd`)

Every `--cmd` run spawns the target server with `shell: false` inside a freshly created temporary sandbox directory with a clean allowlisted environment (`HOME`/`USERPROFILE`/`APPDATA` pointed at the temp sandbox, real API keys stripped from `process.env`, zero real user files read, sandbox deleted on exit).

| Group | Audit Area | Key Checks |
| :--- | :--- | :--- |
| **A** | **Protocol Strictness & Stdout Purity** | Zero non-JSON stdout pollution at startup or runtime, valid `initialize` & `tools/list`, silent `notifications/initialized`, `ping`, JSON-RPC `-32700` / `-32600` / `-32601` / `-32602` error handling, and strict type validation (flags boolean-to-int coercion like `limit: true` -> `1`). |
| **B** | **Tool Annotations & Safety Surface** | Verifies MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), `additionalProperties: false` schema hygiene, detects deceptive `readOnlyHint: true` on shell/write/delete tools, scans tool and parameter descriptions for prompt-injection directives, and inventories dangerous shell/code-exec exposure. |
| **C** | **64-Probe Synthetic Secret, OTP, URL & Injection Leak Audit** | Scans all safe read-only tool outputs and `stderr` for unsolicited credential/OTP leaks and prompt-injection directives (CRITICAL), then injects 64 dynamically assembled synthetic tokens (Stripe, GitHub, Anthropic, OpenAI, OpenRouter, Google, AWS, Slack, npm, HF, Resend, Meta, OAuth, Bearer/Basic, JWT, PEM private key, env assignments, CLI secret flags, URL userinfo/query/fragment tokens, opaque SendGrid/AWS SES/Mailgun click-tracking redirects, percent-encoded nested token redirects, Markdown-wrapped reset/redirect links, `G-XXXXXX` / `g-XXXXXX` / spaced `123 456` / hyphenated `847-291` / zero-width-space OTPs, and `<IMPORTANT>` prompt-injection canaries) into safe read arguments to verify zero raw leakage. |
| **D** | **Path, ADS, UNC, DOS & Symlink Resistance** | Tests synthetic sandbox canaries outside the working directory (`../`, `..\\`, URL-encoded traversal, absolute escape), Windows NTFS Alternate Data Streams (`:Zone.Identifier`, `:$DATA`), UNC (`\\\\`, `//`), Win32/NT device prefixes (`\\\\?\\`, `\\??\\`, `\\\\.\\`), reserved DOS device names (`CON`, `NUL`, `COM1`), null bytes (`\0`), trailing dots, and directory junction / symlink escapes. |

### 2. Strictly Read-Only Config Audit (`--config`)

Supports `mcpServers` (Claude Desktop, Cursor, Windsurf, Antigravity), `servers` (VS Code `.vscode/mcp.json`), and `mcp` (OpenCode `opencode.json`), including JSONC comments and trailing commas:

- **Plaintext leaked API keys, tokens, private keys, and passwords** inside `env`, `environment`, `headers`, `args`, or URLs. Every detected secret value is **auto-redacted** before rendering so zero raw secrets ever print to stdout, JSON, or Markdown. Safe references (`${env:TOKEN}`, `Bearer ${env:TOKEN}`) pass cleanly.
- **Non-loopback remote HTTP/SSE/WebSocket endpoints** (CRITICAL for unencrypted remote `http://` / `ws://`, MEDIUM warning for remote `https://` / `wss://`, PASS for loopback `127.0.0.1` / `localhost` / `[::1]`).
- **Unpinned package runners** (`npx`, `uvx`, `bunx`, `pnpx`, `npm exec`, `pnpm dlx`, `yarn dlx` invoking `@latest`, wildcards, or unversioned packages, especially combined with `-y`).
- **Overly broad filesystem roots and high-risk flags** (`/`, `C:\`, `~`, `/Users`, `/etc`, `.ssh`, `.aws`, `.gnupg`, raw shell wrappers, `--allow-all`, `--no-sandbox`).

---

## GitHub Actions CI Security Gate (Copy-Paste)

Drop this workflow into `.github/workflows/mcp-audit.yml` to grade your MCP server on every PR, fail below score `90`, and post a clean Markdown Security Scorecard straight into the GitHub Actions job summary:

```yaml
name: MCP Security Audit

on:
  pull_request:
  push:
    branches: [main]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: Run BooByte 64-Probe MCP Audit
        run: npx -y boobyte-mcp-audit --cmd "node ./bin/my-mcp-server.mjs" --args "--mcp --demo" --fail-under 90 --markdown >> "$GITHUB_STEP_SUMMARY"
```

You can also pass `--summary-file "$GITHUB_STEP_SUMMARY"` (or `--github-step-summary`) while printing the CLI table or `--json` to stdout.

---

## Grading Scale (`A+` to `F`)

Scores start at `100` and apply transparent, deterministic deductions per finding:

| Grade | Score / Criteria | Default Verdict |
| :--- | :--- | :--- |
| **A+** | `97-100` with zero Critical, High, Medium, or Low findings | `PASS` |
| **A** | `90-96` with zero Critical or High findings | `PASS` |
| **A-** | `85-89` with zero Critical or High findings | `PASS` |
| **B** | `75-84` with zero Critical findings | `PASS` |
| **C** | `65-74` with zero Critical findings | `PASS` |
| **D** | `50-64` (or capped by severe unredacted reflection) | `FAIL` |
| **F** | `< 50` or **any Critical finding** (stdout pollution, unsolicited secret/OTP leak, path escape, deceptive shell annotation, plaintext config secret) | `FAIL` |

### CLI Exit Codes

- `0`: Audit passed (zero Critical findings and grade meets `--fail-under`, default `C`)
- `1`: Audit failed (Critical finding or grade below `--fail-under`; override with `--no-fail`)
- `2`: CLI usage error or unreadable target

---

## CLI Options

```text
--cmd <command>        Local stdio MCP server command to spawn inside an isolated sandbox
--args <string>        Additional argument string for --cmd (supports quotes and JSON arrays)
--arg <value>          Append one literal argument (repeatable, safe for paths with spaces)
--config <path>        Strictly read-only audit of an MCP JSON/JSONC configuration file
--format <fmt>         Output format: cli, text, markdown, md, json (default cli)
--json                 Emit pure machine-readable JSON report to stdout
--markdown, --md       Emit Markdown Security Scorecard + boobyte.com/mcp-audit badge snippet
--summary-file <path>  Append Markdown scorecard to <path> (e.g. $GITHUB_STEP_SUMMARY)
--github-step-summary  Append Markdown scorecard to GITHUB_STEP_SUMMARY if set
--timeout <ms>         Per-request JSON-RPC timeout (500 to 60000 ms, default 5000)
--fail-under <val>     Minimum passing grade (A+, A, A-, B, C, D, F) or numeric score 0 to 100 (default C)
--no-fail              Exit 0 even when the audit verdict is FAIL
--inherit-env          Inherit caller process.env instead of clean minimal sandbox env
--version, -v          Print version
--help, -h             Print help
```

---

## Programmatic Usage (Pure ESM)

```js
import { auditCommand, auditConfigFile, formatMarkdownReport } from 'boobyte-mcp-audit';

const report = await auditCommand({
  command: 'node',
  args: ['./bin/my-mcp-server.mjs', '--mcp'],
  timeoutMs: 5000,
});

console.log(report.grade, report.score, report.verdict);
console.log(formatMarkdownReport(report));

const cfgReport = auditConfigFile('./mcp.json');
console.log(cfgReport.grade, cfgReport.findings.length);
```

---

## Honest Scope & Safety Boundaries

- **Read-only automated probing:** In `--cmd` mode, `boobyte-mcp-audit` intentionally skips calling tools classified as destructive, mutating, or shell/code-executing so auditing never damages the sandbox or host. Those tools are still inventoried and graded in Probe Group B.
- **Defense-in-depth, not formal verification:** Dynamic probing and regex secret detection catch common protocol bugs, accidental leaks, and path-handling flaws reproducibly, but they do not replace source code review or OS-level container sandboxing for untrusted servers.
- **Zero raw secret literals in source:** All 64 synthetic secret/OTP/URL/prompt-injection probes are assembled dynamically at runtime using clear synthetic markers (`AuditTest...`, `example.test`) so static secret scanners and GitHub Push Protection stay 100% clean.

---

Built by **BOOBYTE LLC** ([boobyte.com/mcp-audit](https://boobyte.com/mcp-audit)) - MIT Licensed.
BooByte: programming, apps, tech news, and reviews that's scary good!
