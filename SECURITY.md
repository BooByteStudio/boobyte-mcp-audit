# Security Policy

## Isolation & Safety Guarantees

`boobyte-mcp-audit` is designed to audit local MCP servers and client configuration files safely without exposing real credentials or modifying user files:

1. **Isolated Sandbox Execution (`--cmd` mode):**
   - Spawns audited MCP servers with `shell: false` (zero shell interpolation).
   - Creates a fresh temporary directory per run, sets `cwd` to the sandbox work folder, redirects `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `XDG_*`, and `TMP` into the sandbox, and strips non-allowlisted environment variables (so real `OPENAI_API_KEY`, `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, etc. are never leaked to an untrusted server unless `--inherit-env` is explicitly passed).
   - Uses only synthetic canary files inside the temporary sandbox and removes the entire temp directory on exit.
   - Never invokes tools classified as destructive, write/mutating, or shell/code-executing during automated adversarial probing.
2. **Strictly Read-Only Config Auditing (`--config` mode):**
   - Opens config files read-only, rejects symlinks, UNC paths, NTFS ADS, DOS device names, and files over 16 MiB.
   - Auto-redacts every detected secret value before building findings or printing CLI/JSON/Markdown output so zero raw secrets ever reach stdout or CI logs.
3. **Zero Runtime Dependencies & Zero Telemetry:**
   - `dependencies: {}` (pure Node.js >=22.13.0 built-ins).
   - Zero outbound network requests during any audit.
4. **Zero Raw Secret Literals in Repository:**
   - All 64 synthetic secret, OTP, JWT, private key, URL-token, CLI flag, tracking-redirect, Markdown link, and prompt-injection canary probes are constructed dynamically at runtime using non-production synthetic identifiers.

## Reporting a Vulnerability

Please report security issues privately to `support@boobyte.com` instead of opening a public issue. We aim to acknowledge reports within 48 hours.
