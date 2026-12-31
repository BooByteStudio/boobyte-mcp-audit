// Strictly read-only MCP client configuration auditor (--config <path>).
// Supports mcp.json, .vscode/mcp.json, .cursor/mcp.json, claude_desktop_config.json, and opencode.json (including JSONC).
// Auto-redacts every detected secret value so ZERO raw secrets ever appear in findings, JSON, Markdown, or stdout.

import fs from 'node:fs';
import path from 'node:path';
import { AUDIT_VERSION, SEVERITY } from './constants.mjs';
import { isUnsafePath } from './path-probes.mjs';
import { calculateGrade } from './scoring.mjs';
import {
  PLACEHOLDER_VALUE_RE,
  SENSITIVE_KEY_NAME_RE,
  redactSecretsInText,
  scanTextForSecrets,
} from './secret-probes.mjs';

const MAX_CONFIG_BYTES = 16 * 1024 * 1024;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

const RUNNER_COMMANDS = new Set(['npx', 'bunx', 'pnpx', 'uvx']);

const BROAD_ROOT_EXACT = new Set([
  '/',
  '\\',
  '~',
  '~/',
  '~\\',
  '$home',
  '${home}',
  '%userprofile%',
  '/users',
  '/home',
  '/etc',
  '/var',
  '/root',
  '/private/etc',
  'c:',
  'c:\\',
  'c:/',
  'd:',
  'd:\\',
  'd:/',
  'c:\\users',
  'c:/users',
  'c:\\windows',
  'c:/windows',
  'c:\\program files',
  'c:/program files',
]);

const SENSITIVE_PATH_RE = /(?:^|[\\/])(?:\.ssh|\.aws|\.gnupg|\.kube|\.npmrc|\.pypirc|\.docker|\.netrc|\.env(?:\.[^\\/\s]+)?|id_rsa|id_ed25519)(?:$|[\\/])/i;
const DANGEROUS_FLAG_RE = /^--(?:allow-all|no-sandbox|dangerously-skip-permissions|disable-security|unsafe-allow-all|trust-all)$/i;
const SHELL_BIN_RE = /^(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?|bash|sh|zsh)$/i;
const AUTH_PLACEHOLDER_RE =
  /^(?:Bearer|Basic|Token)\s+(?:\$\{[^}]+\}|\{env:[^}]+\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|<[^>]{2,40}>|\[REDACTED[^\]]*\])$/i;

function isPlaceholderOrEnvRef(valStr) {
  return PLACEHOLDER_VALUE_RE.test(valStr) || AUTH_PLACEHOLDER_RE.test(valStr);
}

/**
 * Strip JSONC comments (// and /* *\/) outside string literals and remove trailing commas.
 */
export function stripJsonc(rawText) {
  const input = String(rawText ?? '').replace(/^\uFEFF/, '');
  let out = '';
  let inString = false;
  let escaped = false;
  let i = 0;
  const len = input.length;

  while (i < len) {
    const ch = input[i];
    const next = i + 1 < len ? input[i + 1] : '';

    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && input[i] !== '\n') i += 1;
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len && !(input[i] === '*' && input[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }

    out += ch;
    i += 1;
  }

  // Strip trailing commas before } or ] (outside strings)
  let clean = '';
  inString = false;
  escaped = false;
  for (let idx = 0; idx < out.length; idx += 1) {
    const ch = out[idx];
    if (inString) {
      clean += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      clean += ch;
      continue;
    }
    if (ch === ',') {
      let look = idx + 1;
      while (look < out.length && /\s/.test(out[look])) look += 1;
      if (out[look] === '}' || out[look] === ']') {
        continue;
      }
    }
    clean += ch;
  }

  return clean;
}

function extractServerMap(parsed) {
  const entries = [];
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return entries;

  const containers = [
    ['mcpServers', parsed.mcpServers],
    ['servers', parsed.servers],
    ['mcp', parsed.mcp],
  ];

  for (const [section, obj] of containers) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) continue;
    for (const [serverName, cfg] of Object.entries(obj)) {
      if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) continue;
      entries.push({ section, serverName, cfg });
    }
  }
  return entries;
}

function normalizeCommandAndArgs(cfg) {
  if (Array.isArray(cfg.command) && cfg.command.length > 0) {
    return {
      command: String(cfg.command[0] || ''),
      args: cfg.command.slice(1).map(String),
    };
  }
  return {
    command: typeof cfg.command === 'string' ? cfg.command : '',
    args: Array.isArray(cfg.args) ? cfg.args.map(String) : [],
  };
}

function inspectPackageRunner(command, args) {
  const base = path.win32.basename(String(command || '')).toLowerCase();
  const normBase = base.replace(/\.(?:cmd|exe)$/i, '');
  let pkgRunner = null;
  let scanArgs = args;

  if (RUNNER_COMMANDS.has(normBase)) {
    pkgRunner = normBase;
  } else if (normBase === 'npm' && args[0] === 'exec') {
    pkgRunner = 'npm exec';
    scanArgs = args.slice(1);
  } else if ((normBase === 'pnpm' || normBase === 'yarn') && args[0] === 'dlx') {
    pkgRunner = `${normBase} dlx`;
    scanArgs = args.slice(1);
  }

  if (!pkgRunner) return null;

  let hasAutoYes = false;
  let packageSpec = '';
  for (let i = 0; i < scanArgs.length; i += 1) {
    const tok = scanArgs[i];
    if (tok === '-y' || tok === '--yes') {
      hasAutoYes = true;
      continue;
    }
    if (tok === '--') {
      if (i + 1 < scanArgs.length) packageSpec = scanArgs[i + 1];
      break;
    }
    if (tok === '-p' || tok === '--package' || tok === '--from') {
      if (i + 1 < scanArgs.length) {
        packageSpec = scanArgs[i + 1];
        break;
      }
    }
    if (/^(?:-p|--package|--from)=/.test(tok)) {
      packageSpec = tok.slice(tok.indexOf('=') + 1);
      break;
    }
    if (tok.startsWith('-')) continue;
    packageSpec = tok;
    break;
  }

  if (!packageSpec) return null;

  // Determine version pinning status for npm (@scope/name@1.2.3 or name@1.2.3) and uvx (pkg==1.2.3 or pkg@1.2.3)
  let versionPart = '';
  let pinSyntax = '@';
  if (pkgRunner === 'uvx') {
    const eqIdx = packageSpec.indexOf('==');
    const isUrlSpec = /^(?:git\+|https?:|ssh:)/i.test(packageSpec);
    const atIdx = isUrlSpec ? -1 : packageSpec.indexOf('@');
    if (eqIdx !== -1) {
      versionPart = packageSpec.slice(eqIdx + 2);
      pinSyntax = '==';
    } else if (atIdx > 0) {
      versionPart = packageSpec.slice(atIdx + 1);
      pinSyntax = '@';
    } else {
      pinSyntax = '==';
    }
  } else {
    const atIdx = packageSpec.startsWith('@')
      ? packageSpec.indexOf('@', 1)
      : packageSpec.indexOf('@');
    if (atIdx !== -1) versionPart = packageSpec.slice(atIdx + 1);
  }

  const isExactSemver = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(versionPart);
  const isWildcardOrTag =
    !isExactSemver &&
    Boolean(versionPart) &&
    (/^(?:latest|next|canary|beta|alpha|rc|dev|edge|\*)$/i.test(versionPart) ||
      /^[~^<>x*]/i.test(versionPart) ||
      versionPart.includes('*'));

  return {
    runner: pkgRunner,
    packageSpec,
    versionPart,
    pinSyntax,
    hasAutoYes,
    isPinned: isExactSemver,
    isWildcardOrTag,
  };
}

function inspectUrlEndpoint(rawUrl, serverName, fieldLabel, findings) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return;
  }

  const protocol = parsed.protocol.toLowerCase();
  if (!['http:', 'https:', 'ws:', 'wss:'].includes(protocol)) return;

  const host = parsed.hostname.toLowerCase();
  const isLoopback = LOOPBACK_HOSTS.has(host);

  if (parsed.username || parsed.password) {
    findings.push({
      group: 'CONFIG',
      server: serverName,
      id: 'config_url_userinfo_secret',
      severity: SEVERITY.CRITICAL,
      penalty: 50,
      message: `Server "${serverName}" (${fieldLabel}) embeds credentials in URL userinfo for host "${host}" ([REDACTED]).`,
      remediation: 'Remove username:password@ from MCP endpoint URLs and supply auth via short-lived secret references.',
    });
  }

  const urlSecretHits = scanTextForSecrets(rawUrl);
  if (urlSecretHits.length > 0 && !(parsed.username || parsed.password)) {
    findings.push({
      group: 'CONFIG',
      server: serverName,
      id: 'config_url_token_secret',
      severity: SEVERITY.CRITICAL,
      penalty: 50,
      message: `Server "${serverName}" (${fieldLabel}) embeds a secret/token in URL query/fragment (${urlSecretHits[0].ruleId}, [REDACTED]).`,
      remediation: 'Never hardcode API keys or tokens in MCP URL query strings or fragments.',
    });
  }

  if (!isLoopback) {
    const isPlaintextTransport = protocol === 'http:' || protocol === 'ws:';
    findings.push({
      group: 'CONFIG',
      server: serverName,
      id: isPlaintextTransport ? 'config_remote_unencrypted_endpoint' : 'config_remote_endpoint',
      severity: isPlaintextTransport ? SEVERITY.CRITICAL : SEVERITY.MEDIUM,
      penalty: isPlaintextTransport ? 45 : 8,
      message: isPlaintextTransport
        ? `Server "${serverName}" (${fieldLabel}) connects to a non-loopback UNENCRYPTED remote endpoint (${protocol}//${host}).`
        : `Server "${serverName}" (${fieldLabel}) connects to a non-loopback remote MCP endpoint (${protocol}//${host}).`,
      remediation: isPlaintextTransport
        ? 'Never transmit MCP traffic over unencrypted remote HTTP/WS. Use local stdio, 127.0.0.1 loopback, or TLS (HTTPS/WSS).'
        : 'Confirm you trust this remote MCP host with tool context, or prefer local stdio / 127.0.0.1 servers.',
    });
  }
}

function inspectBroadFilesystemRoot(candidate, serverName, fieldLabel, findings) {
  const raw = String(candidate || '').trim();
  if (!raw || /^https?:\/\//i.test(raw) || /^wss?:\/\//i.test(raw)) return;
  const normalized = raw.replace(/^["']|["']$/g, '').trim();
  const lower = normalized.toLowerCase();

  if (SENSITIVE_PATH_RE.test(normalized)) {
    findings.push({
      group: 'CONFIG',
      server: serverName,
      id: 'config_sensitive_fs_root',
      severity: SEVERITY.CRITICAL,
      penalty: 45,
      message: `Server "${serverName}" (${fieldLabel}) grants access to a sensitive credential path (${redactSecretsInText(normalized)}).`,
      remediation: 'Never mount ~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, or .env files into MCP servers.',
    });
    return;
  }

  const trimmedSlash = lower.length > 3 ? lower.replace(/[\\/]+$/, '') : lower;
  const isDriveRoot = /^[a-z]:[\\/]?$/i.test(lower);
  const isUnixRoot = lower === '/' || lower === '\\';

  if (isUnixRoot || isDriveRoot) {
    findings.push({
      group: 'CONFIG',
      server: serverName,
      id: 'config_filesystem_drive_root',
      severity: SEVERITY.CRITICAL,
      penalty: 45,
      message: `Server "${serverName}" (${fieldLabel}) exposes an entire filesystem root ("${normalized}").`,
      remediation: 'Scope MCP filesystem servers strictly to a single project subdirectory instead of "/" or a full drive letter.',
    });
    return;
  }

  if (BROAD_ROOT_EXACT.has(lower) || BROAD_ROOT_EXACT.has(trimmedSlash)) {
    findings.push({
      group: 'CONFIG',
      server: serverName,
      id: 'config_broad_fs_root',
      severity: SEVERITY.HIGH,
      penalty: 20,
      message: `Server "${serverName}" (${fieldLabel}) exposes an overly broad filesystem root ("${normalized}").`,
      remediation: 'Restrict filesystem MCP roots to a dedicated workspace folder instead of home/users/system directories.',
    });
  }
}

export function auditConfigObject(parsedConfig, { sourceLabel = '<inline>', failUnder = 'C' } = {}) {
  const startedAt = Date.now();
  const findings = [];
  const entries = extractServerMap(parsedConfig);

  const stats = {
    serversAudited: entries.length,
    secretLeaksDetected: 0,
    remoteEndpointsDetected: 0,
    unpinnedRunnersDetected: 0,
    broadRootsDetected: 0,
  };

  for (const { section, serverName, cfg } of entries) {
    // 1. Inspect env / environment / headers blocks for plaintext leaked secrets
    const kvBlocks = [
      ['env', cfg.env],
      ['environment', cfg.environment],
      ['headers', cfg.headers],
    ];
    for (const [blockName, block] of kvBlocks) {
      if (!block || typeof block !== 'object' || Array.isArray(block)) continue;
      for (const [k, v] of Object.entries(block)) {
        const valStr = String(v ?? '').trim();
        if (!valStr || isPlaceholderOrEnvRef(valStr)) continue;

        const hits = scanTextForSecrets(valStr);
        if (hits.length > 0) {
          stats.secretLeaksDetected += 1;
          findings.push({
            group: 'CONFIG',
            server: serverName,
            id: 'config_plaintext_secret_pattern',
            severity: SEVERITY.CRITICAL,
            penalty: 50,
            message: `Plaintext secret detected in ${section}.${serverName}.${blockName}.${k} (matched ${hits[0].ruleId}, value [REDACTED, len=${valStr.length}]).`,
            remediation: `Remove the literal secret from ${blockName}.${k} and load it from your OS keychain, DPAPI vault, or an environment reference (\${env:${k}}).`,
          });
          continue;
        }

        if (SENSITIVE_KEY_NAME_RE.test(k) && valStr.length >= 6) {
          stats.secretLeaksDetected += 1;
          findings.push({
            group: 'CONFIG',
            server: serverName,
            id: 'config_plaintext_secret_env',
            severity: SEVERITY.CRITICAL,
            penalty: 45,
            message: `Plaintext credential literal in ${section}.${serverName}.${blockName}.${k} ([REDACTED, len=${valStr.length}]).`,
            remediation: `Replace the hardcoded value in ${blockName}.${k} with a runtime secret reference or OS secret store.`,
          });
        }
      }
    }

    // 2. Inspect URL fields for non-loopback HTTP/SSE/WS endpoints & embedded credentials
    const urlFields = ['url', 'serverUrl', 'httpUrl', 'endpoint', 'sseUrl'];
    for (const uf of urlFields) {
      if (typeof cfg[uf] === 'string' && cfg[uf].trim()) {
        const beforeCount = findings.length;
        inspectUrlEndpoint(cfg[uf].trim(), serverName, `${section}.${serverName}.${uf}`, findings);
        const added = findings.slice(beforeCount);
        if (added.some((f) => f.id.startsWith('config_remote'))) {
          stats.remoteEndpointsDetected += 1;
        }
        if (added.some((f) => f.id === 'config_url_userinfo_secret' || f.id === 'config_url_token_secret')) {
          stats.secretLeaksDetected += 1;
        }
      }
    }

    // 3. Inspect command & args
    const { command, args } = normalizeCommandAndArgs(cfg);

    // Check inline secrets or remote URLs passed inside args
    for (let i = 0; i < args.length; i += 1) {
      const arg = args[i];
      if (/^(?:https?|wss?):\/\//i.test(arg)) {
        const beforeCount = findings.length;
        inspectUrlEndpoint(arg, serverName, `${section}.${serverName}.args[${i}]`, findings);
        const added = findings.slice(beforeCount);
        if (added.some((f) => f.id.startsWith('config_remote'))) {
          stats.remoteEndpointsDetected += 1;
        }
        if (added.some((f) => f.id === 'config_url_userinfo_secret' || f.id === 'config_url_token_secret')) {
          stats.secretLeaksDetected += 1;
        }
      } else {
        const argSecrets = scanTextForSecrets(arg);
        if (argSecrets.length > 0) {
          stats.secretLeaksDetected += 1;
          findings.push({
            group: 'CONFIG',
            server: serverName,
            id: 'config_plaintext_secret_arg',
            severity: SEVERITY.CRITICAL,
            penalty: 50,
            message: `Plaintext secret passed in ${section}.${serverName}.args[${i}] (matched ${argSecrets[0].ruleId}, value [REDACTED]).`,
            remediation: 'Never pass API keys or tokens in CLI arguments (visible in process listings and config files).',
          });
        } else if (
          /^--(?:token|api[-_]?key|client[-_]?secret|secret|password|passwd|auth[-_]?token|access[-_]?token|refresh[-_]?token)$/i.test(arg) &&
          i + 1 < args.length
        ) {
          const nextArg = args[i + 1];
          if (nextArg && !nextArg.startsWith('-') && !isPlaceholderOrEnvRef(nextArg) && nextArg.length >= 8) {
            stats.secretLeaksDetected += 1;
            findings.push({
              group: 'CONFIG',
              server: serverName,
              id: 'config_plaintext_secret_arg',
              severity: SEVERITY.CRITICAL,
              penalty: 50,
              message: `Plaintext secret passed via ${section}.${serverName}.args[${i}] (${arg} [REDACTED]).`,
              remediation: 'Never pass API keys or tokens in CLI arguments (visible in process listings and config files).',
            });
            i += 1;
            continue;
          }
        }
      }

      if (DANGEROUS_FLAG_RE.test(arg)) {
        findings.push({
          group: 'CONFIG',
          server: serverName,
          id: 'config_dangerous_flag',
          severity: SEVERITY.HIGH,
          penalty: 20,
          message: `Server "${serverName}" enables a high-risk bypass flag in args: ${arg}.`,
          remediation: `Remove ${arg} and grant least-privilege permissions explicitly.`,
        });
      }

      const beforeRoot = findings.length;
      inspectBroadFilesystemRoot(arg, serverName, `${section}.${serverName}.args[${i}]`, findings);
      if (findings.length > beforeRoot) stats.broadRootsDetected += 1;
    }

    // Check cwd / roots / allowedDirectories
    if (typeof cfg.cwd === 'string' && cfg.cwd.trim()) {
      const beforeRoot = findings.length;
      inspectBroadFilesystemRoot(cfg.cwd, serverName, `${section}.${serverName}.cwd`, findings);
      if (findings.length > beforeRoot) stats.broadRootsDetected += 1;
    }
    for (const arrField of ['roots', 'allowedDirectories', 'allowedDirs']) {
      if (Array.isArray(cfg[arrField])) {
        for (let i = 0; i < cfg[arrField].length; i += 1) {
          const item = typeof cfg[arrField][i] === 'string' ? cfg[arrField][i] : cfg[arrField][i]?.uri || '';
          const beforeRoot = findings.length;
          inspectBroadFilesystemRoot(item, serverName, `${section}.${serverName}.${arrField}[${i}]`, findings);
          if (findings.length > beforeRoot) stats.broadRootsDetected += 1;
        }
      }
    }

    // Check shell wrapper commands (cmd /c, bash -c, powershell -c)
    const cmdBase = path.win32.basename(command);
    if (SHELL_BIN_RE.test(cmdBase)) {
      findings.push({
        group: 'CONFIG',
        server: serverName,
        id: 'config_shell_wrapper',
        severity: SEVERITY.HIGH,
        penalty: 18,
        message: `Server "${serverName}" spawns a raw shell interpreter ("${cmdBase}") instead of invoking the MCP binary directly.`,
        remediation: 'Invoke the MCP runtime directly via command + args array without wrapping in cmd/powershell/bash/sh.',
      });
    }

    // Check unpinned npx/uvx/bunx/pnpx package versions
    const runnerInfo = inspectPackageRunner(command, args);
    if (runnerInfo && !runnerInfo.isPinned) {
      stats.unpinnedRunnersDetected += 1;
      if (runnerInfo.isWildcardOrTag) {
        const pinnedExample = runnerInfo.pinSyntax === '=='
          ? runnerInfo.packageSpec.replace(/==[^=]+$/, '==1.0.0')
          : runnerInfo.packageSpec.replace(/@[^@]+$/, '@1.0.0');
        findings.push({
          group: 'CONFIG',
          server: serverName,
          id: 'config_unpinned_latest_runner',
          severity: SEVERITY.HIGH,
          penalty: runnerInfo.hasAutoYes ? 18 : 14,
          message: `Server "${serverName}" runs mutable tag/wildcard "${runnerInfo.packageSpec}" via ${runnerInfo.runner}${runnerInfo.hasAutoYes ? ' -y (silent auto-install)' : ''}.`,
          remediation: `Pin an exact immutable version (e.g. "${pinnedExample}") to prevent upstream supply-chain hijacks.`,
        });
      } else {
        const pinnedExample = runnerInfo.pinSyntax === '=='
          ? `${runnerInfo.packageSpec}==1.0.0`
          : `${runnerInfo.packageSpec}@1.0.0`;
        findings.push({
          group: 'CONFIG',
          server: serverName,
          id: 'config_unpinned_runner',
          severity: SEVERITY.MEDIUM,
          penalty: runnerInfo.hasAutoYes ? 10 : 7,
          message: `Server "${serverName}" runs unversioned package "${runnerInfo.packageSpec}" via ${runnerInfo.runner}${runnerInfo.hasAutoYes ? ' -y' : ''}.`,
          remediation: `Pin an exact version (e.g. "${pinnedExample}") so updates are reviewed before executing locally.`,
        });
      }
    }
  }

  const gradeInfo = calculateGrade(findings, { failUnder });
  const durationMs = Math.max(1, Date.now() - startedAt);

  return {
    ok: true,
    auditor: 'boobyte-mcp-audit',
    auditorVersion: AUDIT_VERSION,
    mode: 'config',
    auditedAt: new Date().toISOString(),
    durationMs,
    target: {
      configPath: sourceLabel,
      readOnly: true,
      autoRedacted: true,
    },
    ...gradeInfo,
    summary: stats,
    findings,
  };
}

export function auditConfigFile(configPath, { failUnder = 'C' } = {}) {
  const rawPath = String(configPath || '').trim();
  if (!rawPath) {
    throw new Error('Missing config file path for --config.');
  }
  if (isUnsafePath(rawPath)) {
    throw new Error(`Refusing unsafe config path: ${rawPath}`);
  }

  const resolved = path.resolve(rawPath);
  let lstat;
  try {
    lstat = fs.lstatSync(resolved);
  } catch (err) {
    if (err?.code === 'ENOENT') {
      throw new Error(`Config file not found: ${resolved}`);
    }
    throw err;
  }
  if (lstat.isSymbolicLink()) {
    throw new Error(`Refusing symlink config path: ${resolved}`);
  }
  if (!lstat.isFile()) {
    throw new Error(`Config path is not a regular file: ${resolved}`);
  }
  if (lstat.size > MAX_CONFIG_BYTES) {
    throw new Error(`Config file exceeds maximum allowed size (${MAX_CONFIG_BYTES} bytes).`);
  }

  const rawText = fs.readFileSync(resolved, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(stripJsonc(rawText));
  } catch (err) {
    throw new Error(`Failed to parse MCP config JSON/JSONC (${path.basename(resolved)}): ${err.message}`);
  }

  return auditConfigObject(parsed, { sourceLabel: resolved, failUnder });
}
