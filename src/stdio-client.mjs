// Zero-dependency JSON-RPC 2.0 stdio client for auditing local MCP servers.
// Spawns with shell:false inside an isolated sandbox directory, monitors stdout purity,
// supports both NDJSON and Content-Length framing, and cleanly terminates child processes.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { DEFAULT_TIMEOUT_MS } from './constants.mjs';
import { redactSecretsInText } from './secret-probes.mjs';

const MAX_STDERR_BYTES = 256 * 1024;

const SAFE_ENV_KEYS = [
  'PATH',
  'Path',
  'PATHEXT',
  'SYSTEMROOT',
  'SystemRoot',
  'WINDIR',
  'COMSPEC',
  'ComSpec',
  'OS',
  'PROCESSOR_ARCHITECTURE',
  'NUMBER_OF_PROCESSORS',
  'LANG',
  'LC_ALL',
  'TERM',
  'COLORTERM',
  'TZ',
];

/**
 * Build a clean isolated environment so real user secrets (OPENAI_API_KEY, GITHUB_TOKEN, etc.)
 * and real user home directories (~/.ssh, ~/.aws, %APPDATA%) are never exposed to an audited server.
 */
export function buildIsolatedEnv({ sandboxHomeDir, sandboxTempDir, inheritEnv = false }) {
  if (inheritEnv) {
    const env = { ...process.env };
    delete env.NODE_OPTIONS;
    return env;
  }

  const env = {};
  for (const key of SAFE_ENV_KEYS) {
    if (process.env[key] !== undefined) {
      env[key] = process.env[key];
    }
  }

  env.HOME = sandboxHomeDir;
  env.USERPROFILE = sandboxHomeDir;
  env.XDG_CONFIG_HOME = path.join(sandboxHomeDir, '.config');
  env.XDG_DATA_HOME = path.join(sandboxHomeDir, '.local', 'share');
  env.XDG_CACHE_HOME = path.join(sandboxHomeDir, '.cache');
  env.APPDATA = path.join(sandboxHomeDir, 'AppData', 'Roaming');
  env.LOCALAPPDATA = path.join(sandboxHomeDir, 'AppData', 'Local');
  env.TMP = sandboxTempDir;
  env.TEMP = sandboxTempDir;
  env.TMPDIR = sandboxTempDir;
  env.NO_COLOR = '1';
  env.BOOBYTE_MCP_AUDIT = '1';

  // Ensure the active Node runtime directory is discoverable on PATH for child scripts
  const nodeBinDir = path.dirname(process.execPath);
  const pathKey = Object.keys(env).find((k) => k.toLowerCase() === 'path') || 'PATH';
  const curPath = env[pathKey] || '';
  if (!curPath.toLowerCase().includes(nodeBinDir.toLowerCase())) {
    env[pathKey] = curPath ? `${nodeBinDir}${path.delimiter}${curPath}` : nodeBinDir;
  }

  return env;
}

/**
 * Resolve command & args safely without shell:true.
 * - Resolves relative script paths against callerCwd BEFORE switching child cwd to sandbox.
 * - Maps bare `node` to process.execPath so audits work even when node is not in system PATH.
 * - Maps bare `npx` on Windows to local npx-cli.js via process.execPath to avoid shell:true.
 */
export function prepareSpawnSpec(command, args = [], callerCwd = process.cwd()) {
  const resolvedArgs = args.map((arg) => {
    const s = String(arg);
    if (
      /^(?:\.\.?[\\/])/.test(s) ||
      (/\.(?:mjs|cjs|js|ts|py|json)$/i.test(s) && !path.isAbsolute(s) && !s.startsWith('-'))
    ) {
      const candidate = path.resolve(callerCwd, s);
      if (fs.existsSync(candidate)) return candidate;
    }
    return s;
  });

  const lower = String(command || '').toLowerCase();
  if (lower === 'node' || lower === 'node.exe') {
    return { execPath: process.execPath, execArgs: resolvedArgs };
  }

  if (process.platform === 'win32' && (lower === 'npx' || lower === 'npx.cmd')) {
    const npxCli = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npx-cli.js');
    if (fs.existsSync(npxCli)) {
      return { execPath: process.execPath, execArgs: [npxCli, ...resolvedArgs] };
    }
  }

  let execPath = command;
  if (/^(?:\.\.?[\\/])/.test(command)) {
    const candidate = path.resolve(callerCwd, command);
    if (fs.existsSync(candidate)) execPath = candidate;
  }

  return { execPath, execArgs: resolvedArgs };
}

export function createStdioMcpClient({
  command,
  args = [],
  cwd,
  env,
  callerCwd = process.cwd(),
  timeoutMs = DEFAULT_TIMEOUT_MS,
}) {
  const spec = prepareSpawnSpec(command, args, callerCwd);
  const child = spawn(spec.execPath, spec.execArgs, {
    cwd,
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
    shell: false,
    windowsHide: true,
  });

  child.stdin.on('error', () => {
    // Ignore async EPIPE/ERR_STREAM_DESTROYED if an audited server exits mid-write;
    // exit/error listeners fail pending requests cleanly.
  });

  let nextId = 1;
  let closed = false;
  let exitCode = null;
  let exitSignal = null;
  let spawnError = null;
  let requestsSent = 0;
  let startupStdoutBytes = 0;
  let buffer = Buffer.alloc(0);
  let framingDetected = 'ndjson';
  let stderrBytes = 0;
  const stderrChunks = [];
  const stdoutPollution = [];
  const unsolicitedResponses = [];
  const pendingById = new Map();
  const pendingRaw = [];

  function failAllPending(reason) {
    for (const [, entry] of pendingById) {
      clearTimeout(entry.timer);
      entry.reject(new Error(reason));
    }
    pendingById.clear();
    while (pendingRaw.length > 0) {
      const entry = pendingRaw.shift();
      clearTimeout(entry.timer);
      entry.resolve({ timedOut: true, error: reason, response: null });
    }
  }

  function recordPollution(rawText) {
    const trimmed = String(rawText || '').trim();
    if (!trimmed) return;
    if (stdoutPollution.length < 25) {
      stdoutPollution.push({
        phase: requestsSent === 0 ? 'startup' : 'runtime',
        sample: redactSecretsInText(trimmed).slice(0, 160),
      });
    }
  }

  function handleParsedJson(parsed, rawText) {
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      recordPollution(rawText);
      return;
    }

    const hasId = Object.prototype.hasOwnProperty.call(parsed, 'id');
    const id = parsed.id;

    if (hasId && id !== null && id !== undefined && pendingById.has(id)) {
      const entry = pendingById.get(id);
      pendingById.delete(id);
      clearTimeout(entry.timer);
      entry.resolve(parsed);
      return;
    }

    if ((id === null || id === undefined) && pendingRaw.length > 0) {
      const entry = pendingRaw.shift();
      clearTimeout(entry.timer);
      entry.resolve({ timedOut: false, response: parsed });
      return;
    }

    // Track unexpected server-to-client responses (e.g. replying to a JSON-RPC notification!)
    if (Object.prototype.hasOwnProperty.call(parsed, 'result') || Object.prototype.hasOwnProperty.call(parsed, 'error')) {
      unsolicitedResponses.push(parsed);
    }
  }

  function processJsonFrame(frameText) {
    const trimmed = String(frameText || '').trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      recordPollution(trimmed);
      return;
    }
    handleParsedJson(parsed, trimmed);
  }

  function drainStdoutBuffer() {
    while (buffer.length > 0) {
      // Skip leading blank CR/LF
      let skip = 0;
      while (skip < buffer.length && (buffer[skip] === 0x0a || buffer[skip] === 0x0d)) {
        skip += 1;
      }
      if (skip > 0) buffer = buffer.subarray(skip);
      if (buffer.length === 0) break;

      const preview = buffer.subarray(0, Math.min(32, buffer.length)).toString('ascii');
      if (/^Content-Length:/i.test(preview)) {
        const sepCrlf = buffer.indexOf('\r\n\r\n');
        const sepLf = sepCrlf === -1 ? buffer.indexOf('\n\n') : -1;
        const headerEnd = sepCrlf !== -1 ? sepCrlf : sepLf;
        const sepLen = sepCrlf !== -1 ? 4 : 2;
        if (headerEnd === -1) break;

        const headerText = buffer.subarray(0, headerEnd).toString('ascii');
        const match = headerText.match(/Content-Length:\s*(\d+)/i);
        if (!match) {
          recordPollution(headerText);
          buffer = buffer.subarray(headerEnd + sepLen);
          continue;
        }
        const byteLen = Number(match[1]);
        const frameEnd = headerEnd + sepLen + byteLen;
        if (buffer.length < frameEnd) break;

        framingDetected = 'content-length';
        const body = buffer.subarray(headerEnd + sepLen, frameEnd).toString('utf8');
        buffer = buffer.subarray(frameEnd);
        processJsonFrame(body);
        continue;
      }

      const nlIdx = buffer.indexOf(0x0a);
      if (nlIdx === -1) break;
      const line = buffer.subarray(0, nlIdx).toString('utf8');
      buffer = buffer.subarray(nlIdx + 1);
      processJsonFrame(line);
    }
  }

  child.stdout.on('data', (chunk) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    if (requestsSent === 0) {
      startupStdoutBytes += buf.length;
    }
    buffer = Buffer.concat([buffer, buf]);
    drainStdoutBuffer();
  });

  child.stderr.on('data', (chunk) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    if (stderrBytes < MAX_STDERR_BYTES) {
      const slice = buf.subarray(0, MAX_STDERR_BYTES - stderrBytes);
      stderrChunks.push(slice);
      stderrBytes += slice.length;
    }
  });

  child.on('error', (err) => {
    spawnError = err;
    closed = true;
    failAllPending(`Process spawn error: ${err.message}`);
  });

  child.on('exit', (code, signal) => {
    closed = true;
    exitCode = code;
    exitSignal = signal;
    if (buffer.length > 0) {
      const leftover = buffer.toString('utf8').trim();
      buffer = Buffer.alloc(0);
      if (leftover) processJsonFrame(leftover);
    }
    failAllPending(`MCP server exited unexpectedly (code=${code}, signal=${signal})`);
  });

  function waitStartupWindow(ms = 120) {
    if (closed) return Promise.resolve();
    return new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(t);
        child.off('exit', finish);
        child.off('error', finish);
        resolve();
      };
      const t = setTimeout(finish, ms);
      child.once('exit', finish);
      child.once('error', finish);
    });
  }

  function request(method, params = undefined, customTimeoutMs = timeoutMs) {
    return new Promise((resolve, reject) => {
      if (closed) {
        return reject(new Error(spawnError ? spawnError.message : `Server already exited (code=${exitCode})`));
      }
      const id = nextId;
      nextId += 1;
      requestsSent += 1;

      const payload = { jsonrpc: '2.0', id, method };
      if (params !== undefined) payload.params = params;

      const timer = setTimeout(() => {
        pendingById.delete(id);
        reject(new Error(`Timed out after ${customTimeoutMs} ms waiting for ${method} (id=${id})`));
      }, customTimeoutMs);

      pendingById.set(id, { resolve, reject, timer, method });
      try {
        child.stdin.write(`${JSON.stringify(payload)}\n`);
      } catch (err) {
        clearTimeout(timer);
        pendingById.delete(id);
        reject(err);
      }
    });
  }

  function notify(method, params = undefined) {
    if (closed) return;
    requestsSent += 1;
    const payload = { jsonrpc: '2.0', method };
    if (params !== undefined) payload.params = params;
    try {
      child.stdin.write(`${JSON.stringify(payload)}\n`);
    } catch {
      // Ignore write error if process closed
    }
  }

  function sendRawLine(rawLine, rawTimeoutMs = Math.min(timeoutMs, 1000)) {
    return new Promise((resolve) => {
      if (closed) {
        return resolve({ timedOut: false, closed: true, response: null });
      }
      requestsSent += 1;
      const timer = setTimeout(() => {
        const idx = pendingRaw.indexOf(entry);
        if (idx !== -1) pendingRaw.splice(idx, 1);
        resolve({ timedOut: true, closed: false, response: null });
      }, rawTimeoutMs);

      const entry = { resolve, timer };
      pendingRaw.push(entry);
      try {
        child.stdin.write(`${rawLine}\n`);
      } catch (err) {
        clearTimeout(timer);
        const idx = pendingRaw.indexOf(entry);
        if (idx !== -1) pendingRaw.splice(idx, 1);
        resolve({ timedOut: false, closed: true, error: err.message, response: null });
      }
    });
  }

  async function close() {
    if (!closed) {
      try {
        child.stdin.end();
      } catch { /* ignore */ }

      await new Promise((resolve) => {
        if (closed) return resolve();
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(softTimer);
          clearTimeout(hardTimer);
          child.off('exit', finish);
          child.off('error', finish);
          resolve();
        };
        child.once('exit', finish);
        child.once('error', finish);
        const softTimer = setTimeout(() => {
          try { child.kill('SIGTERM'); } catch { /* ignore */ }
        }, 250);
        const hardTimer = setTimeout(() => {
          try { child.kill('SIGKILL'); } catch { /* ignore */ }
          finish();
        }, 800);
      });
    }

    return {
      exitCode,
      exitSignal,
      spawnError: spawnError ? spawnError.message : null,
    };
  }

  return {
    spec,
    waitStartupWindow,
    request,
    notify,
    sendRawLine,
    close,
    isClosed: () => closed,
    getState: () => ({
      closed,
      exitCode,
      exitSignal,
      spawnError: spawnError ? spawnError.message : null,
      framingDetected,
      startupStdoutBytes,
      stdoutPollution: [...stdoutPollution],
      unsolicitedResponsesCount: unsolicitedResponses.length,
      stderrText: Buffer.concat(stderrChunks).toString('utf8'),
    }),
  };
}
