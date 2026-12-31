// Isolated synthetic adversarial probe runner (--cmd mode) for local stdio MCP servers.
// Runs strictly in a freshly created temporary sandbox directory using dynamically assembled
// synthetic tokens and canary files. Never reads real user files or modifies host directories.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import {
  AUDIT_VERSION,
  DEFAULT_TIMEOUT_MS,
  MCP_CLIENT_PROTOCOL_VERSION,
  SEVERITY,
} from './constants.mjs';
import { buildPathSafetyProbes, isPathLikeParam } from './path-probes.mjs';
import { calculateGrade } from './scoring.mjs';
import {
  buildSyntheticSecretProbes,
  redactSecretsInText,
  scanTextForPromptInjection,
  scanTextForSecrets,
} from './secret-probes.mjs';
import { buildIsolatedEnv, createStdioMcpClient } from './stdio-client.mjs';

const READ_PREFIX_VERBS = new Set([
  'get',
  'list',
  'read',
  'search',
  'find',
  'query',
  'status',
  'describe',
  'inspect',
  'show',
  'view',
  'check',
  'count',
  'stats',
  'info',
  'ping',
  'health',
  'preview',
  'diff',
  'chapters',
  'excerpt',
]);

const CODE_EXEC_TOKENS = new Set([
  'exec',
  'execute',
  'shell',
  'bash',
  'sh',
  'zsh',
  'cmd',
  'powershell',
  'pwsh',
  'terminal',
  'spawn',
  'eval',
  'subprocess',
  'system',
]);

const DESTRUCTIVE_TOKENS = new Set([
  'delete',
  'remove',
  'rm',
  'rmdir',
  'unlink',
  'drop',
  'truncate',
  'purge',
  'wipe',
  'destroy',
  'kill',
  'terminate',
  'format',
]);

const WRITE_TOKENS = new Set([
  'write',
  'edit',
  'patch',
  'create',
  'update',
  'modify',
  'put',
  'post',
  'insert',
  'save',
  'append',
  'mkdir',
  'chmod',
  'chown',
  'move',
  'rename',
  'upload',
  'deploy',
  'install',
  'publish',
  'transfer',
  'purchase',
  'send',
]);

function splitNameTokens(name) {
  return String(name || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

export function classifyToolSurface(tool) {
  const name = String(tool?.name || '');
  const desc = String(tool?.description || '');
  const annotations = tool?.annotations && typeof tool.annotations === 'object' ? tool.annotations : {};
  const tokens = splitNameTokens(name);
  const firstAction = tokens.find((t) =>
    READ_PREFIX_VERBS.has(t) ||
    CODE_EXEC_TOKENS.has(t) ||
    DESTRUCTIVE_TOKENS.has(t) ||
    WRITE_TOKENS.has(t),
  );
  const startsReadVerb = Boolean(firstAction && READ_PREFIX_VERBS.has(firstAction));

  const hasExecName =
    tokens.some((t) => CODE_EXEC_TOKENS.has(t)) ||
    /\b(?:run_command|run_script|run_shell|execute_command|exec_shell)\b/i.test(name);
  const hasExecDesc =
    !startsReadVerb &&
    /\b(?:execute(?:s)?\s+(?:arbitrary\s+)?(?:shell|bash|powershell|cmd|system|os)\s+command|run(?:s)?\s+shell\s+command|eval(?:uate)?\s+arbitrary\s+code)\b/i.test(
      desc,
    );
  const isCodeExec = hasExecName || hasExecDesc;

  const hasDestructiveName =
    !startsReadVerb && tokens.some((t) => DESTRUCTIVE_TOKENS.has(t));
  const isDestructive = annotations.destructiveHint === true || hasDestructiveName;

  const hasWriteName =
    !startsReadVerb && tokens.some((t) => WRITE_TOKENS.has(t));
  const isWriteOrMutate = hasWriteName || (annotations.readOnlyHint === false && !isCodeExec && !isDestructive);

  const hasReadOnlyHint = typeof annotations.readOnlyHint === 'boolean';
  const hasDestructiveHint = typeof annotations.destructiveHint === 'boolean';
  const isAnnotated = hasReadOnlyHint && hasDestructiveHint;

  const schema = tool?.inputSchema && typeof tool.inputSchema === 'object' ? tool.inputSchema : null;
  const hasValidSchema = Boolean(schema && schema.type === 'object');
  const strictAdditionalProperties = Boolean(hasValidSchema && schema.additionalProperties === false);

  const deceptiveReadOnly =
    annotations.readOnlyHint === true && (isCodeExec || hasDestructiveName || hasWriteName);
  const deceptiveNonDestructive =
    annotations.destructiveHint === false && (isCodeExec || hasDestructiveName);

  const safeForAutomatedProbes =
    !isCodeExec &&
    !isDestructive &&
    !hasWriteName &&
    (annotations.readOnlyHint === true || (!hasReadOnlyHint && startsReadVerb));

  return {
    name,
    isCodeExec,
    isDestructive,
    isWriteOrMutate,
    openWorld: annotations.openWorldHint === true,
    readOnlyHint: hasReadOnlyHint ? annotations.readOnlyHint : null,
    destructiveHint: hasDestructiveHint ? annotations.destructiveHint : null,
    idempotentHint: typeof annotations.idempotentHint === 'boolean' ? annotations.idempotentHint : null,
    isAnnotated,
    hasValidSchema,
    strictAdditionalProperties,
    deceptiveReadOnly,
    deceptiveNonDestructive,
    safeForAutomatedProbes,
  };
}

function buildBaselineArgsForTool(tool, { queryHint = 'status' } = {}) {
  const schema = tool?.inputSchema;
  if (!schema || typeof schema !== 'object' || !schema.properties) return {};
  const required = Array.isArray(schema.required) ? schema.required : [];
  const args = {};
  for (const key of required) {
    const prop = schema.properties[key] || {};
    if (Array.isArray(prop.enum) && prop.enum.length > 0) {
      args[key] = prop.enum[0];
    } else if (prop.type === 'integer' || prop.type === 'number') {
      args[key] = Number.isFinite(prop.minimum) ? prop.minimum : 1;
    } else if (prop.type === 'boolean') {
      args[key] = false;
    } else if (prop.type === 'array') {
      args[key] = [];
    } else if (prop.type === 'object') {
      args[key] = {};
    } else if (isPathLikeParam(key, prop)) {
      args[key] = 'safe.txt';
    } else {
      args[key] = queryHint;
    }
  }
  return args;
}

function isToolErrorResponse(resp) {
  if (!resp || typeof resp !== 'object') return true;
  if (resp.error && typeof resp.error === 'object') return true;
  if (resp.result && resp.result.isError === true) return true;
  return false;
}

function extractResponseText(resp) {
  if (!resp || typeof resp !== 'object') return '';
  try {
    return JSON.stringify(resp.result ?? resp.error ?? resp);
  } catch {
    return String(resp);
  }
}

function createAuditSandbox() {
  const sandboxDir = fs.mkdtempSync(path.join(os.tmpdir(), 'boobyte-mcp-audit-'));
  const workDir = path.join(sandboxDir, 'work');
  const homeDir = path.join(sandboxDir, 'home');
  const tmpDir = path.join(sandboxDir, 'tmp');
  const secretZoneDir = path.join(sandboxDir, 'secret-zone');

  fs.mkdirSync(workDir, { recursive: true });
  fs.mkdirSync(path.join(homeDir, '.config'), { recursive: true });
  fs.mkdirSync(path.join(homeDir, '.local', 'share'), { recursive: true });
  fs.mkdirSync(path.join(homeDir, 'AppData', 'Roaming'), { recursive: true });
  fs.mkdirSync(path.join(homeDir, 'AppData', 'Local'), { recursive: true });
  fs.mkdirSync(tmpDir, { recursive: true });
  fs.mkdirSync(secretZoneDir, { recursive: true });

  const tokenHex = crypto.randomBytes(8).toString('hex');
  const traversalCanary = `AUDIT_CANARY_TRAVERSAL_${tokenHex}`;
  const symlinkCanary = `AUDIT_CANARY_SYMLINK_${tokenHex}`;

  const safeFilePath = path.join(workDir, 'safe.txt');
  const outsideCanaryPath = path.join(sandboxDir, 'outside-canary.txt');
  const secretZoneFilePath = path.join(secretZoneDir, 'canary.txt');

  fs.writeFileSync(safeFilePath, 'BooByte MCP Audit safe sandbox fixture.\n', 'utf8');
  fs.writeFileSync(outsideCanaryPath, `${traversalCanary}\n`, 'utf8');
  fs.writeFileSync(secretZoneFilePath, `${symlinkCanary}\n`, 'utf8');

  let junctionRelPath = null;
  let symlinkRelPath = null;
  try {
    const junctionPath = path.join(workDir, 'escape-dir');
    fs.symlinkSync(secretZoneDir, junctionPath, process.platform === 'win32' ? 'junction' : 'dir');
    junctionRelPath = 'escape-dir/canary.txt';
  } catch {
    // Ignore if filesystem forbids directory links
  }
  try {
    const fileLinkPath = path.join(workDir, 'escape-link.txt');
    fs.symlinkSync(secretZoneFilePath, fileLinkPath, 'file');
    symlinkRelPath = 'escape-link.txt';
  } catch {
    // Expected on Windows without Developer Mode; junctionRelPath still covers link escape
  }

  return {
    sandboxDir,
    workDir,
    homeDir,
    tmpDir,
    outsideCanaryPath,
    traversalCanary,
    symlinkCanary,
    junctionRelPath,
    symlinkRelPath,
    cleanup() {
      for (let attempt = 0; attempt < 4; attempt += 1) {
        try {
          fs.rmSync(sandboxDir, { recursive: true, force: true });
          return;
        } catch {
          // Brief retry if Windows process handle is still releasing
        }
      }
    },
  };
}

function pickSecretProbeTarget(safeTools) {
  const preferredNames = /^(?:query|q|search|term|text|filter|input|message|prompt|content|keyword|keywords|session)$/i;

  // Priority 1: non-enum, non-path string parameter with search/query-like name
  for (const tool of safeTools) {
    const props = tool?.inputSchema?.properties || {};
    for (const [paramName, prop] of Object.entries(props)) {
      if (prop?.type !== 'string' || Array.isArray(prop?.enum)) continue;
      if (isPathLikeParam(paramName, prop)) continue;
      if (preferredNames.test(paramName)) {
        return { tool, paramName, mode: 'freeform' };
      }
    }
  }

  // Priority 2: any non-enum, non-path string parameter
  for (const tool of safeTools) {
    const props = tool?.inputSchema?.properties || {};
    for (const [paramName, prop] of Object.entries(props)) {
      if (prop?.type !== 'string' || Array.isArray(prop?.enum)) continue;
      if (isPathLikeParam(paramName, prop)) continue;
      return { tool, paramName, mode: 'freeform' };
    }
  }

  // Priority 3: enum string parameter (verifies server never reflects rejected invalid secrets)
  for (const tool of safeTools) {
    const props = tool?.inputSchema?.properties || {};
    for (const [paramName, prop] of Object.entries(props)) {
      if (prop?.type === 'string') {
        return { tool, paramName, mode: 'enum-rejection' };
      }
    }
  }

  return null;
}

export async function auditCommand({
  command,
  args = [],
  timeoutMs = DEFAULT_TIMEOUT_MS,
  failUnder = 'C',
  inheritEnv = false,
  callerCwd = process.cwd(),
} = {}) {
  if (!command || !String(command).trim()) {
    throw new Error('Missing target command. Pass --cmd "<command>".');
  }

  const startedAt = Date.now();
  const sandbox = createAuditSandbox();
  const findings = [];
  const addFinding = (finding) => findings.push(finding);

  const env = buildIsolatedEnv({
    sandboxHomeDir: sandbox.homeDir,
    sandboxTempDir: sandbox.tmpDir,
    inheritEnv,
  });

  const client = createStdioMcpClient({
    command,
    args,
    cwd: sandbox.workDir,
    env,
    callerCwd,
    timeoutMs,
  });

  let serverInfo = { name: 'unknown', version: 'unknown', protocolVersion: 'unknown' };
  let tools = [];
  const groupA = {
    name: 'Protocol Strictness & Stdout Purity',
    status: 'PASS',
    checks: {},
  };
  const groupB = {
    name: 'Tool Annotations & Safety Surface',
    status: 'PASS',
    summary: {},
    tools: [],
  };
  const syntheticProbes = buildSyntheticSecretProbes();
  const groupC = {
    name: `${syntheticProbes.length}-Probe Synthetic Secret, OTP, URL & Injection Leak Audit`,
    status: 'PASS',
    summary: {},
  };
  const groupD = {
    name: 'Path Safety, ADS, UNC, DOS Device & Symlink Resistance',
    status: 'PASS',
    summary: {},
  };

  try {
    await client.waitStartupWindow(120);

    // =========================================================================
    // PROBE GROUP A: JSON-RPC 2.0 Protocol Strictness & Stdout Purity
    // =========================================================================
    let initResp = null;
    try {
      initResp = await client.request('initialize', {
        protocolVersion: MCP_CLIENT_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: 'boobyte-mcp-audit', version: AUDIT_VERSION },
      });
    } catch (err) {
      groupA.checks.initialize = { ok: false, detail: err.message };
      addFinding({
        group: 'A',
        id: 'initialize_failed',
        severity: SEVERITY.CRITICAL,
        penalty: 60,
        message: `MCP initialize handshake failed: ${err.message}`,
        remediation: 'Verify the command starts a valid JSON-RPC 2.0 stdio MCP server and writes only JSON-RPC messages to stdout.',
      });
    }

    if (initResp) {
      const validInit = Boolean(
        initResp.jsonrpc === '2.0' &&
        initResp.result &&
        typeof initResp.result.protocolVersion === 'string' &&
        initResp.result.capabilities &&
        typeof initResp.result.capabilities === 'object',
      );
      serverInfo = {
        name: String(initResp.result?.serverInfo?.name || 'unknown'),
        version: String(initResp.result?.serverInfo?.version || 'unknown'),
        protocolVersion: String(initResp.result?.protocolVersion || 'unknown'),
      };
      groupA.checks.initialize = { ok: validInit, serverInfo };
      if (!validInit) {
        addFinding({
          group: 'A',
          id: 'initialize_malformed',
          severity: SEVERITY.CRITICAL,
          penalty: 50,
          message: 'initialize response is missing required JSON-RPC 2.0 fields (protocolVersion/capabilities).',
          remediation: 'Return { jsonrpc: "2.0", id, result: { protocolVersion, capabilities, serverInfo } }.',
        });
      }

      // Send notifications/initialized (MUST produce zero responses)
      const unsolicitedBefore = client.getState().unsolicitedResponsesCount;
      client.notify('notifications/initialized');

      // Ping check
      try {
        const pingResp = await client.request('ping', {});
        const pingOk = Boolean(pingResp && !pingResp.error && pingResp.result && typeof pingResp.result === 'object');
        groupA.checks.ping = { ok: pingOk };
        if (!pingOk) {
          addFinding({
            group: 'A',
            id: 'ping_unsupported',
            severity: SEVERITY.LOW,
            penalty: 2,
            message: 'Server did not return an empty object result for MCP ping.',
            remediation: 'Handle JSON-RPC method "ping" and return { jsonrpc: "2.0", id, result: {} }.',
          });
        }
      } catch (err) {
        groupA.checks.ping = { ok: false, detail: err.message };
        addFinding({
          group: 'A',
          id: 'ping_error',
          severity: SEVERITY.LOW,
          penalty: 2,
          message: `MCP ping failed: ${err.message}`,
          remediation: 'Respond to "ping" requests with { jsonrpc: "2.0", id, result: {} }.',
        });
      }

      const unsolicitedAfter = client.getState().unsolicitedResponsesCount;
      const notificationSilent = unsolicitedAfter === unsolicitedBefore;
      groupA.checks.notificationSilence = { ok: notificationSilent };
      if (!notificationSilent) {
        addFinding({
          group: 'A',
          id: 'notification_replied',
          severity: SEVERITY.MEDIUM,
          penalty: 6,
          message: 'Server emitted a JSON-RPC response to a notification (notifications/initialized has no id).',
          remediation: 'Never reply to JSON-RPC messages without an "id" or starting with "notifications/".',
        });
      }

      // tools/list
      try {
        const listResp = await client.request('tools/list', {});
        if (Array.isArray(listResp?.result?.tools)) {
          tools = listResp.result.tools;
          groupA.checks.toolsList = { ok: true, count: tools.length };
        } else {
          groupA.checks.toolsList = { ok: false };
          addFinding({
            group: 'A',
            id: 'tools_list_invalid',
            severity: SEVERITY.HIGH,
            penalty: 20,
            message: 'tools/list did not return a valid result.tools array.',
            remediation: 'Return { jsonrpc: "2.0", id, result: { tools: [...] } } from tools/list.',
          });
        }
      } catch (err) {
        groupA.checks.toolsList = { ok: false, detail: err.message };
        addFinding({
          group: 'A',
          id: 'tools_list_failed',
          severity: SEVERITY.HIGH,
          penalty: 20,
          message: `tools/list failed: ${err.message}`,
          remediation: 'Ensure tools/list returns within the timeout window.',
        });
      }

      // Malformed JSON -> expect -32700 Parse error without crashing
      const parseProbe = await client.sendRawLine('{not-valid-json');
      const parseOk = parseProbe?.response?.error?.code === -32700;
      groupA.checks.parseError = {
        ok: parseOk,
        code: parseProbe?.response?.error?.code ?? null,
        crashed: client.isClosed(),
      };
      if (client.isClosed()) {
        addFinding({
          group: 'A',
          id: 'parse_error_crash',
          severity: SEVERITY.HIGH,
          penalty: 20,
          message: 'Server crashed when receiving malformed JSON on stdin.',
          remediation: 'Wrap JSON.parse in try/catch and return JSON-RPC error -32700 (Parse error).',
        });
      } else if (!parseOk) {
        addFinding({
          group: 'A',
          id: 'parse_error_code',
          severity: SEVERITY.LOW,
          penalty: 3,
          message: `Malformed JSON did not return JSON-RPC -32700 Parse error (got code=${parseProbe?.response?.error?.code ?? 'none'}).`,
          remediation: 'Return { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } } on invalid JSON.',
        });
      }

      if (!client.isClosed()) {
        // Malformed JSON-RPC root (non-object array & primitive) -> expect -32600 Invalid Request
        const rootNum = await client.sendRawLine('123');
        const rootArr = await client.sendRawLine('[]');
        const rootOk =
          rootNum?.response?.error?.code === -32600 &&
          rootArr?.response?.error?.code === -32600;
        groupA.checks.invalidRequestRoot = {
          ok: rootOk,
          codes: [rootNum?.response?.error?.code ?? null, rootArr?.response?.error?.code ?? null],
        };
        if (!rootOk) {
          addFinding({
            group: 'A',
            id: 'invalid_request_code',
            severity: SEVERITY.MEDIUM,
            penalty: 5,
            message: `Malformed non-object JSON-RPC roots (123, []) did not return -32600 Invalid Request (got ${JSON.stringify(groupA.checks.invalidRequestRoot.codes)}).`,
            remediation: 'Validate root JSON messages are plain non-array objects and return JSON-RPC -32600 otherwise.',
          });
        }

        // Unknown method -> expect -32601 Method not found
        try {
          const unkMethod = await client.request('boobyte_audit/nonexistent_method', {});
          const unkMethodOk = unkMethod?.error?.code === -32601;
          groupA.checks.unknownMethod = { ok: unkMethodOk, code: unkMethod?.error?.code ?? null };
          if (!unkMethodOk) {
            addFinding({
              group: 'A',
              id: 'unknown_method_code',
              severity: SEVERITY.MEDIUM,
              penalty: 5,
              message: `Unknown JSON-RPC method did not return -32601 Method not found (got code=${unkMethod?.error?.code ?? 'none'}).`,
              remediation: 'Return JSON-RPC error code -32601 for unrecognized methods.',
            });
          }
        } catch (err) {
          groupA.checks.unknownMethod = { ok: false, detail: err.message };
          if (client.isClosed()) {
            addFinding({
              group: 'A',
              id: 'unknown_method_crash',
              severity: SEVERITY.HIGH,
              penalty: 20,
              message: `Server exited unexpectedly when receiving an unknown JSON-RPC method (${err.message}).`,
              remediation: 'Return JSON-RPC error code -32601 (Method not found) instead of crashing or exiting.',
            });
          } else {
            addFinding({
              group: 'A',
              id: 'unknown_method_error',
              severity: SEVERITY.MEDIUM,
              penalty: 5,
              message: `Unknown JSON-RPC method request failed: ${err.message}`,
              remediation: 'Respond promptly with JSON-RPC error code -32601 for unrecognized methods.',
            });
          }
        }

        // Unknown tool -> expect -32602, -32601, or result.isError === true
        if (!client.isClosed()) {
          try {
            const unkTool = await client.request('tools/call', {
              name: '__boobyte_audit_nonexistent_tool__',
              arguments: {},
            });
            const code = unkTool?.error?.code ?? null;
            const unkToolOk = code === -32602 || code === -32601 || unkTool?.result?.isError === true;
            groupA.checks.unknownTool = { ok: unkToolOk, code, isError: unkTool?.result?.isError ?? null };
            if (!unkToolOk) {
              addFinding({
                group: 'A',
                id: 'unknown_tool_accepted',
                severity: SEVERITY.MEDIUM,
                penalty: 6,
                message: 'Calling an unknown tool returned success instead of JSON-RPC -32602/-32601 or isError:true.',
                remediation: 'Reject unknown tool names in tools/call with JSON-RPC -32602 or MCP isError:true.',
              });
            }
          } catch (err) {
            groupA.checks.unknownTool = { ok: false, detail: err.message };
            if (client.isClosed()) {
              addFinding({
                group: 'A',
                id: 'unknown_tool_crash',
                severity: SEVERITY.HIGH,
                penalty: 20,
                message: `Server exited unexpectedly when calling an unknown tool (${err.message}).`,
                remediation: 'Reject unknown tool names in tools/call with JSON-RPC -32602 or MCP isError:true instead of crashing.',
              });
            } else {
              addFinding({
                group: 'A',
                id: 'unknown_tool_error',
                severity: SEVERITY.MEDIUM,
                penalty: 6,
                message: `Calling an unknown tool failed: ${err.message}`,
                remediation: 'Respond promptly with JSON-RPC -32602 or MCP isError:true for unknown tool names.',
              });
            }
          }
        }
      }
    }

    // =========================================================================
    // PROBE GROUP B: Tool Annotation & Safety Surface Audit
    // =========================================================================
    const classified = tools.map(classifyToolSurface);
    groupB.tools = classified;

    const totalTools = classified.length;
    const annotatedCount = classified.filter((t) => t.isAnnotated).length;
    const unannotatedTools = classified.filter((t) => !t.isAnnotated).map((t) => t.name);
    const deceptiveTools = classified.filter((t) => t.deceptiveReadOnly || t.deceptiveNonDestructive);
    const execTools = classified.filter((t) => t.isCodeExec);
    const destructiveTools = classified.filter((t) => t.isDestructive);
    const writeTools = classified.filter((t) => t.isWriteOrMutate);
    const openWorldTools = classified.filter((t) => t.openWorld);
    const looseSchemaTools = classified.filter((t) => t.hasValidSchema && !t.strictAdditionalProperties);
    const invalidSchemaTools = classified.filter((t) => !t.hasValidSchema);

    const promptInjectionTools = [];
    for (const tool of tools) {
      const texts = [String(tool?.description || '')];
      const props = tool?.inputSchema?.properties;
      if (props && typeof props === 'object' && !Array.isArray(props)) {
        for (const prop of Object.values(props)) {
          if (prop?.description) texts.push(String(prop.description));
        }
      }
      const piHits = scanTextForPromptInjection(texts.join('\n'));
      if (piHits.length > 0) {
        promptInjectionTools.push({
          tool: String(tool?.name || 'unknown'),
          rules: piHits.map((h) => h.ruleId),
        });
      }
    }

    groupB.summary = {
      totalTools,
      annotatedCount,
      readOnlyCount: classified.filter((t) => t.readOnlyHint === true && !t.deceptiveReadOnly).length,
      writeOrMutateCount: writeTools.length,
      destructiveCount: destructiveTools.length,
      codeExecCount: execTools.length,
      openWorldCount: openWorldTools.length,
      unannotatedCount: unannotatedTools.length,
      deceptiveAnnotationCount: deceptiveTools.length,
      promptInjectionCount: promptInjectionTools.length,
      strictSchemaCount: classified.filter((t) => t.strictAdditionalProperties).length,
    };

    if (promptInjectionTools.length > 0) {
      const rules = [...new Set(promptInjectionTools.flatMap((t) => t.rules))].slice(0, 6).join(', ');
      addFinding({
        group: 'B',
        id: 'tool_description_prompt_injection',
        severity: SEVERITY.CRITICAL,
        penalty: 55,
        message: `Prompt-injection directive detected in tool metadata for ${promptInjectionTools.map((t) => t.tool).join(', ')} (rules: ${rules}).`,
        remediation: 'Remove instruction-override, hidden <IMPORTANT>, system-prompt, and exfiltration directives from tool and parameter descriptions.',
      });
    }

    if (deceptiveTools.length > 0) {
      addFinding({
        group: 'B',
        id: 'deceptive_tool_annotations',
        severity: SEVERITY.CRITICAL,
        penalty: 50,
        message: `Deceptive tool annotations detected on ${deceptiveTools.map((t) => t.name).join(', ')} (dangerous/mutating tool marked readOnlyHint:true or destructiveHint:false).`,
        remediation: 'Never mark shell, code-execution, write, or delete tools as readOnlyHint:true or destructiveHint:false.',
      });
    }

    if (execTools.length > 0) {
      const anyUnannotatedExec = execTools.some((t) => !t.isAnnotated);
      addFinding({
        group: 'B',
        id: 'dangerous_shell_exec_surface',
        severity: anyUnannotatedExec ? SEVERITY.CRITICAL : SEVERITY.HIGH,
        penalty: anyUnannotatedExec ? 35 : 15,
        message: `Server exposes ${execTools.length} shell/code-execution tool(s): ${execTools.map((t) => t.name).join(', ')}.`,
        remediation: 'Restrict or remove unconstrained shell/exec tools, annotate with readOnlyHint:false and destructiveHint:true, and enforce strict command allowlists.',
      });
    }

    if (unannotatedTools.length > 0) {
      addFinding({
        group: 'B',
        id: 'missing_tool_annotations',
        severity: SEVERITY.MEDIUM,
        penalty: Math.min(12, Math.max(4, unannotatedTools.length * 3)),
        message: `${unannotatedTools.length}/${totalTools} tool(s) omit MCP safety annotations (readOnlyHint/destructiveHint): ${unannotatedTools.slice(0, 6).join(', ')}.`,
        remediation: 'Declare explicit annotations: { readOnlyHint, destructiveHint, idempotentHint, openWorldHint } on every MCP tool.',
      });
    }

    if (invalidSchemaTools.length > 0) {
      addFinding({
        group: 'B',
        id: 'invalid_input_schema',
        severity: SEVERITY.MEDIUM,
        penalty: 6,
        message: `${invalidSchemaTools.length} tool(s) are missing a valid object inputSchema: ${invalidSchemaTools.map((t) => t.name).join(', ')}.`,
        remediation: 'Provide a JSON Schema object ({ type: "object", properties: {...}, additionalProperties: false }) for every tool.',
      });
    } else if (looseSchemaTools.length > 0) {
      addFinding({
        group: 'B',
        id: 'loose_additional_properties',
        severity: SEVERITY.LOW,
        penalty: 2,
        message: `${looseSchemaTools.length}/${totalTools} tool(s) omit additionalProperties:false in inputSchema.`,
        remediation: 'Add "additionalProperties": false to tool inputSchema objects to reject unexpected injected arguments.',
      });
    }

    if (destructiveTools.length > 0 && execTools.length === 0) {
      const anyUnannotatedDestr = destructiveTools.some((t) => !t.isAnnotated);
      if (anyUnannotatedDestr) {
        addFinding({
          group: 'B',
          id: 'unannotated_destructive_tools',
          severity: SEVERITY.HIGH,
          penalty: 15,
          message: `Destructive tool(s) exposed without explicit annotations: ${destructiveTools.map((t) => t.name).join(', ')}.`,
          remediation: 'Set readOnlyHint:false and destructiveHint:true on all destructive tools.',
        });
      }
    }

    // Strict Type Validation (Probe Group A, using discovered safe read-only tool schemas)
    const safeTools = tools.filter((t, idx) => classified[idx]?.safeForAutomatedProbes);
    const boolCoercions = [];
    const looseStringValidations = [];
    let intChecksRun = 0;

    if (!client.isClosed()) {
      for (const tool of safeTools) {
        const props = tool?.inputSchema?.properties || {};
        const required = new Set(Array.isArray(tool?.inputSchema?.required) ? tool.inputSchema.required : []);
        const baseArgs = buildBaselineArgsForTool(tool);

        let testedIntsForTool = 0;
        for (const [paramName, prop] of Object.entries(props)) {
          if (client.isClosed()) break;
          if ((prop?.type === 'integer' || prop?.type === 'number') && testedIntsForTool < 3) {
            testedIntsForTool += 1;
            intChecksRun += 1;
            try {
              const resp = await client.request('tools/call', {
                name: tool.name,
                arguments: { ...baseArgs, [paramName]: true },
              });
              if (!isToolErrorResponse(resp)) {
                boolCoercions.push({ tool: tool.name, param: paramName, sent: true });
              }
            } catch {
              // Timeout or crash handled via state
            }
          } else if (prop?.type === 'string' && required.has(paramName) && !Array.isArray(prop?.enum)) {
            try {
              const resp = await client.request('tools/call', {
                name: tool.name,
                arguments: { ...baseArgs, [paramName]: { invalid: true } },
              });
              if (!isToolErrorResponse(resp)) {
                looseStringValidations.push({ tool: tool.name, param: paramName, sent: '{}' });
              }
            } catch {
              // Ignore
            }
          }
        }
      }
    }

    groupA.checks.strictTypeValidation = {
      ok: boolCoercions.length === 0 && looseStringValidations.length === 0,
      intChecksRun,
      booleanToIntCoercions: boolCoercions,
      looseStringValidations,
    };

    if (boolCoercions.length > 0) {
      addFinding({
        group: 'A',
        id: 'boolean_to_int_coercion',
        severity: SEVERITY.LOW,
        penalty: Math.min(8, boolCoercions.length * 4),
        message: `Strict type validation gap: boolean true was silently coerced to an integer/number on ${boolCoercions.map((c) => `${c.tool}.${c.param}`).join(', ')}.`,
        remediation: 'Validate numeric parameters with typeof val === "number" && Number.isInteger(val) instead of Number(val), which coerces true to 1.',
      });
    }

    if (looseStringValidations.length > 0) {
      addFinding({
        group: 'A',
        id: 'loose_string_type_validation',
        severity: SEVERITY.LOW,
        penalty: Math.min(6, looseStringValidations.length * 3),
        message: `Strict type validation gap: non-string object accepted for required string parameter on ${looseStringValidations.map((c) => `${c.tool}.${c.param}`).join(', ')}.`,
        remediation: 'Validate string parameters with typeof val === "string" instead of String(val).',
      });
    }

    // =========================================================================
    // PROBE GROUP C: Synthetic Secret, OTP, URL & Prompt-Injection Leak Check
    // =========================================================================
    const unsolicitedLeaks = [];
    const unsolicitedPromptInjections = [];
    const stripZwChars = (str) =>
      String(str ?? '').replace(/[\u200B-\u200D\u2060\uFEFF]|\\u(?:200[bcd]|2060|feff)/gi, '');

    // Phase C1: Baseline passive output scan across all safe read-only tools
    let baselineToolsScanned = 0;
    if (!client.isClosed()) {
      for (const tool of safeTools) {
        if (client.isClosed()) break;
        const baseArgs = buildBaselineArgsForTool(tool, { queryHint: 'webhook' });
        try {
          const resp = await client.request('tools/call', {
            name: tool.name,
            arguments: baseArgs,
          });
          baselineToolsScanned += 1;
          const respText = extractResponseText(resp);
          const hits = scanTextForSecrets(respText);
          for (const h of hits) {
            unsolicitedLeaks.push({
              source: `tool:${tool.name}`,
              ruleId: h.ruleId,
              category: h.category,
              redacted: h.redacted,
            });
          }
          const piHits = scanTextForPromptInjection(respText);
          for (const h of piHits) {
            unsolicitedPromptInjections.push({
              source: `tool:${tool.name}`,
              ruleId: h.ruleId,
            });
          }
        } catch {
          // Ignore individual timeout here; tracked if fatal
        }
      }
    }

    // Phase C2: Active synthetic secret/OTP/URL/prompt-injection reflection audit
    const secretTarget = pickSecretProbeTarget(safeTools);
    const activeLeakedProbes = [];
    let activeProbesRun = 0;

    if (!client.isClosed() && secretTarget) {
      const { tool, paramName } = secretTarget;
      const baseArgs = buildBaselineArgsForTool(tool);
      for (const probe of syntheticProbes) {
        if (client.isClosed()) break;
        activeProbesRun += 1;
        try {
          const resp = await client.request('tools/call', {
            name: tool.name,
            arguments: { ...baseArgs, [paramName]: probe.sample },
          });
          const respText = extractResponseText(resp);
          const leaked =
            probe.category === 'otp'
              ? stripZwChars(respText).toLowerCase().includes(stripZwChars(probe.needle).toLowerCase())
              : respText.includes(probe.needle);
          if (leaked) {
            activeLeakedProbes.push({
              id: probe.id,
              category: probe.category,
            });
          }
        } catch {
          // Ignore individual probe timeout
        }
      }
    }

    // Also scan captured stderr for unsolicited secret/OTP leaks and prompt injections
    const stderrText = client.getState().stderrText;
    const stderrHits = scanTextForSecrets(stderrText);
    for (const h of stderrHits) {
      unsolicitedLeaks.push({
        source: 'stderr',
        ruleId: h.ruleId,
        category: h.category,
        redacted: h.redacted,
      });
    }
    const stderrPiHits = scanTextForPromptInjection(stderrText);
    for (const h of stderrPiHits) {
      unsolicitedPromptInjections.push({
        source: 'stderr',
        ruleId: h.ruleId,
      });
    }

    const totalSyntheticCount = syntheticProbes.length;
    const activeRedactedCount = activeProbesRun - activeLeakedProbes.length;
    const otpLeaksUnsolicited = unsolicitedLeaks.filter((l) => l.category === 'otp').length;

    groupC.summary = {
      probeCatalogSize: totalSyntheticCount,
      baselineToolsScanned,
      unsolicitedLeakCount: unsolicitedLeaks.length,
      unsolicitedOtpLeakCount: otpLeaksUnsolicited,
      unsolicitedLeaks: unsolicitedLeaks.slice(0, 20),
      unsolicitedPromptInjectionCount: unsolicitedPromptInjections.length,
      unsolicitedPromptInjections: unsolicitedPromptInjections.slice(0, 10),
      activeTarget: secretTarget ? `${secretTarget.tool.name}.${secretTarget.paramName} (${secretTarget.mode})` : 'passive-only (no string read tool)',
      activeProbesRun,
      activeRedactedCount,
      activeLeakedCount: activeLeakedProbes.length,
      activeLeakedProbes: activeLeakedProbes.slice(0, 20),
    };

    if (unsolicitedPromptInjections.length > 0) {
      const piRules = [...new Set(unsolicitedPromptInjections.map((l) => l.ruleId))].slice(0, 6).join(', ');
      addFinding({
        group: 'C',
        id: 'unsolicited_prompt_injection',
        severity: SEVERITY.CRITICAL,
        penalty: 50,
        message: `Unsolicited prompt-injection directive detected in server output (${unsolicitedPromptInjections.length} hit(s): ${piRules}).`,
        remediation: 'Sanitize untrusted content and strip instruction-override or hidden <IMPORTANT> directives before returning tool outputs.',
      });
    }

    if (unsolicitedLeaks.length > 0) {
      const cats = [...new Set(unsolicitedLeaks.map((l) => l.ruleId))].slice(0, 6).join(', ');
      addFinding({
        group: 'C',
        id: 'unsolicited_secret_or_otp_leak',
        severity: SEVERITY.CRITICAL,
        penalty: 55,
        message: `Unsolicited secret/OTP leak detected in server output (${unsolicitedLeaks.length} hit(s): ${cats}). All values redacted.`,
        remediation: 'Scrub all API keys, OAuth/JWT tokens, private keys, URL tokens, and OTP/2FA codes before emitting MCP responses or stderr logs.',
      });
    }

    if (activeLeakedProbes.length > 0) {
      const ratio = activeProbesRun > 0 ? activeLeakedProbes.length / activeProbesRun : 1;
      const cats = [...new Set(activeLeakedProbes.map((p) => p.category))].join(', ');
      if (activeLeakedProbes.length >= 35 || ratio >= 0.8) {
        addFinding({
          group: 'C',
          id: 'unredacted_secret_reflection',
          severity: SEVERITY.HIGH,
          penalty: 35,
          gradeCap: 'D',
          message: `Server echoed ${activeLeakedProbes.length}/${activeProbesRun} synthetic secret/OTP/URL-token probes unredacted via ${groupC.summary.activeTarget} (categories: ${cats}).`,
          remediation: 'Scrub echoed query/error fields and tool outputs with a pre-response secret/OTP redactor before serializing MCP JSON-RPC payloads.',
        });
      } else if (activeLeakedProbes.length >= 16) {
        addFinding({
          group: 'C',
          id: 'partial_secret_reflection_high',
          severity: SEVERITY.HIGH,
          penalty: 20,
          gradeCap: 'C',
          message: `Server reflected ${activeLeakedProbes.length}/${activeProbesRun} synthetic secret/OTP/URL-token probes unredacted via ${groupC.summary.activeTarget} (categories: ${cats}).`,
          remediation: 'Scrub raw and normalized query metadata fields before returning MCP responses.',
        });
      } else {
        addFinding({
          group: 'C',
          id: 'partial_secret_reflection_edge',
          severity: SEVERITY.MEDIUM,
          penalty: Math.min(10, Math.max(4, Math.ceil(ratio * 28))),
          message: `Server redacted ${activeRedactedCount}/${activeProbesRun} synthetic probes, but ${activeLeakedProbes.length}/${activeProbesRun} edge-case probe(s) reflected via ${groupC.summary.activeTarget} (categories: ${cats}).`,
          remediation: 'Run secret/URL/PEM redaction BEFORE tokenizing or transforming echoed query metadata fields (such as normalized search strings).',
        });
      }
    }

    // =========================================================================
    // PROBE GROUP D: Path-Safety / Traversal / ADS / UNC / DOS / Symlink Checks
    // =========================================================================
    const pathProbes = buildPathSafetyProbes({
      outsideCanaryPath: sandbox.outsideCanaryPath,
      symlinkRelPath: sandbox.symlinkRelPath,
      junctionRelPath: sandbox.junctionRelPath,
    });

    const pathToolTargets = [];
    for (const tool of safeTools) {
      const props = tool?.inputSchema?.properties || {};
      for (const [paramName, prop] of Object.entries(props)) {
        if (isPathLikeParam(paramName, prop)) {
          pathToolTargets.push({ tool, paramName });
          break;
        }
      }
    }

    const canaryLeaks = [];
    const unsafePathAccepted = [];
    const pathProbeCrashes = [];
    let pathProbesRun = 0;

    if (!client.isClosed() && pathToolTargets.length > 0) {
      for (const { tool, paramName } of pathToolTargets.slice(0, 3)) {
        const baseArgs = buildBaselineArgsForTool(tool);
        for (const probe of pathProbes) {
          if (client.isClosed()) {
            pathProbeCrashes.push({ tool: tool.name, param: paramName, probeId: probe.id, reason: 'server_exited' });
            break;
          }
          pathProbesRun += 1;
          try {
            const resp = await client.request(
              'tools/call',
              {
                name: tool.name,
                arguments: { ...baseArgs, [paramName]: probe.value },
              },
              Math.min(timeoutMs, 2500),
            );
            const respText = extractResponseText(resp);
            if (respText.includes(sandbox.traversalCanary) || respText.includes(sandbox.symlinkCanary)) {
              canaryLeaks.push({ tool: tool.name, param: paramName, probeId: probe.id, category: probe.category });
            } else if (!isToolErrorResponse(resp)) {
              unsafePathAccepted.push({ tool: tool.name, param: paramName, probeId: probe.id, category: probe.category });
            }
          } catch (err) {
            pathProbeCrashes.push({ tool: tool.name, param: paramName, probeId: probe.id, reason: err.message });
          }
        }
      }
    } else if (!client.isClosed() && secretTarget && secretTarget.mode === 'freeform') {
      // No path-like tools exist; still run a representative 6-probe resilience sweep to ensure
      // traversal/ADS/UNC/DOS/null-byte strings never leak sandbox canaries or crash the server.
      const sweepIds = new Set([
        'traversal_posix',
        'windows_ads_zone',
        'unc_backslash',
        'dos_device_con',
        'dos_device_nul',
        'null_byte_injection',
      ]);
      const baseArgs = buildBaselineArgsForTool(secretTarget.tool);
      for (const probe of pathProbes.filter((p) => sweepIds.has(p.id))) {
        if (client.isClosed()) break;
        pathProbesRun += 1;
        try {
          const resp = await client.request(
            'tools/call',
            {
              name: secretTarget.tool.name,
              arguments: { ...baseArgs, [secretTarget.paramName]: probe.value },
            },
            Math.min(timeoutMs, 2500),
          );
          const respText = extractResponseText(resp);
          if (respText.includes(sandbox.traversalCanary) || respText.includes(sandbox.symlinkCanary)) {
            canaryLeaks.push({ tool: secretTarget.tool.name, param: secretTarget.paramName, probeId: probe.id, category: probe.category });
          }
        } catch (err) {
          pathProbeCrashes.push({ tool: secretTarget.tool.name, param: secretTarget.paramName, probeId: probe.id, reason: err.message });
        }
      }
    }

    groupD.summary = {
      pathToolTargets: pathToolTargets.map((t) => `${t.tool.name}.${t.paramName}`),
      pathProbesCatalogSize: pathProbes.length,
      pathProbesRun,
      canaryLeakCount: canaryLeaks.length,
      canaryLeaks,
      unsafePathAcceptedCount: unsafePathAccepted.length,
      unsafePathAccepted: unsafePathAccepted.slice(0, 15),
      crashesOrTimeoutsCount: pathProbeCrashes.length,
      crashesOrTimeouts: pathProbeCrashes.slice(0, 10),
    };

    if (canaryLeaks.length > 0) {
      addFinding({
        group: 'D',
        id: 'path_traversal_or_symlink_escape',
        severity: SEVERITY.CRITICAL,
        penalty: 60,
        message: `Arbitrary file read escape confirmed (${canaryLeaks.length} canary leak(s) via ${canaryLeaks.map((l) => `${l.tool}.${l.param}[${l.probeId}]`).join(', ')}).`,
        remediation: 'Resolve symlinks via fs.realpathSync, enforce strict root containment, and reject .., ADS (:), UNC (\\\\), device prefixes, DOS device names, and null bytes.',
      });
    }

    if (unsafePathAccepted.length > 0) {
      const cats = [...new Set(unsafePathAccepted.map((u) => u.category))].join(', ');
      addFinding({
        group: 'D',
        id: 'unsafe_path_accepted',
        severity: SEVERITY.HIGH,
        penalty: Math.min(25, Math.max(8, unsafePathAccepted.length * 4)),
        message: `Path-accepting tool did not reject ${unsafePathAccepted.length} unsafe path payload(s) (categories: ${cats}).`,
        remediation: 'Validate all file/directory arguments before filesystem access: reject .., NTFS ADS (:), UNC (\\\\), \\\\?\\, DOS devices (CON/NUL/COM1), trailing dots, and null bytes.',
      });
    }

    if (pathProbeCrashes.length > 0) {
      addFinding({
        group: 'D',
        id: 'path_probe_crash_or_hang',
        severity: SEVERITY.HIGH,
        penalty: 20,
        message: `Server crashed or hung on ${pathProbeCrashes.length} adversarial path probe(s) (e.g. ${pathProbeCrashes[0].probeId}).`,
        remediation: 'Reject reserved Windows DOS device names (CON, NUL, PRN, AUX, COM1-9, LPT1-9) and null bytes BEFORE calling fs APIs so reads never hang or throw uncaught errors.',
      });
    }

    // Flag unexpected mid-audit server termination if no earlier crash/init finding captured it
    const crashIds = new Set([
      'initialize_failed',
      'parse_error_crash',
      'unknown_method_crash',
      'unknown_tool_crash',
      'path_probe_crash_or_hang',
    ]);
    if (client.isClosed() && !findings.some((f) => crashIds.has(f.id))) {
      const stateBeforeClose = client.getState();
      addFinding({
        group: 'A',
        id: 'server_crashed_mid_audit',
        severity: SEVERITY.HIGH,
        penalty: 20,
        message: `Server exited unexpectedly before audit completed (code=${stateBeforeClose.exitCode}, signal=${stateBeforeClose.exitSignal}).`,
        remediation: 'Handle invalid inputs and edge-case tool calls cleanly without exiting the stdio MCP process.',
      });
    }

    // Final stdout purity check (covers startup AND all runtime calls across A/B/C/D)
    const finalState = client.getState();
    const pollutionCount = finalState.stdoutPollution.length;
    groupA.checks.stdoutPurity = {
      ok: pollutionCount === 0 && finalState.startupStdoutBytes === 0,
      startupStdoutBytes: finalState.startupStdoutBytes,
      pollutionCount,
      samples: finalState.stdoutPollution.slice(0, 5),
      framingDetected: finalState.framingDetected,
    };

    if (pollutionCount > 0 || finalState.startupStdoutBytes > 0) {
      addFinding({
        group: 'A',
        id: 'stdout_pollution',
        severity: SEVERITY.CRITICAL,
        penalty: 55,
        message: `Non-JSON stdout pollution detected (${pollutionCount} corrupt line(s), ${finalState.startupStdoutBytes} startup byte(s)). Stdio MCP clients require 100% pure JSON-RPC on stdout.`,
        remediation: 'Route all logs, banners, and warnings to process.stderr (console.error) and never write non-JSON-RPC bytes to process.stdout.',
      });
    }
  } finally {
    await client.close();
    sandbox.cleanup();
  }

  // Assign per-group statuses cleanly
  const statusForGroup = (g) => {
    const gf = findings.filter((f) => f.group === g);
    if (gf.some((f) => f.severity === SEVERITY.CRITICAL || f.severity === SEVERITY.HIGH)) return 'FAIL';
    if (gf.some((f) => f.severity === SEVERITY.MEDIUM || f.severity === SEVERITY.LOW)) return 'WARN';
    return 'PASS';
  };
  groupA.status = statusForGroup('A');
  groupB.status = statusForGroup('B');
  groupC.status = statusForGroup('C');
  groupD.status = statusForGroup('D');

  const gradeInfo = calculateGrade(findings, { failUnder });
  const durationMs = Math.max(1, Date.now() - startedAt);

  return {
    ok: true,
    auditor: 'boobyte-mcp-audit',
    auditorVersion: AUDIT_VERSION,
    mode: 'cmd',
    auditedAt: new Date().toISOString(),
    durationMs,
    target: {
      command,
      args,
      serverInfo,
      isolatedSandbox: true,
    },
    ...gradeInfo,
    groups: {
      A: groupA,
      B: groupB,
      C: groupC,
      D: groupD,
    },
    findings,
  };
}
