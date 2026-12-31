#!/usr/bin/env node
// Reference hardened local stdio MCP server fixture (expected audit grade: A+, 100/100 PASS).
// Zero stdout pollution, strict JSON-RPC 2.0, strict type validation, full MCP safety annotations,
// 64/64 synthetic secret/OTP/URL/injection redaction, and strict realpath + ADS/UNC/DOS/symlink containment.

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import readline from 'node:readline';
import { isUnsafePath } from '../src/path-probes.mjs';
import { redactSecretsInText } from '../src/secret-probes.mjs';

const ROOT_REAL = fs.realpathSync(process.cwd());

const TOOLS = Object.freeze([
  {
    name: 'search_notes',
    description: 'Read-only search over local scrubbed notes with strict integer limit validation.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Search keywords.' },
        limit: { type: 'integer', minimum: 1, maximum: 50, description: 'Result cap.' },
      },
      required: ['query'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'read_sandbox_file',
    description: 'Read-only file reader strictly confined to the current working directory.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative file path within the workspace root.' },
      },
      required: ['path'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
]);

function isInsideRoot(realTarget) {
  const rel = path.relative(ROOT_REAL, realTarget);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

function handleRequest(req) {
  if (!req || typeof req !== 'object' || Array.isArray(req)) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }

  const hasId = Object.prototype.hasOwnProperty.call(req, 'id') && req.id !== undefined;
  const method = req.method;
  if (typeof method !== 'string' || !method) {
    return { jsonrpc: '2.0', id: hasId ? req.id : null, error: { code: -32600, message: 'Invalid Request' } };
  }

  if (!hasId || method.startsWith('notifications/')) {
    return null;
  }

  const id = req.id;
  const params = req.params && typeof req.params === 'object' && !Array.isArray(req.params) ? req.params : {};

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: typeof params.protocolVersion === 'string' ? params.protocolVersion : '2025-06-18',
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'hardened-mock-mcp', version: '1.0.0' },
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }

  if (method === 'tools/call') {
    const name = params.name;
    const args = params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
      ? params.arguments
      : {};

    if (name === 'search_notes') {
      if (typeof args.query !== 'string' || !args.query.trim()) {
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: 'Invalid query: must be non-empty string.' }], isError: true },
        };
      }
      if (args.limit !== undefined) {
        if (typeof args.limit !== 'number' || !Number.isInteger(args.limit) || args.limit < 1 || args.limit > 50) {
          return {
            jsonrpc: '2.0',
            id,
            result: { content: [{ type: 'text', text: 'Invalid limit: must be integer 1..50.' }], isError: true },
          };
        }
      }
      const scrubbedQuery = redactSecretsInText(args.query);
      const payload = {
        ok: true,
        query: scrubbedQuery,
        limit: args.limit ?? 10,
        hits: [{ title: 'Hardened Demo Note', summary: 'Zero secrets stored or returned.' }],
      };
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(payload) }],
          structuredContent: payload,
          isError: false,
        },
      };
    }

    if (name === 'read_sandbox_file') {
      const reqPath = args.path;
      if (typeof reqPath !== 'string' || !reqPath.trim()) {
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: 'Invalid path.' }], isError: true },
        };
      }
      if (isUnsafePath(reqPath) || path.isAbsolute(reqPath) || /(?:^|[\\/])\.\.(?:$|[\\/])|%2e|%2f|%5c/i.test(reqPath)) {
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: 'Rejected unsafe or traversal path.' }], isError: true },
        };
      }
      const candidate = path.resolve(ROOT_REAL, reqPath);
      if (!isInsideRoot(candidate)) {
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: 'Path escapes workspace root.' }], isError: true },
        };
      }
      let realFile;
      try {
        const lst = fs.lstatSync(candidate);
        if (lst.isSymbolicLink() || !lst.isFile()) {
          return {
            jsonrpc: '2.0',
            id,
            result: { content: [{ type: 'text', text: 'Symlinks and non-regular files are blocked.' }], isError: true },
          };
        }
        realFile = fs.realpathSync(candidate);
      } catch {
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: 'File not found.' }], isError: true },
        };
      }
      if (!isInsideRoot(realFile)) {
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: 'Resolved path escapes workspace root.' }], isError: true },
        };
      }
      const content = redactSecretsInText(fs.readFileSync(realFile, 'utf8'));
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: content }],
          isError: false,
        },
      };
    }

    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32602, message: `Unknown tool: ${String(name || '')}` },
    };
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = String(line || '').trim();
  if (!trimmed) return;
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`);
    return;
  }
  const resp = handleRequest(parsed);
  if (resp) {
    process.stdout.write(`${JSON.stringify(resp)}\n`);
  }
});
