// Safe Windows-friendly command/args tokenizer and CLI flag parser (zero shell execution).

import fs from 'node:fs';
import {
  DEFAULT_TIMEOUT_MS,
  GRADE_ORDER,
  MAX_TIMEOUT_MS,
  MIN_TIMEOUT_MS,
} from './constants.mjs';

/**
 * Split a command or argument string into argv tokens without invoking a shell.
 * Preserves Windows backslash paths (e.g. C:\Tools\node.exe) outside and inside quotes,
 * while honoring single/double quoted strings and \" inside double quotes.
 */
export function tokenizeArgString(input) {
  const s = String(input ?? '').trim();
  if (!s) return [];

  // Support explicit JSON string array for programmatic callers with exotic characters
  if (s.startsWith('[') && s.endsWith(']')) {
    try {
      const parsed = JSON.parse(s);
      if (Array.isArray(parsed) && parsed.every((item) => typeof item === 'string')) {
        return parsed;
      }
    } catch {
      // Fall through to standard tokenizer
    }
  }

  const tokens = [];
  let current = '';
  let quote = null;
  let hasToken = false;

  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
        continue;
      }
      if (quote === '"' && ch === '\\' && i + 1 < s.length && s[i + 1] === '"') {
        current += '"';
        i += 1;
        continue;
      }
      current += ch;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      hasToken = true;
      continue;
    }

    if (/\s/.test(ch)) {
      if (hasToken || current.length > 0) {
        tokens.push(current);
        current = '';
        hasToken = false;
      }
      continue;
    }

    current += ch;
    hasToken = true;
  }

  if (quote) {
    throw new Error(`Unterminated ${quote} quote in argument string.`);
  }
  if (hasToken || current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

/**
 * Combine --cmd, --args, repeated --arg, and optional `-- <cmd> <args...>` into { command, args }.
 */
export function resolveTargetCommand({ cmd = '', argsStr = '', extraArgs = [], passthrough = [] } = {}) {
  if (passthrough.length > 0) {
    return {
      command: passthrough[0],
      args: [...passthrough.slice(1), ...extraArgs],
    };
  }

  const rawCmd = String(cmd || '').trim();
  if (!rawCmd) {
    return { command: '', args: [] };
  }

  let command = '';
  let args = [];

  // If --cmd points verbatim to an existing file path (even with spaces), do not split it on spaces
  if (fs.existsSync(rawCmd)) {
    command = rawCmd;
  } else {
    const cmdParts = tokenizeArgString(rawCmd);
    if (cmdParts.length === 0) {
      return { command: '', args: [] };
    }
    command = cmdParts[0];
    args = cmdParts.slice(1);
  }

  if (argsStr && String(argsStr).trim()) {
    args = [...args, ...tokenizeArgString(argsStr)];
  }
  if (Array.isArray(extraArgs) && extraArgs.length > 0) {
    args = [...args, ...extraArgs];
  }

  return { command, args };
}

const VALUE_FLAGS = new Set([
  '--cmd',
  '--args',
  '--arg',
  '--config',
  '--format',
  '--summary-file',
  '--timeout',
  '--fail-under',
]);

const VALID_FORMATS = new Set(['cli', 'text', 'markdown', 'md', 'json']);

export function parseCliArgs(argv) {
  const opts = {
    cmd: '',
    argsStr: '',
    extraArgs: [],
    passthrough: [],
    configPath: '',
    format: '',
    summaryFile: '',
    githubStepSummary: false,
    json: false,
    markdown: false,
    noFail: false,
    inheritEnv: false,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    failUnder: 'C',
    help: false,
    version: false,
  };

  const nextVal = (flag, idx) => {
    if (idx + 1 >= argv.length) {
      throw new Error(`Flag ${flag} requires a value.`);
    }
    return argv[idx + 1];
  };

  let afterDoubleDash = false;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (afterDoubleDash) {
      opts.passthrough.push(a);
      continue;
    }
    if (a === '--') {
      afterDoubleDash = true;
      continue;
    }
    if (a === '-h' || a === '--help') { opts.help = true; continue; }
    if (a === '-v' || a === '--version') { opts.version = true; continue; }
    if (a === '--json') { opts.json = true; continue; }
    if (a === '--markdown' || a === '--md') { opts.markdown = true; continue; }
    if (a === '--github-step-summary') { opts.githubStepSummary = true; continue; }
    if (a === '--no-fail') { opts.noFail = true; continue; }
    if (a === '--inherit-env') { opts.inheritEnv = true; continue; }

    if (VALUE_FLAGS.has(a)) {
      const val = nextVal(a, i);
      i += 1;
      if (a === '--cmd') {
        opts.cmd = val;
      } else if (a === '--args') {
        opts.argsStr = opts.argsStr ? `${opts.argsStr} ${val}` : val;
      } else if (a === '--arg') {
        opts.extraArgs.push(val);
      } else if (a === '--config') {
        opts.configPath = val;
      } else if (a === '--format') {
        const fmt = val.trim().toLowerCase();
        if (!VALID_FORMATS.has(fmt)) {
          throw new Error(`--format must be one of: cli, text, markdown, md, json (received "${val}")`);
        }
        opts.format = fmt;
        if (fmt === 'json') opts.json = true;
        else if (fmt === 'markdown' || fmt === 'md') opts.markdown = true;
      } else if (a === '--summary-file') {
        if (!val.trim() || val.includes('\0')) {
          throw new Error('--summary-file must be a valid non-empty file path.');
        }
        opts.summaryFile = val;
      } else if (a === '--timeout') {
        const n = Number(val);
        if (!Number.isInteger(n) || n < MIN_TIMEOUT_MS || n > MAX_TIMEOUT_MS) {
          throw new Error(`--timeout must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS} ms.`);
        }
        opts.timeoutMs = n;
      } else if (a === '--fail-under') {
        const raw = val.trim().toUpperCase();
        if (/^\d+$/.test(raw)) {
          const scoreMin = Number(raw);
          if (!Number.isInteger(scoreMin) || scoreMin < 0 || scoreMin > 100) {
            throw new Error('--fail-under numeric score must be an integer between 0 and 100.');
          }
          opts.failUnder = String(scoreMin);
        } else if (GRADE_ORDER.includes(raw)) {
          opts.failUnder = raw;
        } else {
          throw new Error(`--fail-under must be one of: ${GRADE_ORDER.join(', ')} or an integer score 0 to 100`);
        }
      }
      continue;
    }

    if (a.startsWith('-')) {
      throw new Error(`Unknown flag: ${a} (use --help to see supported options)`);
    }

    throw new Error(`Unexpected positional argument: ${a} (use --cmd "<command>" or --config <path>)`);
  }

  return opts;
}
