#!/usr/bin/env node
// BooByte MCP Audit CLI: zero-dependency local stdio MCP security auditor ("SSL Labs CLI for Local MCP").
// Checks Node.js >= 22.13.0 BEFORE dynamically importing internal modules.

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

function checkNodeVersion() {
  const [maj, min] = String(process.versions.node || '0.0.0').split('.').map((n) => Number(n) || 0);
  if (maj < 22 || (maj === 22 && min < 13)) {
    console.error(`boobyte-mcp-audit requires Node.js 22.13.0 or newer (detected v${process.versions.node}).`);
    process.exit(2);
  }
}

checkNodeVersion();

const [
  { AUDIT_HOMEPAGE, AUDIT_VERSION, EXIT_CODES },
  { parseCliArgs, resolveTargetCommand },
  { auditCommand },
  { auditConfigFile },
  { formatCliReport, formatJsonReport, formatMarkdownReport },
] = await Promise.all([
  import('../src/constants.mjs'),
  import('../src/args-parser.mjs'),
  import('../src/audit-cmd.mjs'),
  import('../src/audit-config.mjs'),
  import('../src/reporter.mjs'),
]);

function printHelp() {
  console.log(`boobyte-mcp-audit v${AUDIT_VERSION} - neutral, zero-dependency local stdio MCP security auditor`);
  console.log(`Homepage: ${AUDIT_HOMEPAGE}`);
  console.log('');
  console.log('Usage:');
  console.log('  boobyte-mcp-audit --cmd "<command>" [--args "..."] [--json] [--markdown]');
  console.log('  boobyte-mcp-audit --config <path-to-mcp-config.json> [--json] [--markdown]');
  console.log('  boobyte-mcp-audit [--json|--markdown] -- <command> [args...]');
  console.log('');
  console.log('Modes:');
  console.log('  --cmd <command>        Spawn a local stdio MCP server in an isolated temp dir and run Probe Groups A-D');
  console.log('  --args <string>        Additional argument string passed to --cmd (supports quotes and JSON arrays)');
  console.log('  --arg <value>          Append one literal argument (repeatable, ideal for paths with spaces)');
  console.log('  --config <path>        Strictly read-only audit of mcp.json / claude_desktop_config.json / opencode.json');
  console.log('');
  console.log('Options:');
  console.log('  --format <fmt>         Output format: cli, text, markdown, md, json (default: cli)');
  console.log('  --json                 Output machine-readable JSON report to stdout');
  console.log('  --markdown, --md       Output Markdown Security Scorecard with grade badge');
  console.log('  --summary-file <path>  Append Markdown scorecard to <path> (e.g. $GITHUB_STEP_SUMMARY)');
  console.log('  --github-step-summary  Append Markdown scorecard to GITHUB_STEP_SUMMARY if set');
  console.log('  --timeout <ms>         Per-request JSON-RPC timeout in ms (500 to 60000, default: 5000)');
  console.log('  --fail-under <val>     Min passing grade (A+, A, A-, B, C, D, F) or score 0 to 100 (default: C)');
  console.log('  --no-fail              Always exit 0 after producing a report (even on grade F)');
  console.log('  --inherit-env          Inherit current process environment instead of clean sandbox env');
  console.log('  --version, -v          Print version');
  console.log('  --help, -h             Print help');
  console.log('');
  console.log('Exit Codes:');
  console.log('  0  Audit passed (grade meets --fail-under and zero critical findings)');
  console.log('  1  Audit failed (critical security finding or grade below --fail-under)');
  console.log('  2  CLI usage or runtime error');
}

async function main() {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(EXIT_CODES.ERROR);
  }

  if (opts.version) {
    console.log(`boobyte-mcp-audit v${AUDIT_VERSION}`);
    return;
  }

  if (opts.help) {
    printHelp();
    return;
  }

  const hasCmd = Boolean(opts.cmd || opts.passthrough.length > 0);
  const hasConfig = Boolean(opts.configPath);

  if (hasCmd && hasConfig) {
    console.error('Error: Specify either --cmd or --config, not both.');
    process.exit(EXIT_CODES.ERROR);
  }
  if (!hasCmd && !hasConfig) {
    printHelp();
    process.exit(EXIT_CODES.ERROR);
  }
  if (opts.json && opts.markdown) {
    console.error('Error: Specify either --json or --markdown (via flags or --format), not both.');
    process.exit(EXIT_CODES.ERROR);
  }

  const resolvedSummaryPath = opts.summaryFile
    ? path.resolve(opts.summaryFile)
    : (opts.githubStepSummary && process.env.GITHUB_STEP_SUMMARY ? path.resolve(process.env.GITHUB_STEP_SUMMARY) : '');

  if (resolvedSummaryPath) {
    try {
      const st = fs.lstatSync(resolvedSummaryPath);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing symlink summary path: ${resolvedSummaryPath}`);
      }
      if (st.isDirectory()) {
        throw new Error(`Summary path is a directory: ${resolvedSummaryPath}`);
      }
    } catch (err) {
      if (err && err.code !== 'ENOENT') {
        console.error(`Error: ${err.message}`);
        process.exit(EXIT_CODES.ERROR);
      }
    }
  }

  let report;
  try {
    if (hasConfig) {
      report = auditConfigFile(opts.configPath, { failUnder: opts.failUnder });
    } else {
      const target = resolveTargetCommand({
        cmd: opts.cmd,
        argsStr: opts.argsStr,
        extraArgs: opts.extraArgs,
        passthrough: opts.passthrough,
      });
      if (!target.command) {
        throw new Error('Could not parse a target command from --cmd.');
      }
      report = await auditCommand({
        command: target.command,
        args: target.args,
        timeoutMs: opts.timeoutMs,
        failUnder: opts.failUnder,
        inheritEnv: opts.inheritEnv,
        callerCwd: process.cwd(),
      });
    }
  } catch (err) {
    console.error(`Audit error: ${err.message}`);
    process.exit(EXIT_CODES.ERROR);
  }

  const markdownOutput = (opts.markdown || resolvedSummaryPath) ? formatMarkdownReport(report) : '';

  if (opts.json) {
    process.stdout.write(formatJsonReport(report));
  } else if (opts.markdown) {
    process.stdout.write(markdownOutput);
  } else {
    process.stdout.write(formatCliReport(report));
  }

  if (resolvedSummaryPath) {
    try {
      fs.mkdirSync(path.dirname(resolvedSummaryPath), { recursive: true });
      fs.appendFileSync(resolvedSummaryPath, `${markdownOutput}\n`, 'utf8');
    } catch (err) {
      console.error(`Error writing summary file: ${err.message}`);
      process.exit(EXIT_CODES.ERROR);
    }
  }

  if (!opts.noFail && !report.pass) {
    process.exit(EXIT_CODES.FAIL);
  }
}

main().catch((err) => {
  console.error(`boobyte-mcp-audit fatal error: ${err?.message || err}`);
  process.exit(EXIT_CODES.ERROR);
});
