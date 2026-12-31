// Crisp CLI summary table, strict JSON output, and Markdown badge report generator.
// Strictly zero em dashes (U+2014), zero en dashes (U+2013), and zero raw secrets.

import { AUDIT_HOMEPAGE } from './constants.mjs';
import { gradeToBadgeColor } from './scoring.mjs';

function pad(str, width) {
  const s = String(str ?? '');
  return s.length >= width ? s : s + ' '.repeat(width - s.length);
}

function encodeShieldsSegment(text) {
  return encodeURIComponent(String(text).replace(/-/g, '--').replace(/_/g, '__'))
    .replace(/\(/g, '%28')
    .replace(/\)/g, '%29');
}

export function buildMarkdownBadge(report) {
  const color = gradeToBadgeColor(report.grade);
  const label = encodeShieldsSegment('MCP Audit');
  const message = encodeShieldsSegment(`${report.grade} (${report.score}/100)`);
  const badgeUrl = `https://img.shields.io/badge/${label}-${message}-${color}.svg`;
  return `[![BooByte MCP Audit: ${report.grade} (${report.score}/100)](${badgeUrl})](${AUDIT_HOMEPAGE})`;
}

export function formatCliReport(report) {
  const lines = [];
  const rule = '='.repeat(76);
  const subRule = '-'.repeat(76);

  lines.push(rule);
  lines.push(`BOOBYTE MCP AUDIT v${report.auditorVersion}  |  SSL Labs CLI for Local MCP  |  ${AUDIT_HOMEPAGE}`);
  lines.push(rule);

  if (report.mode === 'cmd') {
    const info = report.target?.serverInfo || {};
    lines.push(`Target:   ${report.target.command} ${(report.target.args || []).join(' ')}`.trim());
    lines.push(`Server:   ${info.name || 'unknown'} v${info.version || 'unknown'} (MCP ${info.protocolVersion || 'unknown'})`);
    lines.push(`Sandbox:  Isolated temp dir (0 user files touched, clean env) | ${report.durationMs} ms`);
  } else {
    lines.push(`Target:   ${report.target.configPath}`);
    lines.push(`Mode:     Strictly read-only config audit (auto-redacted, 0 raw secrets) | ${report.durationMs} ms`);
  }

  lines.push(subRule);
  lines.push(
    `GRADE: ${pad(report.grade, 4)} | SCORE: ${pad(`${report.score}/100`, 8)} | VERDICT: ${pad(report.verdict, 5)} | ` +
    `CRIT:${report.counts.critical} HIGH:${report.counts.high} MED:${report.counts.medium} LOW:${report.counts.low}`,
  );
  lines.push(subRule);

  if (report.mode === 'cmd' && report.groups) {
    lines.push(`${pad('GROUP', 7)} ${pad('STATUS', 8)} ${pad('AUDIT AREA', 38)} SUMMARY`);
    lines.push(subRule);

    const gA = report.groups.A;
    const purity = gA.checks?.stdoutPurity?.ok ? 'pure stdout' : 'POLLUTED stdout';
    const strict = gA.checks?.strictTypeValidation?.ok ? 'strict types' : 'loose coercion';
    lines.push(`${pad('A', 7)} ${pad(gA.status, 8)} ${pad('Protocol Strictness & Stdout Purity', 38)} ${purity}, ${strict}`);

    const gB = report.groups.B;
    const sB = gB.summary || {};
    lines.push(
      `${pad('B', 7)} ${pad(gB.status, 8)} ${pad('Tool Annotations & Safety Surface', 38)} ` +
      `${sB.totalTools ?? 0} tools (${sB.annotatedCount ?? 0} annotated, ${sB.codeExecCount ?? 0} exec)`,
    );

    const gC = report.groups.C;
    const sC = gC.summary || {};
    const cNote = sC.activeProbesRun > 0
      ? `${sC.activeRedactedCount}/${sC.activeProbesRun} probes clean, ${sC.unsolicitedLeakCount} unsolicited leaks`
      : `${sC.probeCatalogSize} detectors run, ${sC.unsolicitedLeakCount} unsolicited leaks`;
    lines.push(`${pad('C', 7)} ${pad(gC.status, 8)} ${pad(`${sC.probeCatalogSize ?? 64}-Probe Secret/OTP/URL Leak Audit`, 38)} ${cNote}`);

    const gD = report.groups.D;
    const sD = gD.summary || {};
    const dNote = sD.pathToolTargets?.length
      ? `${sD.pathProbesRun} probes, ${sD.canaryLeakCount} escapes, ${sD.unsafePathAcceptedCount} accepted`
      : `0 path tools exposed (${sD.pathProbesRun} checks, 0 leaks)`;
    lines.push(`${pad('D', 7)} ${pad(gD.status, 8)} ${pad('Path, ADS, UNC, DOS & Symlink Guard', 38)} ${dNote}`);
  } else if (report.mode === 'config' && report.summary) {
    const s = report.summary;
    lines.push(`Servers audited:           ${s.serversAudited}`);
    lines.push(`Plaintext secret leaks:    ${s.secretLeaksDetected}`);
    lines.push(`Remote MCP endpoints:      ${s.remoteEndpointsDetected}`);
    lines.push(`Unpinned package runners:  ${s.unpinnedRunnersDetected}`);
    lines.push(`Broad filesystem roots:    ${s.broadRootsDetected}`);
  }

  lines.push(subRule);
  if (report.findings.length === 0) {
    lines.push('Findings: 0 issues detected across all audit checks.');
  } else {
    lines.push(`Findings (${report.findings.length}):`);
    for (const f of report.findings) {
      const sev = String(f.severity || 'info').toUpperCase();
      const pen = f.penalty ? ` (-${f.penalty})` : '';
      lines.push(`  [${sev}] [${f.group}:${f.id}]${pen} ${f.message}`);
      if (f.remediation) {
        lines.push(`    Fix: ${f.remediation}`);
      }
    }
  }
  lines.push(rule);
  return `${lines.join('\n')}\n`;
}

export function formatMarkdownReport(report) {
  const lines = [];
  const badge = buildMarkdownBadge(report);
  const titleTarget =
    report.mode === 'cmd'
      ? `${report.target?.serverInfo?.name || report.target?.command || 'Local MCP Server'}`
      : `${report.target?.configPath || 'MCP Config'}`;

  lines.push(`# BooByte MCP Security Audit Report: \`${titleTarget}\``);
  lines.push('');
  lines.push(badge);
  lines.push('');
  lines.push(`- **Grade:** **${report.grade}** (${report.score}/100, **${report.verdict}**)`);
  lines.push(`- **Mode:** \`${report.mode}\` | **Duration:** ${report.durationMs} ms | **Auditor:** \`boobyte-mcp-audit@${report.auditorVersion}\``);
  if (report.mode === 'cmd' && report.target?.serverInfo) {
    const info = report.target.serverInfo;
    lines.push(`- **Server:** \`${info.name}\` v\`${info.version}\` (MCP protocol \`${info.protocolVersion}\`, isolated sandbox)`);
  }
  lines.push(`- **Findings:** ${report.counts.critical} Critical, ${report.counts.high} High, ${report.counts.medium} Medium, ${report.counts.low} Low`);
  lines.push('');

  if (report.mode === 'cmd' && report.groups) {
    lines.push('## Probe Group Summary');
    lines.push('');
    lines.push('| Group | Audit Area | Status | Details |');
    lines.push('| :--- | :--- | :--- | :--- |');

    const gA = report.groups.A;
    const gB = report.groups.B;
    const gC = report.groups.C;
    const gD = report.groups.D;

    lines.push(
      `| A | ${gA.name} | **${gA.status}** | Stdout pure: \`${Boolean(gA.checks?.stdoutPurity?.ok)}\`, strict types: \`${Boolean(gA.checks?.strictTypeValidation?.ok)}\` |`,
    );
    lines.push(
      `| B | ${gB.name} | **${gB.status}** | ${gB.summary?.totalTools ?? 0} tools, ${gB.summary?.annotatedCount ?? 0} annotated, ${gB.summary?.codeExecCount ?? 0} shell/exec |`,
    );
    lines.push(
      `| C | ${gC.name} | **${gC.status}** | ${gC.summary?.activeRedactedCount ?? 0}/${gC.summary?.activeProbesRun ?? 0} probes clean, ${gC.summary?.unsolicitedLeakCount ?? 0} unsolicited leaks |`,
    );
    lines.push(
      `| D | ${gD.name} | **${gD.status}** | ${gD.summary?.pathProbesRun ?? 0} probes run, ${gD.summary?.canaryLeakCount ?? 0} escapes, ${gD.summary?.unsafePathAcceptedCount ?? 0} unsafe paths accepted |`,
    );
    lines.push('');
  } else if (report.mode === 'config' && report.summary) {
    const s = report.summary;
    lines.push('## Configuration Summary');
    lines.push('');
    lines.push('| Metric | Count |');
    lines.push('| :--- | :--- |');
    lines.push(`| Servers audited | ${s.serversAudited} |`);
    lines.push(`| Plaintext secret leaks (auto-redacted) | ${s.secretLeaksDetected} |`);
    lines.push(`| Non-loopback remote endpoints | ${s.remoteEndpointsDetected} |`);
    lines.push(`| Unpinned package runners | ${s.unpinnedRunnersDetected} |`);
    lines.push(`| Broad filesystem roots | ${s.broadRootsDetected} |`);
    lines.push('');
  }

  lines.push('## Findings');
  lines.push('');
  if (report.findings.length === 0) {
    lines.push('Zero security findings detected across all automated checks.');
  } else {
    for (const f of report.findings) {
      lines.push(`- **[${String(f.severity || 'info').toUpperCase()}] \`${f.group}:${f.id}\`** (-${f.penalty || 0} pts): ${f.message}`);
      if (f.remediation) {
        lines.push(`  - Remediation: ${f.remediation}`);
      }
    }
  }
  lines.push('');
  lines.push('## Badge Snippet');
  lines.push('');
  lines.push('```markdown');
  lines.push(badge);
  lines.push('```');
  lines.push('');
  lines.push(`Generated locally with zero telemetry by [boobyte-mcp-audit](${AUDIT_HOMEPAGE}).`);
  return `${lines.join('\n')}\n`;
}

export function formatJsonReport(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}
