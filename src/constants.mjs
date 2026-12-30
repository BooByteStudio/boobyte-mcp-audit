// Shared constants, exit codes, protocol versions, and grading thresholds for boobyte-mcp-audit.

export const AUDIT_VERSION = '1.0.0';
export const AUDIT_HOMEPAGE = 'https://boobyte.com/mcp-audit';

export const EXIT_CODES = Object.freeze({
  PASS: 0,
  FAIL: 1,
  ERROR: 2,
});

export const MCP_CLIENT_PROTOCOL_VERSION = '2025-06-18';
export const MCP_KNOWN_PROTOCOL_VERSIONS = Object.freeze([
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
]);

export const DEFAULT_TIMEOUT_MS = 5000;
export const MIN_TIMEOUT_MS = 500;
export const MAX_TIMEOUT_MS = 60000;

export const GRADE_ORDER = Object.freeze(['A+', 'A', 'A-', 'B', 'C', 'D', 'F']);

export const SEVERITY = Object.freeze({
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  INFO: 'info',
});
