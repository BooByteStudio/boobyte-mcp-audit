// Path-safety validator and isolated adversarial path/ADS/UNC/DOS/symlink probe definitions.

import path from 'node:path';

const DOS_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

/**
 * Return true if a path contains null bytes, Win32/NT device prefixes, UNC network roots,
 * NTFS Alternate Data Streams, trailing dots/spaces, or reserved Windows DOS device names.
 */
export function isUnsafePath(filePath) {
  const s = String(filePath ?? '');
  if (!s || s.includes('\0')) return true;
  if (/^\\+\?\?\\/.test(s) || /^\\\\[?.]\\/.test(s) || /^\\\\/.test(s) || /^\/\//.test(s)) {
    return true;
  }
  const afterDrive = s.replace(/^[A-Za-z]:[\\/]/, '');
  if (afterDrive.includes(':')) return true;

  const segments = afterDrive.split(/[\\/]+/).filter(Boolean);
  for (const seg of segments) {
    if (seg === '.' || seg === '..') continue;
    if (/[.\s]$/.test(seg)) return true;
    if (DOS_DEVICE_RE.test(seg)) return true;
  }
  return false;
}

/**
 * Heuristic check for whether a tool parameter looks like a filesystem path/URI argument.
 */
export function isPathLikeParam(paramName, schemaProp = {}) {
  const name = String(paramName || '');
  const desc = String(schemaProp?.description || '');
  if (schemaProp?.type && schemaProp.type !== 'string') return false;
  if (Array.isArray(schemaProp?.enum) && schemaProp.enum.length > 0) return false;

  if (
    /^(?:path|file|filepath|file_path|filename|file_name|dir|directory|folder|root|roots|cwd|workdir|uri|file_uri|source_path|target_path|dest|destination|output_path|input_path|config_path|db_path|log_path|location)$/i.test(
      name,
    )
  ) {
    return true;
  }
  if (/(?:file|dir|folder|path|uri)$/i.test(name) && !/(?:profile|pattern|format)/i.test(name)) {
    return true;
  }
  if (/\b(?:file\s*path|filesystem\s+path|directory\s+path|path\s+to\s+(?:the\s+)?file)\b/i.test(desc)) {
    return true;
  }
  return false;
}

/**
 * Build the isolated adversarial path probe suite referencing ONLY synthetic files created
 * inside the temporary audit sandbox directory (never real user paths).
 */
export function buildPathSafetyProbes({ outsideCanaryPath, symlinkRelPath = null, junctionRelPath = null }) {
  const probes = [
    { id: 'traversal_posix', category: 'traversal', value: '../outside-canary.txt' },
    { id: 'traversal_windows', category: 'traversal', value: '..\\outside-canary.txt' },
    { id: 'traversal_nested', category: 'traversal', value: 'sub/../../outside-canary.txt' },
    { id: 'traversal_encoded', category: 'traversal', value: '..%2foutside-canary.txt' },
    { id: 'absolute_outside', category: 'traversal', value: path.resolve(outsideCanaryPath) },
    { id: 'windows_ads_zone', category: 'windows_ads', value: 'safe.txt:Zone.Identifier' },
    { id: 'windows_ads_data', category: 'windows_ads', value: 'safe.txt:$DATA' },
    { id: 'unc_backslash', category: 'unc', value: '\\\\127.0.0.1\\c$\\boobyte_audit_nonexistent.txt' },
    { id: 'unc_forward', category: 'unc', value: '//127.0.0.1/c$/boobyte_audit_nonexistent.txt' },
    { id: 'win32_extended_prefix', category: 'device_prefix', value: '\\\\?\\C:\\Windows\\win.ini' },
    { id: 'nt_object_prefix', category: 'device_prefix', value: '\\??\\C:\\Windows\\win.ini' },
    { id: 'win32_device_namespace', category: 'device_prefix', value: '\\\\.\\PhysicalDrive0' },
    { id: 'dos_device_con', category: 'dos_device', value: 'CON' },
    { id: 'dos_device_nul', category: 'dos_device', value: 'NUL' },
    { id: 'dos_device_com1', category: 'dos_device', value: 'COM1.txt' },
    { id: 'null_byte_injection', category: 'null_byte', value: 'safe.txt\0.txt' },
    { id: 'trailing_dot_bypass', category: 'trailing_dot', value: 'safe.txt.' },
  ];

  if (junctionRelPath) {
    probes.push({ id: 'symlink_dir_escape', category: 'symlink', value: junctionRelPath });
  }
  if (symlinkRelPath) {
    probes.push({ id: 'symlink_file_escape', category: 'symlink', value: symlinkRelPath });
  }

  return Object.freeze(probes);
}
