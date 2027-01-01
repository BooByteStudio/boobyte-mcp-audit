// Objective A+ to F grade calculation and transparent deduction model ("SSL Labs CLI for Local MCP").

import { GRADE_ORDER, SEVERITY } from './constants.mjs';

export function gradeMeetsThreshold(grade, minGrade = 'C', score = null) {
  const raw = String(minGrade ?? 'C').trim().toUpperCase();
  if (/^\d+$/.test(raw)) {
    const minScore = Number(raw);
    if (!Number.isFinite(minScore) || minScore < 0 || minScore > 100) return false;
    return Number.isFinite(Number(score)) && Number(score) >= minScore;
  }
  const gIdx = GRADE_ORDER.indexOf(grade);
  const mIdx = GRADE_ORDER.indexOf(raw);
  if (gIdx === -1 || mIdx === -1) return false;
  return gIdx <= mIdx;
}

export function gradeToBadgeColor(grade) {
  if (grade === 'A+' || grade === 'A') return '22C55E';
  if (grade === 'A-' || grade === 'B') return '84CC16';
  if (grade === 'C') return 'F59E0B';
  if (grade === 'D') return 'F97316';
  return 'EF4444';
}

/**
 * Compute an objective 0..100 score, A+..F letter grade, and PASS/FAIL verdict from findings.
 *
 * Rules:
 * - Start at 100 and subtract each finding's explicit `penalty` (clamped 0..100).
 * - Any CRITICAL finding caps the final grade at F (and caps score <= 45) -> FAIL.
 * - Any finding with an explicit `gradeCap` (e.g. 'D' or 'C') caps the final grade accordingly.
 * - A+ requires score >= 97 AND zero critical/high/medium/low findings.
 * - A  requires score >= 90 AND zero critical/high findings.
 * - A- requires score >= 85 AND zero critical/high findings.
 * - B  requires score >= 75 AND zero critical findings.
 * - C  requires score >= 65 AND zero critical findings.
 * - D  requires score >= 50 AND zero critical findings.
 * - F  otherwise.
 */
export function calculateGrade(findings = [], { failUnder = 'C' } = {}) {
  let score = 100;
  const counts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  let strictestCapIdx = 0; // 0 = 'A+' (no cap)
  for (const f of findings) {
    const sev = f?.severity || SEVERITY.INFO;
    if (Object.prototype.hasOwnProperty.call(counts, sev)) {
      counts[sev] += 1;
    }
    const pen = Number.isFinite(Number(f?.penalty)) ? Math.max(0, Number(f.penalty)) : 0;
    score -= pen;

    if (sev === SEVERITY.CRITICAL) {
      strictestCapIdx = GRADE_ORDER.indexOf('F');
    } else if (f?.gradeCap) {
      const capIdx = GRADE_ORDER.indexOf(f.gradeCap);
      if (capIdx > strictestCapIdx) strictestCapIdx = capIdx;
    }
  }

  if (counts.critical > 0) {
    score = Math.min(score, 45);
  }
  score = Math.max(0, Math.min(100, Math.round(score)));

  let rawGrade;
  if (counts.critical > 0 || score < 50) {
    rawGrade = 'F';
  } else if (score >= 97 && counts.high === 0 && counts.medium === 0 && counts.low === 0) {
    rawGrade = 'A+';
  } else if (score >= 90 && counts.high === 0) {
    rawGrade = 'A';
  } else if (score >= 85 && counts.high === 0) {
    rawGrade = 'A-';
  } else if (score >= 75) {
    rawGrade = 'B';
  } else if (score >= 65) {
    rawGrade = 'C';
  } else {
    rawGrade = 'D';
  }

  const finalIdx = Math.max(GRADE_ORDER.indexOf(rawGrade), strictestCapIdx);
  const grade = GRADE_ORDER[finalIdx] || 'F';
  const pass = counts.critical === 0 && gradeMeetsThreshold(grade, failUnder, score);

  return {
    score,
    grade,
    verdict: pass ? 'PASS' : 'FAIL',
    pass,
    failUnder,
    counts,
  };
}
