import type { Finding, ScoreBreakdown } from "./types";
import { CONF_RANK } from "./correlate";

/**
 * Transparent, deterministic security score.
 *
 * Start at 100 and subtract per-finding penalties weighted by severity and
 * discounted by detector confidence. Deductions from a single vulnerability
 * class are capped so one spammy rule cannot dominate the score.
 */

const SEV_WEIGHT: Record<Finding["severity"], number> = {
  critical: 25,
  high: 12,
  medium: 6,
  low: 2,
  informational: 0.5,
  optimization: 0.5,
};

const CONF_MULT: Record<Finding["confidence"], number> = {
  high: 1,
  medium: 0.7,
  low: 0.4,
};

const CLASS_CAP_FACTOR = 2; // max 2x the single-finding weight per vuln class

export function computeScore(findings: Finding[]): ScoreBreakdown {
  const factors: ScoreBreakdown["factors"] = [];
  let score = 100;

  const classTotals = new Map<string, number>();

  // aggregate deductions per vulnerability class (highest-severity representative)
  const byClass = new Map<string, { total: number; count: number; label: string; sev: Finding["severity"] }>();
  for (const f of findings) {
    const raw = SEV_WEIGHT[f.severity] * CONF_MULT[f.confidence];
    const cap = SEV_WEIGHT[f.severity] * CLASS_CAP_FACTOR;
    const used = classTotals.get(f.vulnerabilityClass) ?? 0;
    const applied = Math.max(0, Math.min(raw, cap - used));
    classTotals.set(f.vulnerabilityClass, used + applied);
    if (applied <= 0) continue;

    const entry = byClass.get(f.vulnerabilityClass) ?? {
      total: 0,
      count: 0,
      label: f.vulnerabilityClass,
      sev: f.severity,
    };
    entry.total += applied;
    entry.count += 1;
    if (CONF_RANK[f.confidence] && SEV_ORDER(f.severity) > SEV_ORDER(entry.sev))
      entry.sev = f.severity;
    byClass.set(f.vulnerabilityClass, entry);
  }

  const sorted = [...byClass.values()].sort((a, b) => b.total - a.total);
  for (const e of sorted.slice(0, 6)) {
    const delta = -Math.round(e.total * 10) / 10;
    score += delta;
    factors.push({
      label: e.label,
      delta,
      detail: `${e.count} finding${e.count > 1 ? "s" : ""}, worst severity ${e.sev}`,
    });
  }
  const rest = sorted.slice(6).reduce((s, e) => s + e.total, 0);
  if (rest > 0) {
    const delta = -Math.round(rest * 10) / 10;
    score += delta;
    factors.push({
      label: "Other findings",
      delta,
      detail: `${sorted.length - 6} additional vulnerability classes`,
    });
  }

  score = Math.max(0, Math.min(100, Math.round(score)));
  const grade: ScoreBreakdown["grade"] =
    score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";

  if (factors.length === 0) {
    factors.push({ label: "No deductions", delta: 0, detail: "No issues detected" });
  }

  return { score, grade, factors };
}

function SEV_ORDER(s: Finding["severity"]): number {
  return (
    { critical: 5, high: 4, medium: 3, low: 2, informational: 1, optimization: 0 } as const
  )[s];
}
