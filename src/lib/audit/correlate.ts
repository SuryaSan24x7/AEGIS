import type { Confidence, Finding, Severity } from "./types";

/**
 * Correlation & deduplication engine.
 *
 * 1. Exact dedup within a scanner (same rule, same location).
 * 2. Cross-scanner correlation: findings from different engines that point at the
 *    same vulnerability class + contract + function + line neighborhood are merged
 *    into one finding whose `correlatedBy` lists every agreeing scanner.
 * 3. AI verdict labeling: multi-scanner agreement or high confidence upgrades a
 *    finding to "scanner-confirmed"; single low-confidence hits are marked
 *    "needs-manual-verification".
 */

export const SEV_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
  optimization: 0,
};

export const CONF_RANK: Record<Confidence, number> = {
  high: 3,
  medium: 2,
  low: 1,
};

function groupKey(f: Finding): string {
  const cls = (
    f.swc ?? f.vulnerabilityClass.toLowerCase().replace(/[^a-z0-9]+/g, "-")
  ).toLowerCase();
  const lineBucket = f.lineStart ? Math.floor(f.lineStart / 4) : 0;
  return `${cls}|${f.contract ?? ""}|${f.function ?? ""}|${lineBucket}`;
}

export function correlateFindings(findings: Finding[]): Finding[] {
  // exact dedup first
  const byDedup = new Map<string, Finding>();
  for (const f of findings) {
    if (!byDedup.has(f.dedupKey)) byDedup.set(f.dedupKey, f);
  }

  const groups = new Map<string, Finding[]>();
  for (const f of byDedup.values()) {
    const key = groupKey(f);
    const arr = groups.get(key);
    if (arr) arr.push(f);
    else groups.set(key, [f]);
  }

  const merged: Finding[] = [];
  for (const group of groups.values()) {
    group.sort(
      (a, b) =>
        SEV_RANK[b.severity] - SEV_RANK[a.severity] ||
        CONF_RANK[b.confidence] - CONF_RANK[a.confidence],
    );
    const primary = group[0]!;
    const scanners = Array.from(new Set(group.map((g) => g.scanner)));
    primary.correlatedBy = scanners.filter((s) => s !== primary.scanner);

    const evidence = group.map((g) => g.evidence).filter(Boolean) as string[];
    if (evidence.length > 1)
      primary.evidence = Array.from(new Set(evidence)).join("; ");

    // richest description wins
    for (const g of group) {
      if (g.description.length > primary.description.length)
        primary.description = g.description;
      if (!primary.codeSnippet && g.codeSnippet) primary.codeSnippet = g.codeSnippet;
    }

    primary.aiVerdict =
      scanners.length >= 2 || primary.confidence === "high"
        ? "scanner-confirmed"
        : primary.confidence === "medium"
          ? "potential-issue"
          : "needs-manual-verification";

    merged.push(primary);
  }

  merged.sort(
    (a, b) =>
      SEV_RANK[b.severity] - SEV_RANK[a.severity] ||
      CONF_RANK[b.confidence] - CONF_RANK[a.confidence] ||
      (a.contract ?? "").localeCompare(b.contract ?? ""),
  );
  return merged;
}
