import { cn } from "@/lib/utils";
import type { Severity } from "@/lib/audit/types";

export const SEVERITIES: Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "informational",
  "optimization",
];

export const SEV_STYLE: Record<Severity, { chip: string; dot: string; text: string; label: string }> = {
  critical: {
    chip: "bg-critical/12 text-critical border-critical/35",
    dot: "bg-critical",
    text: "text-critical",
    label: "Critical",
  },
  high: {
    chip: "bg-high/12 text-high border-high/35",
    dot: "bg-high",
    text: "text-high",
    label: "High",
  },
  medium: {
    chip: "bg-medium/12 text-medium border-medium/35",
    dot: "bg-medium",
    text: "text-medium",
    label: "Medium",
  },
  low: {
    chip: "bg-low/12 text-low border-low/35",
    dot: "bg-low",
    text: "text-low",
    label: "Low",
  },
  informational: {
    chip: "bg-info/12 text-info border-info/35",
    dot: "bg-info",
    text: "text-info",
    label: "Info",
  },
  optimization: {
    chip: "bg-optimization/12 text-optimization border-optimization/35",
    dot: "bg-optimization",
    text: "text-optimization",
    label: "Gas",
  },
};

export function SeverityChip({
  severity,
  className,
  count,
}: {
  severity: Severity;
  className?: string;
  count?: number;
}) {
  const s = SEV_STYLE[severity];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-medium uppercase tracking-wide",
        s.chip,
        className,
      )}
    >
      <span className={cn("size-1.5 rounded-full", s.dot)} />
      {s.label}
      {count !== undefined && <span className="opacity-70">{count}</span>}
    </span>
  );
}
