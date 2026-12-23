import { z } from "zod";
import type { Audit, Finding, Severity, SourceFile } from "./types";

export const AUDIT_QA_MAX_QUESTION_LENGTH = 1200;
export const AUDIT_QA_MAX_HISTORY_MESSAGES = 6;
export const AUDIT_QA_MAX_OUTPUT_TOKENS = 2800;

const MAX_FINDINGS = 30;
const MAX_SOURCE_FILES = 8;
const MAX_SOURCE_EXCERPTS = 18;
const MAX_SOURCE_CHARS = 26_000;
const MAX_SOURCE_FILE_CHARS = 5_200;
const MAX_CONTEXT_CHARS = 60_000;

const nullableLineSchema = z.number().int().positive().nullable();

const auditQaFindingSchema = z
  .object({
    id: z.string().min(1).max(160),
    title: z.string().max(180),
    severity: z.enum(["critical", "high", "medium", "low", "informational", "optimization"]),
    confidence: z.enum(["high", "medium", "low"]),
    category: z.string().max(80),
    description: z.string().max(320),
    impact: z.string().max(240),
    recommendation: z.string().max(260),
    contract: z.string().max(180).nullable(),
    function: z.string().max(180).nullable(),
    sourceFile: z.string().max(400).nullable(),
    lineStart: nullableLineSchema,
    lineEnd: nullableLineSchema,
    scanner: z.string().max(120),
    evidence: z.string().max(260).nullable(),
    codeSnippet: z.string().max(700).nullable(),
    aiVerdict: z.string().max(80).nullable(),
  })
  .strict();

const auditQaSourceSchema = z
  .object({
    id: z.string().min(1).max(40),
    path: z.string().min(1).max(400),
    lineStart: z.number().int().positive(),
    lineEnd: z.number().int().positive(),
    code: z.string().min(1).max(MAX_SOURCE_FILE_CHARS),
  })
  .strict()
  .refine((source) => source.lineEnd >= source.lineStart, "Invalid source line range");

export const auditQaContextSchema = z
  .object({
    label: z.string().min(1).max(300),
    findings: z.array(auditQaFindingSchema).max(MAX_FINDINGS),
    sources: z.array(auditQaSourceSchema).max(MAX_SOURCE_EXCERPTS),
  })
  .strict()
  .superRefine((context, issue) => {
    const totalCharacters =
      context.label.length +
      context.findings.reduce((sum, finding) => sum + Object.values(finding).join("").length, 0) +
      context.sources.reduce((sum, source) => sum + source.code.length + source.path.length, 0);
    if (totalCharacters > MAX_CONTEXT_CHARS) {
      issue.addIssue({ code: "custom", message: "Audit context exceeds the allowed size" });
    }
    if (new Set(context.findings.map((finding) => finding.id)).size !== context.findings.length) {
      issue.addIssue({ code: "custom", message: "Finding identifiers must be unique" });
    }
    if (new Set(context.sources.map((source) => source.id)).size !== context.sources.length) {
      issue.addIssue({ code: "custom", message: "Source identifiers must be unique" });
    }
  });

export const auditQaHistorySchema = z
  .array(
    z
      .object({
        role: z.enum(["user", "assistant"]),
        content: z.string().min(1).max(1200),
      })
      .strict(),
  )
  .max(AUDIT_QA_MAX_HISTORY_MESSAGES);

const rawCitationSchema = z
  .object({
    findingId: z.string().nullable(),
    sourceId: z.string().nullable(),
    lineStart: nullableLineSchema,
    lineEnd: nullableLineSchema,
  })
  .strict();

const answerSchema = z
  .object({
    answer: z.string().trim().min(1).max(12_000),
    citations: z.array(rawCitationSchema).max(8),
  })
  .strict();

export type AuditQaContext = z.infer<typeof auditQaContextSchema>;
export type AuditQaHistory = z.infer<typeof auditQaHistorySchema>;
export type AuditQaMessage = {
  role: "user" | "assistant";
  content: string;
  citations: AuditQaCitation[];
};

export interface AuditQaCitation {
  findingId: string | null;
  findingTitle: string | null;
  sourceId: string | null;
  path: string | null;
  lineStart: number | null;
  lineEnd: number | null;
}

export interface AuditQaAnswer {
  answer: string;
  citations: AuditQaCitation[];
}

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 6,
  high: 5,
  medium: 4,
  low: 3,
  informational: 2,
  optimization: 1,
};

function clip(value: string | undefined, limit: number): string | null {
  if (!value) return null;
  return value.length > limit ? `${value.slice(0, limit)}…` : value;
}

function toQaFinding(finding: Finding): AuditQaContext["findings"][number] {
  return {
    id: finding.id,
    title: finding.title.slice(0, 180),
    severity: finding.severity,
    confidence: finding.confidence,
    category: finding.category,
    description: finding.description.slice(0, 320),
    impact: finding.impact.slice(0, 240),
    recommendation: finding.recommendation.slice(0, 260),
    contract: clip(finding.contract, 180),
    function: clip(finding.function, 180),
    sourceFile: clip(finding.sourceFile, 400),
    lineStart: finding.lineStart ?? null,
    lineEnd: finding.lineEnd ?? null,
    scanner: finding.scanner.slice(0, 120),
    evidence: clip(finding.evidence, 260),
    codeSnippet: clip(finding.codeSnippet, 700),
    aiVerdict: clip(finding.aiVerdict, 80),
  };
}

function contextSources(audit: Audit): SourceFile[] {
  const candidates: SourceFile[] = [...(audit.project?.files ?? [])];
  const hasImplementation = Boolean(audit.onchain?.implementationSource);
  for (const file of audit.onchain?.verifiedSource?.files ?? []) {
    candidates.push({
      path: hasImplementation ? `proxy/${file.path}` : file.path,
      content: file.content,
    });
  }
  for (const file of audit.onchain?.implementationSource?.files ?? []) {
    candidates.push({ path: `implementation/${file.path}`, content: file.content });
  }

  const seen = new Set<string>();
  return candidates.filter((file) => {
    const key = `${file.path}\u0000${file.content}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function rangesForFile(lines: string[], findings: Finding[], path: string) {
  const ranges = findings
    .filter((finding) => finding.sourceFile === path && finding.lineStart !== undefined)
    .map((finding) => ({
      start: Math.max(1, (finding.lineStart ?? 1) - 16),
      end: Math.min(lines.length, (finding.lineEnd ?? finding.lineStart ?? 1) + 16),
    }))
    .sort((left, right) => left.start - right.start);

  if (ranges.length === 0) {
    return [{ start: 1, end: Math.min(lines.length, 140) }];
  }

  const merged: { start: number; end: number }[] = [];
  for (const range of ranges) {
    const previous = merged.at(-1);
    if (previous && range.start <= previous.end + 1) previous.end = Math.max(previous.end, range.end);
    else merged.push({ ...range });
  }
  return merged;
}

export function buildAuditQaContext(audit: Audit): AuditQaContext {
  const findings = [...audit.findings]
    .sort((left, right) => SEVERITY_RANK[right.severity] - SEVERITY_RANK[left.severity])
    .slice(0, MAX_FINDINGS);
  const selectedFiles = contextSources(audit)
    .map((file) => ({
      file,
      findingCount: findings.filter((finding) => finding.sourceFile === file.path).length,
    }))
    .sort((left, right) => {
      const findingOrder = right.findingCount - left.findingCount;
      if (findingOrder !== 0) return findingOrder;
      const solidityOrder = Number(right.file.path.endsWith(".sol")) - Number(left.file.path.endsWith(".sol"));
      return solidityOrder || left.file.path.localeCompare(right.file.path);
    })
    .slice(0, MAX_SOURCE_FILES);

  const sources: AuditQaContext["sources"] = [];
  let totalSourceCharacters = 0;
  for (const { file } of selectedFiles) {
    if (sources.length >= MAX_SOURCE_EXCERPTS || totalSourceCharacters >= MAX_SOURCE_CHARS) break;
    const lines = file.content.split(/\r?\n/);
    const ranges = rangesForFile(lines, findings, file.path);
    let remainingForFile = Math.min(MAX_SOURCE_FILE_CHARS, MAX_SOURCE_CHARS - totalSourceCharacters);

    for (const range of ranges) {
      if (sources.length >= MAX_SOURCE_EXCERPTS || remainingForFile <= 0) break;
      const numberedLines: string[] = [];
      let excerptEnd = range.start - 1;
      for (let lineNumber = range.start; lineNumber <= range.end; lineNumber += 1) {
        const content = lines[lineNumber - 1];
        if (content === undefined) break;
        const numbered = `${String(lineNumber).padStart(4, "0")}: ${content}`;
        if (numberedLines.join("\n").length + numbered.length > remainingForFile) break;
        numberedLines.push(numbered);
        excerptEnd = lineNumber;
      }
      if (numberedLines.length === 0) continue;
      const code = numberedLines.join("\n");
      const sourceId = `source-${String(sources.length + 1).padStart(2, "0")}`;
      sources.push({ id: sourceId, path: file.path, lineStart: range.start, lineEnd: excerptEnd, code });
      totalSourceCharacters += code.length;
      remainingForFile -= code.length;
    }
  }

  return auditQaContextSchema.parse({
    label: audit.label.slice(0, 300) || "Selected audit",
    findings: findings.map(toQaFinding),
    sources,
  });
}

export function parseAndValidateAuditQaAnswer(
  raw: string,
  context: AuditQaContext,
): AuditQaAnswer | null {
  let decoded: unknown;
  try {
    decoded = JSON.parse(raw);
  } catch {
    return null;
  }

  const parsed = answerSchema.safeParse(decoded);
  if (!parsed.success) return null;

  const findings = new Map(context.findings.map((finding) => [finding.id, finding]));
  const sources = new Map(context.sources.map((source) => [source.id, source]));
  const citations: AuditQaCitation[] = [];
  const seen = new Set<string>();

  for (const reference of parsed.data.citations) {
    const finding = reference.findingId ? findings.get(reference.findingId) : undefined;
    const source = reference.sourceId ? sources.get(reference.sourceId) : undefined;
    if (reference.findingId && !finding) continue;
    if (reference.sourceId && !source) continue;
    if (source) {
      const { lineStart, lineEnd } = reference;
      if (
        lineStart === null ||
        lineEnd === null ||
        lineStart < source.lineStart ||
        lineEnd > source.lineEnd ||
        lineEnd < lineStart ||
        lineEnd - lineStart > 80
      ) {
        continue;
      }
      if (finding?.sourceFile && finding.sourceFile !== source.path) continue;
    } else if (reference.lineStart !== null || reference.lineEnd !== null) {
      continue;
    }
    if (!finding && !source) continue;

    const key = `${reference.findingId ?? ""}:${reference.sourceId ?? ""}:${reference.lineStart ?? ""}:${reference.lineEnd ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    citations.push({
      findingId: finding?.id ?? null,
      findingTitle: finding?.title ?? null,
      sourceId: source?.id ?? null,
      path: source?.path ?? null,
      lineStart: source ? reference.lineStart : null,
      lineEnd: source ? reference.lineEnd : null,
    });
    if (citations.length >= 6) break;
  }

  return { answer: parsed.data.answer, citations };
}