import { describe, expect, it } from "vitest";
import type { Audit } from "./types";
import { buildAuditQaContext, parseAndValidateAuditQaAnswer } from "./qa";

function sampleAudit(): Audit {
  const source = Array.from({ length: 30 }, (_, index) => `line ${index + 1}`).join("\n");
  return {
    id: "audit-qa-test",
    createdAt: 0,
    inputKind: "source",
    label: "Vault review",
    status: "done",
    stages: [],
    project: {
      files: [{ path: "Vault.sol", content: source }],
      imports: [],
      contracts: [],
      totalLines: 30,
      projectType: "raw-solidity",
    },
    findings: [
      {
        id: "finding-access-control-1",
        title: "Unrestricted withdrawal",
        severity: "high",
        confidence: "high",
        category: "access-control",
        description: "A withdrawal entry point has no caller restriction.",
        impact: "An arbitrary caller may move funds.",
        recommendation: "Restrict the entry point to authorized callers.",
        sourceFile: "Vault.sol",
        lineStart: 4,
        lineEnd: 5,
        scanner: "Built-in checks",
        scannerVersion: "1.0.0",
        vulnerabilityClass: "Unrestricted access",
        references: [],
        dedupKey: "access-control-1",
        correlatedBy: [],
      },
    ],
    scannerRuns: [],
  };
}

describe("grounded audit Q&A references", () => {
  it("includes the matching source excerpt with its original line numbers", () => {
    const context = buildAuditQaContext(sampleAudit());

    expect(context.sources).toHaveLength(1);
    expect(context.sources[0]).toMatchObject({
      path: "Vault.sol",
      lineStart: 1,
      lineEnd: 21,
    });
    expect(context.sources[0]?.code).toContain("0004: line 4");
  });

  it("accepts a source citation only when its lines fall inside the supplied excerpt", () => {
    const context = buildAuditQaContext(sampleAudit());
    const valid = parseAndValidateAuditQaAnswer(
      JSON.stringify({
        answer: "The report flags this entry point as unrestricted.",
        citations: [
          {
            findingId: "finding-access-control-1",
            sourceId: "source-01",
            lineStart: 4,
            lineEnd: 5,
          },
        ],
      }),
      context,
    );

    expect(valid?.citations).toEqual([
      {
        findingId: "finding-access-control-1",
        findingTitle: "Unrestricted withdrawal",
        sourceId: "source-01",
        path: "Vault.sol",
        lineStart: 4,
        lineEnd: 5,
      },
    ]);

    const outOfRange = parseAndValidateAuditQaAnswer(
      JSON.stringify({
        answer: "The supplied excerpt does not contain these lines.",
        citations: [
          {
            findingId: "finding-access-control-1",
            sourceId: "source-01",
            lineStart: 22,
            lineEnd: 24,
          },
        ],
      }),
      context,
    );

    expect(outOfRange?.citations).toEqual([]);
  });
});