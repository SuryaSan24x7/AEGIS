import type { AiSummary, Audit, Finding } from "./types";
import { CONF_RANK, SEV_RANK } from "./correlate";

/**
 * Triage & explanation engine.
 *
 * Produces the audit's analyst layer: an executive summary, a prioritized
 * remediation queue, concrete attack scenarios, architectural risk notes, and
 * false-positive guidance. Deterministic template engine today; the interface
 * (`AiSummary.source`) is ready for an LLM-backed generator behind the same shape.
 */

const SEV_LABEL: Record<Finding["severity"], string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  informational: "Informational",
  optimization: "Gas optimization",
};

function countBy(findings: Finding[]) {
  const bySeverity = new Map<Finding["severity"], number>();
  for (const f of findings)
    bySeverity.set(f.severity, (bySeverity.get(f.severity) ?? 0) + 1);
  return bySeverity;
}

function attackScenarioFor(f: Finding): string | null {
  const where = `${f.contract ?? "the contract"}${f.function ? `.${f.function}()` : ""}`;
  switch (f.category) {
    case "reentrancy":
      return `An attacker deploys a malicious contract with a fallback that calls back into ${where} before the first invocation updates state. Each re-entry repeats the payout with the attacker's pre-call balance still intact, looping until the contract is drained.`;
    case "access-control":
      return `Any externally owned account calls ${where} directly — no privileged key required. The attacker invokes the unprotected function to move funds, seize ownership, or destroy the contract in a single transaction.`;
    case "oracle":
      return `An attacker takes a flash loan, skews the pool reserves inside one transaction, then calls ${where} so it prices against the manipulated reserves — buying cheap or borrowing over-valued — and unwinds the loan with profit.`;
    case "randomness":
      return `An attacker contract pre-computes the same block-derived value used by ${where} and only commits when the outcome favors it, winning every round of the lottery/draw.`;
    case "upgradeability":
      return `The attacker points the delegatecall/proxy target at a malicious implementation, executing arbitrary code in ${f.contract ?? "the contract"}'s storage context — overwriting owner slots and draining balances.`;
    case "cross-chain":
      return `An attacker abuses unauthenticated cross-chain configuration or message delivery in ${where}, making a remote chain appear trusted and potentially minting, releasing, or misrouting assets.`;
    case "denial-of-service":
      return `The attacker grows the iterated data structure (e.g. by mass-registering) until ${where} exceeds the block gas limit and can never execute again, permanently freezing the funds it guards.`;
    case "arithmetic":
      return `The attacker crafts inputs that wrap a balance or counter past its integer bounds in ${where}, turning a tiny deposit into a near-maximum balance and withdrawing far more than deposited.`;
    case "mev":
      return `A searcher observes the pending approval change in the mempool and front-runs it, spending the old allowance; the new allowance then lets them spend again.`;
    default:
      return null;
  }
}

export function generateAiSummary(
  audit: Pick<Audit, "findings" | "score" | "project" | "bytecode" | "onchain">,
): AiSummary {
  const { findings, score } = audit;
  const bySeverity = countBy(findings);
  const critical = bySeverity.get("critical") ?? 0;
  const high = bySeverity.get("high") ?? 0;
  const medium = bySeverity.get("medium") ?? 0;

  const prioritized = [...findings].sort(
    (a, b) =>
      SEV_RANK[b.severity] * 10 + CONF_RANK[b.confidence] -
      (SEV_RANK[a.severity] * 10 + CONF_RANK[a.confidence]),
  );

  const topNames = prioritized
    .filter((f) => SEV_RANK[f.severity] >= SEV_RANK.medium)
    .slice(0, 3)
    .map((f) => f.vulnerabilityClass.toLowerCase());

  let executiveSummary: string;
  if (findings.length === 0) {
    executiveSummary =
      "No vulnerabilities were detected by the active engines. This is not a guarantee of safety: heuristic static analysis cannot reason about business logic, economic incentives, or cross-contract state. A manual review is still recommended before mainnet deployment.";
  } else {
    const sevParts = [
      critical > 0 ? `${critical} critical` : null,
      high > 0 ? `${high} high` : null,
      medium > 0 ? `${medium} medium` : null,
    ].filter(Boolean);
    const riskWord =
      critical > 0
        ? "severe, exploitable weaknesses requiring immediate remediation before any deployment"
        : high > 0
          ? "serious weaknesses that should be fixed before handling real value"
          : "moderate issues that should be addressed as part of hardening";
    executiveSummary = `The scan surfaced ${findings.length} finding${findings.length > 1 ? "s" : ""} (${sevParts.join(", ")}), indicating ${riskWord}. ${
      topNames.length
        ? `The dominant risks are ${topNames.join(", ")}. `
        : ""
    }Overall security score: ${score?.score ?? "—"}/100 (grade ${score?.grade ?? "—"}). ${
      critical + high > 0
        ? "Remediate the prioritized queue below top-down; each item includes concrete fix guidance."
        : "Address the remaining items to raise assurance, then consider an external manual audit for full coverage."
    }`;
  }

  const attackScenarios = prioritized
    .map((f) => ({ findingId: f.id, scenario: attackScenarioFor(f) }))
    .filter((s): s is { findingId: string; scenario: string } => s.scenario !== null)
    .slice(0, 5);

  const architecturalRisks: string[] = [];
  if (audit.onchain?.proxy?.isProxy || audit.bytecode?.isMinimalProxy) {
    architecturalRisks.push(
      "Proxy pattern detected — upgrade safety depends on storage-layout discipline and admin key custody, which static analysis cannot fully verify.",
    );
  }
  if (audit.project?.contracts.some((c) => c.usesAssembly))
    architecturalRisks.push(
      "Inline assembly bypasses compiler safety checks; every assembly block needs manual review.",
    );
  if (
    findings.some((f) => f.category === "centralization")
  )
    architecturalRisks.push(
      "Privileged functions concentrate protocol control in few keys — adopt multisig + timelock and document trust assumptions.",
    );
  if (audit.onchain?.implementationSource)
    architecturalRisks.push(
      `Proxy and implementation sources were reviewed together (${audit.onchain.implementationSource.contractName}); storage compatibility still requires comparison with the previous implementation.`,
    );
  if (findings.some((f) => f.category === "cross-chain"))
    architecturalRisks.push(
      "Cross-chain security depends on every configured peer, EID, decimal conversion, and destination execution option; verify the complete deployment matrix.",
    );
  if (audit.bytecode?.hasDelegatecall && !audit.project)
    architecturalRisks.push(
      "Bytecode-only analysis of a DELEGATECALL-bearing contract limits confidence; obtain verified source for full coverage.",
    );
  if (findings.some((f) => f.category === "denial-of-service"))
    architecturalRisks.push(
      "Gas-bound loops create liveness risk: functions may become uncallable as state grows, regardless of access control.",
    );

  const falsePositiveNotes = prioritized
    .filter((f) => f.confidence === "low" || f.aiVerdict === "needs-manual-verification")
    .slice(0, 5)
    .map((f) => ({
      findingId: f.id,
      note:
        f.id && f.vulnerabilityClass.includes("Return Value")
          ? "Heuristic: if the target token reverts on failure (OpenZeppelin-style), this is safe. Confirm the token's behavior before acting."
          : "Low detector confidence — confirm reachability and business intent manually before prioritizing a fix.",
    }));

  return {
    executiveSummary,
    prioritizedFindingIds: prioritized.map((f) => f.id),
    attackScenarios,
    architecturalRisks,
    falsePositiveNotes,
    source: "deterministic-fallback",
  };
}

export function severityLabel(s: Finding["severity"]): string {
  return SEV_LABEL[s];
}
