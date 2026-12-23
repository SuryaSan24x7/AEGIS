import type { Finding, ParsedContract, ParsedFunction, ParsedProject } from "./types";

let counter = 0;

function id() {
  counter += 1;
  return `cc_${counter.toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

function hasPrivilegedGuard(fn: ParsedFunction): boolean {
  return (
    fn.modifiers.some((modifier) =>
      /onlyOwner|onlyAdmin|onlyRole|onlyGovernance|requiresAuth|restricted|auth/i.test(modifier),
    ) ||
    /_checkOwner\s*\(|_checkRole\s*\(|require\s*\(\s*msg\.sender\s*==|if\s*\(\s*msg\.sender\s*!=/.test(
      fn.body,
    )
  );
}

function hasEndpointGuard(fn: ParsedFunction): boolean {
  return (
    fn.modifiers.some((modifier) => /onlyEndpoint|onlyLayerZero|onlyLzEndpoint/i.test(modifier)) ||
    /require\s*\([^;]*msg\.sender[^;]*(endpoint|lzEndpoint)|if\s*\([^;]*msg\.sender[^;]*(endpoint|lzEndpoint)/i.test(
      fn.body,
    )
  );
}

function isLayerZeroProject(project: ParsedProject): boolean {
  return (
    project.imports.some((path) => /layerzerolabs|LayerZero|OApp|OFT/i.test(path)) ||
    project.files.some((file) =>
      /\b(OFT|OFTAdapter|OFTCore|OAppCore|IOAppCore|ILayerZeroEndpointV2|MessagingFee|lzReceive|_lzReceive|lzSend|setPeer)\b/.test(
        file.content,
      ),
    )
  );
}

function isOft(contract: ParsedContract): boolean {
  return contract.inherits.some((parent) => /(^|\W)(OFT|OFTAdapter|OFTCore)($|\W)/i.test(parent));
}

function finding(
  contract: ParsedContract,
  fn: ParsedFunction,
  input: {
    id: string;
    title: string;
    severity: Finding["severity"];
    description: string;
    impact: string;
    recommendation: string;
    evidence: string;
  },
): Finding {
  return {
    id: id(),
    title: input.title,
    severity: input.severity,
    confidence: "high",
    category: "cross-chain",
    description: input.description,
    impact: input.impact,
    recommendation: input.recommendation,
    contract: contract.name,
    function: fn.name,
    sourceFile: fn.file,
    lineStart: fn.lineStart,
    lineEnd: fn.lineEnd,
    scanner: "LayerZero & OFT",
    scannerVersion: "v2-rules-1.0",
    vulnerabilityClass: input.id,
    cwe: "CWE-284",
    references: [
      "https://docs.layerzero.network/v2/developers/evm/oft/quickstart",
      "https://docs.layerzero.network/v2/developers/evm/oapp/overview",
    ],
    evidence: input.evidence,
    dedupKey: `crosschain:${input.id}:${contract.name}:${fn.name}`,
    correlatedBy: [],
  };
}

/** LayerZero V2 / OFT-specific source checks. These complement generic access-control rules. */
export function analyzeCrossChain(project: ParsedProject): Finding[] {
  if (!isLayerZeroProject(project)) return [];
  const findings: Finding[] = [];

  for (const contract of project.contracts) {
    if (contract.kind === "interface") continue;

    for (const fn of contract.functions) {
      const external = fn.visibility === "public" || fn.visibility === "external";
      if (!external) continue;

      if (/^(setPeer|setPeers)$/i.test(fn.name) && !hasPrivilegedGuard(fn)) {
        findings.push(
          finding(contract, fn, {
            id: "Unprotected LayerZero peer configuration",
            title: "Anyone can change trusted LayerZero peers",
            severity: "critical",
            description: `${contract.name}.${fn.name}() updates cross-chain peer trust without an owner or role guard. A malicious peer can be authorized as a trusted remote contract.`,
            impact: "An attacker can point a chain endpoint ID at their own remote contract and forge token mint/release messages or protocol commands.",
            recommendation: "Restrict peer configuration to a multisig-controlled owner or governance role and emit an event containing the EID and bytes32 peer.",
            evidence: `${fn.visibility} ${fn.name} has no privileged modifier or inline owner check.`,
          }),
        );
      }

      if (/^setDelegate$/i.test(fn.name) && !hasPrivilegedGuard(fn)) {
        findings.push(
          finding(contract, fn, {
            id: "Unprotected LayerZero delegate configuration",
            title: "LayerZero delegate can be replaced without authorization",
            severity: "high",
            description: `${contract.name}.${fn.name}() changes the endpoint delegate without a privileged guard.`,
            impact: "A malicious delegate may gain control over endpoint configuration and message handling assumptions.",
            recommendation: "Gate delegate changes behind the same multisig or governance role used for peer administration.",
            evidence: `${fn.visibility} ${fn.name} has no privileged modifier or inline owner check.`,
          }),
        );
      }

      if (/^lzReceive$/i.test(fn.name) && !hasEndpointGuard(fn)) {
        findings.push(
          finding(contract, fn, {
            id: "LayerZero receive endpoint not authenticated",
            title: "Cross-chain message entrypoint does not verify the endpoint",
            severity: "high",
            description: `${contract.name}.lzReceive() is externally reachable without an onlyEndpoint modifier or an equivalent msg.sender check.`,
            impact: "A caller may invoke message handling directly and bypass LayerZero endpoint delivery assumptions.",
            recommendation: "Use the LayerZero OApp base implementation or require msg.sender to be the canonical endpoint before processing any message.",
            evidence: "No endpoint modifier or inline endpoint identity check was found.",
          }),
        );
      }

      if (/^setEnforcedOptions$/i.test(fn.name) && !hasPrivilegedGuard(fn)) {
        findings.push(
          finding(contract, fn, {
            id: "Unprotected LayerZero enforced options",
            title: "Anyone can weaken enforced execution options",
            severity: "medium",
            description: `${contract.name}.${fn.name}() can change enforced gas/options without privileged authorization.`,
            impact: "An attacker can make destination execution unreliable or change the gas assumptions used for cross-chain messages.",
            recommendation: "Restrict enforced options to governance and validate minimum destination gas for every supported EID and message type.",
            evidence: `${fn.visibility} ${fn.name} has no privileged modifier or inline owner check.`,
          }),
        );
      }
    }

    if (isOft(contract)) {
      findings.push({
        id: id(),
        title: "LayerZero OFT deployment requires cross-chain configuration review",
        severity: "informational",
        confidence: "high",
        category: "cross-chain",
        description: `${contract.name} implements the OFT pattern. Review every configured EID/peer pair, local/shared decimal conversion, adapter custody, and destination gas options as one system.`,
        impact: "Correct Solidity on one chain cannot compensate for a wrong peer, decimal conversion, or execution option on another chain.",
        recommendation: "Test send/receive invariants on every supported path, verify peers as bytes32 addresses, and monitor total omnichain supply and locked adapter collateral.",
        contract: contract.name,
        sourceFile: contract.file,
        lineStart: contract.lineStart,
        scanner: "LayerZero & OFT",
        scannerVersion: "v2-rules-1.0",
        vulnerabilityClass: "OFT cross-chain review scope",
        references: ["https://docs.layerzero.network/v2/developers/evm/oft/quickstart"],
        evidence: `OFT inheritance detected: ${contract.inherits.join(", ")}`,
        dedupKey: `crosschain:oft-scope:${contract.name}`,
        correlatedBy: [],
      });
    }
  }

  return findings;
}
