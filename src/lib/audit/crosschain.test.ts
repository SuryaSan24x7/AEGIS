import { describe, expect, it } from "vitest";
import { analyzeCrossChain } from "./crosschain";
import { parseProject } from "./parser";

function contractSource(body: string) {
  return `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
import {OFT} from "@layerzerolabs/oft-evm/contracts/OFT.sol";
contract BridgeToken is OFT {
${body}
}`;
}

describe("LayerZero V2 cross-chain checks", () => {
  it("flags an unprotected setPeer entrypoint", () => {
    const project = parseProject([
      {
        path: "BridgeToken.sol",
        content: contractSource(
          "  function setPeer(uint32 eid, bytes32 peer) external { peers[eid] = peer; }",
        ),
      },
    ]);

    const findings = analyzeCrossChain(project);
    expect(
      findings.some(
        (finding) =>
          finding.vulnerabilityClass === "Unprotected LayerZero peer configuration" &&
          finding.severity === "critical",
      ),
    ).toBe(true);
  });

  it("accepts an owner-guarded setPeer entrypoint", () => {
    const project = parseProject([
      {
        path: "BridgeToken.sol",
        content: contractSource(
          "  function setPeer(uint32 eid, bytes32 peer) external onlyOwner { peers[eid] = peer; }",
        ),
      },
    ]);

    const findings = analyzeCrossChain(project);
    expect(
      findings.some(
        (finding) => finding.vulnerabilityClass === "Unprotected LayerZero peer configuration",
      ),
    ).toBe(false);
  });

  it("flags lzReceive without endpoint authentication", () => {
    const project = parseProject([
      {
        path: "BridgeToken.sol",
        content: contractSource(
          "  function lzReceive(bytes calldata payload) external { process(payload); }",
        ),
      },
    ]);

    const findings = analyzeCrossChain(project);
    expect(
      findings.some(
        (finding) =>
          finding.vulnerabilityClass === "LayerZero receive endpoint not authenticated" &&
          finding.severity === "high",
      ),
    ).toBe(true);
  });
});
