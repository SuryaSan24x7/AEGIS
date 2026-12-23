import { describe, expect, it } from "vitest";
import { runDetectors } from "./detectors";
import { parseProject } from "./parser";

describe("detector regex inputs", () => {
  it("does not throw when an address parameter name contains regex syntax", () => {
    const project = parseProject([
      {
        path: "Vault.sol",
        content: `pragma solidity 0.8.24;
contract Vault {
  function setOwner(address owner) external { storedOwner = owner; }
}`,
      },
    ]);
    const fn = project.contracts[0]?.functions[0];
    if (!fn) throw new Error("Expected parsed function");
    fn.params = "address _owner)";

    expect(() => runDetectors(project, new Set(["aderyn"]))).not.toThrow();
  });
});
