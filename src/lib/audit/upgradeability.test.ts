import { describe, expect, it } from "vitest";
import { runDetectors } from "./detectors";
import { parseProject } from "./parser";

describe("upgradeable implementation checks", () => {
  it("flags an initializer without a locked implementation constructor", () => {
    const project = parseProject([
      {
        path: "Vault.sol",
        content: `pragma solidity 0.8.24;
contract Vault is Initializable {
  function initialize(address owner) external initializer { _transferOwnership(owner); }
}`,
      },
    ]);

    expect(
      runDetectors(project, new Set(["aderyn"])).some(
        (finding) => finding.vulnerabilityClass === "Uninitialized Implementation",
      ),
    ).toBe(true);
  });

  it("accepts an implementation constructor that disables initializers", () => {
    const project = parseProject([
      {
        path: "Vault.sol",
        content: `pragma solidity 0.8.24;
contract Vault is Initializable {
  constructor() { _disableInitializers(); }
  function initialize(address owner) external initializer { _transferOwnership(owner); }
}`,
      },
    ]);

    expect(
      runDetectors(project, new Set(["aderyn"])).some(
        (finding) => finding.vulnerabilityClass === "Uninitialized Implementation",
      ),
    ).toBe(false);
  });
});
