import { describe, expect, it } from "vitest";
import { getNetwork } from "./networks";
import { findReferenceDeployment, REFERENCE_DEPLOYMENTS } from "./references";

describe("verified network and contract registry", () => {
  it("supports Unichain with chain ID 130", () => {
    expect(getNetwork(130)).toMatchObject({ name: "Unichain Mainnet", chainId: 130 });
  });

  it("maps the Base LayerZero endpoint to EID 30184", () => {
    expect(
      findReferenceDeployment(8453, "0x1a44076050125825900e736c501f859c50fE728c"),
    ).toMatchObject({ contractId: "layerzero-v2-endpoint", eid: 30184 });
  });

  it("finds the supplied Unichain USDT0 OFT address case-insensitively", () => {
    expect(
      findReferenceDeployment(130, "0x9151434B16B9763660705744891FA906F660ECC5"),
    ).toMatchObject({ contractId: "usdt0-unichain", name: "USDT0" });
  });

  it("uses unique keys for tracked deployments", () => {
    expect(new Set(REFERENCE_DEPLOYMENTS.map((deployment) => deployment.key)).size).toBe(
      REFERENCE_DEPLOYMENTS.length,
    );
  });
});
