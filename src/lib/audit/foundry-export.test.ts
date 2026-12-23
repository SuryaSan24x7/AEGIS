import { describe, expect, it } from "vitest";
import { strFromU8, unzipSync } from "fflate";
import { createFoundrySourceArchive } from "./foundry-export";

describe("createFoundrySourceArchive", () => {
  it("creates a Foundry project with nested verified source paths", () => {
    const archive = createFoundrySourceArchive({
      address: "0x0000000000000000000000000000000000000001",
      networkName: "Ethereum Mainnet",
      chainId: 1,
      compilerVersion: "0.8.20",
      files: [{ path: "implementation/contracts/Token.sol", content: "contract Token {}" }],
    });
    const entries = unzipSync(archive);

    expect(strFromU8(entries["src/implementation/contracts/Token.sol"]!)).toBe("contract Token {}");
    expect(strFromU8(entries["foundry.toml"]!).includes('src = "src"')).toBe(true);
    expect(strFromU8(entries["README.md"]!).includes("chain ID 1")).toBe(true);
    expect(Boolean(entries["lib/.gitkeep"])).toBe(true);
  });

  it("rejects source paths that could escape the Foundry src directory", () => {
    let error = "";
    try {
      createFoundrySourceArchive({
        address: "0x0000000000000000000000000000000000000001",
        networkName: "Ethereum Mainnet",
        chainId: 1,
        files: [{ path: "../../outside.sol", content: "contract Outside {}" }],
      });
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    }
    expect(error.startsWith("Unsafe source path")).toBe(true);
  });
});
