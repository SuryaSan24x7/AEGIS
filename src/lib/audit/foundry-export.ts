import { strToU8, zipSync } from "fflate";
import type { Audit, SourceFile } from "./types";

type FoundryBundleAudit = Pick<Audit, "address" | "network" | "onchain" | "project">;

export function hasVerifiedSource(audit: FoundryBundleAudit): boolean {
  return Boolean(
    audit.onchain?.verifiedSource?.files.length ||
    audit.onchain?.implementationSource?.files.length,
  );
}

function safeSourcePath(path: string): string {
  const normalized = path.replace(/\\/g, "/");
  if (normalized.startsWith("/") || /^[a-zA-Z]:/.test(normalized) || normalized.includes("\0")) {
    throw new Error(`Unsafe source path returned by the verifier: ${path}`);
  }

  const segments = normalized.split("/").filter((segment) => segment && segment !== ".");
  if (!segments.length || segments.some((segment) => segment === "..")) {
    throw new Error(`Unsafe source path returned by the verifier: ${path}`);
  }

  const safePath = segments.join("/");
  if (!safePath.toLowerCase().endsWith(".sol")) {
    throw new Error(`Unexpected non-Solidity source path: ${path}`);
  }
  return safePath;
}

export function createFoundrySourceArchive(input: {
  address: string;
  networkName: string;
  chainId: number;
  compilerVersion?: string;
  files: SourceFile[];
}): Uint8Array {
  const entries: Record<string, Uint8Array> = {};
  const sourceFiles = input.files.filter((file) => file.path.toLowerCase().endsWith(".sol"));

  if (!sourceFiles.length) {
    throw new Error("No verified Solidity source files are available to export.");
  }

  for (const file of sourceFiles) {
    const path = `src/${safeSourcePath(file.path)}`;
    if (entries[path]) {
      throw new Error(`The verified source contains duplicate file paths: ${path}`);
    }
    entries[path] = strToU8(file.content);
  }

  const compiler = input.compilerVersion
    ? `\nCompiler reported by Sourcify: ${input.compilerVersion}\n`
    : "";
  entries["foundry.toml"] = strToU8(
    `[profile.default]
src = "src"
out = "out"
libs = ["lib"]
auto_detect_solc = true
`,
  );
  entries["lib/.gitkeep"] = new Uint8Array();
  entries["README.md"] = strToU8(
    `# Fetched contract source

This Foundry project was generated from verified source returned by Sourcify.

- Network: ${input.networkName} (chain ID ${input.chainId})
- Address: ${input.address}
${compiler}

Only Solidity source files were included. This archive may need additional dependency sources and remappings before it compiles. Review the files and their provenance before using them.

Extract this archive at the root of a repository containing the Slither GitHub Actions workflow, then commit and push it or open a pull request to run the scan.
`,
  );

  return zipSync(entries, { level: 6 });
}

export function downloadFoundrySourceBundle(audit: FoundryBundleAudit): string | null {
  if (!audit.onchain || !hasVerifiedSource(audit)) return null;
  const files = audit.project?.files ?? [];
  const source = audit.onchain.implementationSource ?? audit.onchain.verifiedSource;
  if (!source) return null;

  const bytes = createFoundrySourceArchive({
    address: audit.address ?? audit.onchain.address,
    networkName: audit.onchain.networkName,
    chainId: audit.onchain.chainId,
    ...(source.compilerVersion ? { compilerVersion: source.compilerVersion } : {}),
    files,
  });
  const safeNetwork = audit.onchain.networkName.toLowerCase().replace(/[^a-z0-9]+/g, "-");
  const filename = `aegis-foundry-${safeNetwork}-${audit.onchain.address.slice(2, 10).toLowerCase()}.zip`;
  const buffer = new Uint8Array(bytes.byteLength);
  buffer.set(bytes);
  const url = URL.createObjectURL(new Blob([buffer], { type: "application/zip" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  return filename;
}
