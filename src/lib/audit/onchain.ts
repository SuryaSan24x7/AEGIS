import type { OnchainInfo, SourceFile, VerifiedContractSource } from "./types";
import { getNetwork } from "./networks";
import { minimalProxyTarget } from "./bytecode";

/**
 * On-chain retrieval layer: fetches deployed bytecode via public JSON-RPC,
 * resolves EIP-1967 proxy storage slots, and pulls verified source from Sourcify.
 * Pure fetch — safe in any runtime. Every call has a bounded timeout and the
 * RPC list is tried in order until one answers.
 */

const EIP1967_IMPL_SLOT =
  "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_BEACON_SLOT =
  "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";

const ZERO_ADDR = "0x00000000000000000000000000000000000000";
const BEACON_IMPLEMENTATION_SELECTOR = "0x5c60da1b";

async function rpcCall(rpcUrl: string, method: string, params: unknown[]): Promise<unknown> {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(9000),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const json = (await res.json()) as { result?: unknown; error?: { message?: string } };
  if (json.error) throw new Error(json.error.message ?? "RPC error");
  return json.result;
}

async function rpcWithFailover<T>(
  rpcUrls: string[],
  method: string,
  params: unknown[],
): Promise<T> {
  let lastErr: Error | null = null;
  for (const url of rpcUrls) {
    try {
      return (await rpcCall(url, method, params)) as T;
    } catch (e) {
      lastErr = e instanceof Error ? e : new Error(String(e));
    }
  }
  throw lastErr ?? new Error("All RPC endpoints failed");
}

function slotToAddress(slotValue: string): string | null {
  const hex = slotValue.replace(/^0x/, "").padStart(64, "0");
  const addr = `0x${hex.slice(24).toLowerCase()}`;
  return addr === ZERO_ADDR ? null : addr;
}

async function fetchSourcifySource(
  chainId: number,
  address: string,
): Promise<VerifiedContractSource | null> {
  const lower = address.toLowerCase();
  const endpoints = [
    `https://sourcify.dev/server/files/any/${chainId}/${lower}`,
    `https://sourcify.dev/server/files/${chainId}/${lower}`,
  ];
  for (const url of endpoints) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(9000) });
      if (!res.ok) continue;
      const json = (await res.json()) as
        | { files?: { name?: string; path?: string; content: string }[] }
        | { name?: string; path?: string; content: string }[];
      const rawFiles = Array.isArray(json) ? json : (json.files ?? []);
      const files: SourceFile[] = rawFiles
        .filter((f) => typeof f.content === "string")
        .map((f) => ({ path: f.path ?? f.name ?? "unknown", content: f.content }));

      const solFiles = files.filter((f) => f.path.endsWith(".sol"));
      if (solFiles.length === 0) continue;

      const firstSolFile = solFiles[0];
      if (!firstSolFile) continue;
      let contractName = firstSolFile.path.split("/").pop()?.replace(/\.sol$/, "") ?? "Contract";
      let compilerVersion: string | undefined;
      const metaFile = files.find((f) => f.path.endsWith("metadata.json"));
      if (metaFile) {
        try {
          const meta = JSON.parse(metaFile.content) as {
            compiler?: { version?: string };
            settings?: { compilationTarget?: Record<string, string> };
          };
          compilerVersion = meta.compiler?.version;
          const target = meta.settings?.compilationTarget;
          if (target) contractName = Object.values(target)[0] ?? contractName;
        } catch {
          /* metadata optional */
        }
      }

      return {
        contractName,
        ...(compilerVersion === undefined ? {} : { compilerVersion }),
        files: solFiles,
        provider: "sourcify",
      };
    } catch {
      /* try next endpoint */
    }
  }
  return null;
}

export async function fetchOnchainInfo(chainId: number, address: string): Promise<OnchainInfo> {
  const network = getNetwork(chainId);
  if (!network) throw new Error(`Unsupported network (chainId ${chainId})`);

  const bytecode = await rpcWithFailover<string>(network.rpcUrls, "eth_getCode", [
    address,
    "latest",
  ]);

  const info: OnchainInfo = {
    chainId,
    networkName: network.name,
    address,
    isContract: bytecode !== "0x" && bytecode.length > 2,
    bytecode,
  };

  if (!info.isContract) return info;

  const minimalTarget = minimalProxyTarget(bytecode);
  if (minimalTarget) {
    info.proxy = { isProxy: true, type: "minimal-proxy", implementation: minimalTarget };
  } else {
    try {
      const [implSlot, beaconSlot] = await Promise.all([
        rpcWithFailover<string>(network.rpcUrls, "eth_getStorageAt", [
          address,
          EIP1967_IMPL_SLOT,
          "latest",
        ]).catch(() => null),
        rpcWithFailover<string>(network.rpcUrls, "eth_getStorageAt", [
          address,
          EIP1967_BEACON_SLOT,
          "latest",
        ]).catch(() => null),
      ]);
      const impl = implSlot ? slotToAddress(implSlot) : null;
      const beacon = beaconSlot ? slotToAddress(beaconSlot) : null;
      if (impl) {
        info.proxy = { isProxy: true, type: "eip-1967-transparent", implementation: impl };
      } else if (beacon) {
        info.proxy = { isProxy: true, type: "eip-1967-beacon", beacon };
        try {
          const beaconResult = await rpcWithFailover<string>(network.rpcUrls, "eth_call", [
            { to: beacon, data: BEACON_IMPLEMENTATION_SELECTOR },
            "latest",
          ]);
          const beaconImplementation = slotToAddress(beaconResult);
          if (beaconImplementation) info.proxy.implementation = beaconImplementation;
        } catch {
          /* beacon implementation resolution is best-effort */
        }
      }
    } catch {
      /* proxy detection is best-effort */
    }
  }

  if (network.sourcifySupported) {
    const ownSource = await fetchSourcifySource(chainId, address);
    if (ownSource) info.verifiedSource = ownSource;

    const implementation = info.proxy?.implementation;
    if (implementation && implementation.toLowerCase() !== address.toLowerCase()) {
      const implementationSource = await fetchSourcifySource(chainId, implementation);
      if (implementationSource) info.implementationSource = implementationSource;
    }
  }

  return info;
}
