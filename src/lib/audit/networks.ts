// ─── Modular EVM network registry ───────────────────────────────────────────
// Adding a new chain = adding an entry here. Nothing in the engine hardcodes
// network logic.

export interface EvmNetwork {
  chainId: number;
  name: string;
  shortName: string;
  testnet: boolean;
  rpcUrls: string[];
  explorer: string;
  explorerApi?: string;
  sourcifySupported: boolean;
  nativeCurrency: string;
}

export const NETWORKS: EvmNetwork[] = [
  {
    chainId: 1,
    name: "Ethereum Mainnet",
    shortName: "Ethereum",
    testnet: false,
    rpcUrls: ["https://eth.llamarpc.com", "https://ethereum-rpc.publicnode.com", "https://rpc.ankr.com/eth"],
    explorer: "https://etherscan.io",
    sourcifySupported: true,
    nativeCurrency: "ETH",
  },
  {
    chainId: 11155111,
    name: "Sepolia Testnet",
    shortName: "Sepolia",
    testnet: true,
    rpcUrls: ["https://rpc.sepolia.org", "https://ethereum-sepolia-rpc.publicnode.com", "https://1rpc.io/sepolia"],
    explorer: "https://sepolia.etherscan.io",
    sourcifySupported: true,
    nativeCurrency: "ETH",
  },
  {
    chainId: 17000,
    name: "Holesky Testnet",
    shortName: "Holesky",
    testnet: true,
    rpcUrls: ["https://ethereum-holesky-rpc.publicnode.com", "https://1rpc.io/holesky"],
    explorer: "https://holesky.etherscan.io",
    sourcifySupported: true,
    nativeCurrency: "ETH",
  },
  {
    chainId: 56,
    name: "BNB Smart Chain",
    shortName: "BNB Chain",
    testnet: false,
    rpcUrls: ["https://bsc-dataseed.binance.org", "https://bsc-rpc.publicnode.com"],
    explorer: "https://bscscan.com",
    sourcifySupported: true,
    nativeCurrency: "BNB",
  },
  {
    chainId: 137,
    name: "Polygon PoS",
    shortName: "Polygon",
    testnet: false,
    rpcUrls: ["https://polygon-rpc.com", "https://polygon-bor-rpc.publicnode.com"],
    explorer: "https://polygonscan.com",
    sourcifySupported: true,
    nativeCurrency: "POL",
  },
  {
    chainId: 42161,
    name: "Arbitrum One",
    shortName: "Arbitrum",
    testnet: false,
    rpcUrls: ["https://arb1.arbitrum.io/rpc", "https://arbitrum-one-rpc.publicnode.com"],
    explorer: "https://arbiscan.io",
    sourcifySupported: true,
    nativeCurrency: "ETH",
  },
  {
    chainId: 10,
    name: "OP Mainnet",
    shortName: "Optimism",
    testnet: false,
    rpcUrls: ["https://mainnet.optimism.io", "https://optimism-rpc.publicnode.com"],
    explorer: "https://optimistic.etherscan.io",
    sourcifySupported: true,
    nativeCurrency: "ETH",
  },
  {
    chainId: 8453,
    name: "Base",
    shortName: "Base",
    testnet: false,
    rpcUrls: ["https://mainnet.base.org", "https://base-rpc.publicnode.com"],
    explorer: "https://basescan.org",
    sourcifySupported: true,
    nativeCurrency: "ETH",
  },
  {
    chainId: 43114,
    name: "Avalanche C-Chain",
    shortName: "Avalanche",
    testnet: false,
    rpcUrls: ["https://api.avax.network/ext/bc/C/rpc", "https://avalanche-c-chain-rpc.publicnode.com"],
    explorer: "https://snowscan.xyz",
    sourcifySupported: true,
    nativeCurrency: "AVAX",
  },
  {
    chainId: 250,
    name: "Fantom Opera",
    shortName: "Fantom",
    testnet: false,
    rpcUrls: ["https://rpc.ftm.tools", "https://fantom-rpc.publicnode.com"],
    explorer: "https://ftmscan.com",
    sourcifySupported: true,
    nativeCurrency: "FTM",
  },
  {
    chainId: 59144,
    name: "Linea",
    shortName: "Linea",
    testnet: false,
    rpcUrls: ["https://rpc.linea.build", "https://linea-rpc.publicnode.com"],
    explorer: "https://lineascan.build",
    sourcifySupported: true,
    nativeCurrency: "ETH",
  },
  {
    chainId: 130,
    name: "Unichain Mainnet",
    shortName: "Unichain",
    testnet: false,
    rpcUrls: ["https://mainnet.unichain.org", "https://unichain-rpc.publicnode.com"],
    explorer: "https://uniscan.xyz",
    sourcifySupported: true,
    nativeCurrency: "ETH",
  },
  {
    chainId: 324,
    name: "zkSync Era",
    shortName: "zkSync",
    testnet: false,
    rpcUrls: ["https://mainnet.era.zksync.io", "https://zksync-era-rpc.publicnode.com"],
    explorer: "https://explorer.zksync.io",
    sourcifySupported: false,
    nativeCurrency: "ETH",
  },
];

export function getNetwork(chainId: number): EvmNetwork | undefined {
  return NETWORKS.find((n) => n.chainId === chainId);
}

export function isValidEvmAddress(addr: string): boolean {
  return /^0x[a-fA-F0-9]{40}$/.test(addr.trim());
}
