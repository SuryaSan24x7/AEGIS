import { NETWORKS } from "./networks";

/** User-supplied, publicly documented deployments. Inclusion is not an audit endorsement. */
export type ReferenceCategory = "layerzero" | "stablecoin" | "wormhole" | "defi";

export interface ContractDeployment {
  chainId: number;
  address: string;
  eid?: number | undefined;
}

export interface ReferenceContract {
  id: string;
  name: string;
  protocol: string;
  category: ReferenceCategory;
  description: string;
  tags: string[];
  deployments: ContractDeployment[];
}

export interface ReferenceDeployment extends ContractDeployment {
  key: string;
  contractId: string;
  name: string;
  protocol: string;
  category: ReferenceCategory;
  description: string;
  tags: string[];
}

export const REFERENCE_CATEGORY_LABELS: Record<ReferenceCategory, string> = {
  layerzero: "LayerZero / OFT",
  stablecoin: "Stablecoins",
  wormhole: "Wormhole",
  defi: "DEX & infrastructure",
};

const LZ_ENDPOINT = "0x1a44076050125825900e736c501f859c50fE728c";

export const REFERENCE_CONTRACTS: ReferenceContract[] = [
  {
    id: "layerzero-v2-endpoint",
    name: "LayerZero V2 Endpoint",
    protocol: "LayerZero",
    category: "layerzero",
    description: "Canonical LayerZero V2 messaging endpoint with its chain-specific endpoint ID.",
    tags: ["endpoint", "bridge", "omnichain", "messaging"],
    deployments: [
      { chainId: 1, address: LZ_ENDPOINT, eid: 30101 },
      { chainId: 42161, address: LZ_ENDPOINT, eid: 30110 },
      { chainId: 10, address: LZ_ENDPOINT, eid: 30111 },
      { chainId: 8453, address: LZ_ENDPOINT, eid: 30184 },
      { chainId: 137, address: LZ_ENDPOINT, eid: 30109 },
    ],
  },
  {
    id: "layerzero-zro-arbitrum",
    name: "LayerZero (ZRO)",
    protocol: "LayerZero",
    category: "layerzero",
    description: "ZRO token deployment on Arbitrum One.",
    tags: ["token", "zro", "governance"],
    deployments: [{ chainId: 42161, address: "0x6985884c4392d348587b19cb9eaaf157f13271cd" }],
  },
  {
    id: "alt-oft-optimism",
    name: "ALTOFT",
    protocol: "LayerZero OFT",
    category: "layerzero",
    description: "LayerZero Omnichain Fungible Token example on OP Mainnet.",
    tags: ["oft", "token", "omnichain"],
    deployments: [{ chainId: 10, address: "0x85af271d1dfcbf53486d996f61d7ff0bba5582ea" }],
  },
  {
    id: "apxeth-oft-optimism",
    name: "apxETHOFT",
    protocol: "LayerZero OFT",
    category: "layerzero",
    description: "apxETH Omnichain Fungible Token deployment on OP Mainnet.",
    tags: ["oft", "token", "apxeth", "omnichain"],
    deployments: [{ chainId: 10, address: "0x16ed8e219cde31e14a80dcb6c9127a5ec6e88e46" }],
  },
  {
    id: "dinero-oft-optimism",
    name: "DINEROOFT",
    protocol: "LayerZero OFT",
    category: "layerzero",
    description: "DINERO Omnichain Fungible Token deployment on OP Mainnet.",
    tags: ["oft", "token", "dinero", "omnichain"],
    deployments: [{ chainId: 10, address: "0x09d9420332bff75522a45fcff4855f82a0a3ff50" }],
  },
  {
    id: "usdt0-unichain",
    name: "USDT0",
    protocol: "LayerZero OFT",
    category: "layerzero",
    description: "Omnichain USDT deployment using the LayerZero OFT standard on Unichain.",
    tags: ["oft", "stablecoin", "usdt", "usdt0", "omnichain"],
    deployments: [{ chainId: 130, address: "0x9151434b16b9763660705744891fa906f660ecc5" }],
  },
  {
    id: "wbtc-oft-unichain",
    name: "wBTC OFT",
    protocol: "LayerZero OFT",
    category: "layerzero",
    description: "Wrapped BTC Omnichain Fungible Token deployment on Unichain.",
    tags: ["oft", "token", "wbtc", "bitcoin", "omnichain"],
    deployments: [{ chainId: 130, address: "0x0555e30da8f98308edb960aa94c0db47230d2b9c" }],
  },
  {
    id: "usdc",
    name: "USD Coin (USDC)",
    protocol: "Circle",
    category: "stablecoin",
    description: "Native USDC token deployments for one-click token contract inspection.",
    tags: ["token", "stablecoin", "usdc", "circle"],
    deployments: [
      { chainId: 1, address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" },
      { chainId: 42161, address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831" },
      { chainId: 8453, address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
      { chainId: 130, address: "0x078d782b760474a361dda0af3839290b0ef57ad6" },
    ],
  },
  {
    id: "usdt-ethereum",
    name: "Tether USD (USDT)",
    protocol: "Tether",
    category: "stablecoin",
    description: "USDT token deployment on Ethereum Mainnet.",
    tags: ["token", "stablecoin", "usdt", "tether"],
    deployments: [{ chainId: 1, address: "0xdAC17F958D2ee523a2206206994597C13D831ec7" }],
  },
  {
    id: "wormhole-core",
    name: "Wormhole Core Bridge",
    protocol: "Wormhole",
    category: "wormhole",
    description: "Core message verification and publication bridge deployments.",
    tags: ["bridge", "core", "messaging", "cross-chain"],
    deployments: [
      { chainId: 1, address: "0x98f3c9e6E3fAce36bAAd05FE09d375Ef1464288B" },
      { chainId: 42161, address: "0xa5f208e072434bC67592E4C49C1B991BA79BCA46" },
      { chainId: 10, address: "0xEe91C335eab126dF5fDB3797EA9d6aD93aeC9722" },
      { chainId: 8453, address: "0xbebdb6C8ddC678FfA9f8748f85C815C556Dd8ac6" },
      { chainId: 137, address: "0x7A4B5a56256163F07b2C80A7cA55aBE66c4ec4d7" },
      { chainId: 43114, address: "0x54a8e5f9c4CbA08F9943965859F6c34eAF03E26c" },
      { chainId: 56, address: "0x98f3c9e6E3fAce36bAAd05FE09d375Ef1464288B" },
    ],
  },
  {
    id: "wormhole-wtt",
    name: "Wormhole Token Bridge",
    protocol: "Wormhole",
    category: "wormhole",
    description: "Wrapped Token Transfer (WTT) bridge deployments.",
    tags: ["bridge", "wtt", "token", "wrapped", "cross-chain"],
    deployments: [
      { chainId: 1, address: "0x3ee18B2214AFF97000D974cf647E7C347E8fa585" },
      { chainId: 42161, address: "0x0b2402144Bb366A632D14B83F244D2e0e21bD39c" },
      { chainId: 10, address: "0x1D68124e65faFC907325e3EDbF8c4d84499DAa8b" },
      { chainId: 8453, address: "0x8d2de8d2f73F1F4cAB472AC9A881C9b123C79627" },
      { chainId: 137, address: "0x5a58505a96D1dbf8dF91cB21B54419FC36e93fdE" },
      { chainId: 43114, address: "0x0e082F06FF657D94310cB8cE8B0D9a04541d8052" },
      { chainId: 56, address: "0xB6F6D86a8f9879A9c87f643768d9efc38c1Da6E7" },
    ],
  },
  {
    id: "weth9",
    name: "Wrapped Ether (WETH9)",
    protocol: "WETH",
    category: "defi",
    description: "Canonical wrapped native token deployments on Ethereum and Unichain.",
    tags: ["token", "weth", "wrapped native"],
    deployments: [
      { chainId: 1, address: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2" },
      { chainId: 130, address: "0x4200000000000000000000000000000000000006" },
    ],
  },
  {
    id: "ethereum-beacon-deposit",
    name: "Beacon Deposit Contract",
    protocol: "Ethereum Consensus",
    category: "defi",
    description: "Ethereum Mainnet consensus-layer validator deposit contract.",
    tags: ["consensus", "staking", "beacon", "deposit"],
    deployments: [{ chainId: 1, address: "0x00000000219ab540356cBB839Cbe05303d7705Fa" }],
  },
  {
    id: "multicall3",
    name: "Multicall3",
    protocol: "Multicall",
    category: "defi",
    description: "Standard Multicall3 address across the EVM networks supported by Aegis.",
    tags: ["multicall", "batch", "infrastructure"],
    deployments: NETWORKS.map((network) => ({
      chainId: network.chainId,
      address: "0xcA11bde05977b3631167028862bE2a173976CA11",
    })),
  },
  {
    id: "uniswap-v4-pool-manager-unichain",
    name: "Uniswap v4 PoolManager",
    protocol: "Uniswap",
    category: "defi",
    description: "Uniswap v4 singleton pool manager on Unichain.",
    tags: ["dex", "uniswap", "v4", "pool", "amm"],
    deployments: [{ chainId: 130, address: "0x1f98400000000000000000000000000000000004" }],
  },
  {
    id: "permit2-unichain",
    name: "Permit2",
    protocol: "Uniswap",
    category: "defi",
    description: "Token approval and signature-based transfer contract on Unichain.",
    tags: ["dex", "uniswap", "permit2", "approvals"],
    deployments: [{ chainId: 130, address: "0x000000000022d473030f116ddee9f6b43ac78ba3" }],
  },
  {
    id: "universal-router-unichain",
    name: "Universal Router",
    protocol: "Uniswap",
    category: "defi",
    description: "Uniswap Universal Router deployment on Unichain.",
    tags: ["dex", "uniswap", "router", "swaps"],
    deployments: [{ chainId: 130, address: "0xef740bf23acae26f6492b10de645d6b98dc8eaf3" }],
  },
];

export const REFERENCE_DEPLOYMENTS: ReferenceDeployment[] = REFERENCE_CONTRACTS.flatMap(
  (contract) =>
    contract.deployments.map((deployment) => ({
      ...deployment,
      key: `${contract.id}:${deployment.chainId}`,
      contractId: contract.id,
      name: contract.name,
      protocol: contract.protocol,
      category: contract.category,
      description: contract.description,
      tags: contract.tags,
    })),
);

export const NON_EVM_REFERENCES = [
  {
    name: "Wormhole Core Bridge · Solana",
    address: "worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth",
  },
  {
    name: "Wormhole Token Bridge · Solana",
    address: "wormDTUJ6AWPNvk59vGQbDvGJmqbDTdgWgAqcLBCgUb",
  },
] as const;

export function findReferenceDeployment(chainId: number, address: string) {
  const normalized = address.toLowerCase();
  return REFERENCE_DEPLOYMENTS.find(
    (deployment) =>
      deployment.chainId === chainId && deployment.address.toLowerCase() === normalized,
  );
}
