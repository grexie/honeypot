/**
 * Honeypot — Multi-Chain Network Registry (Mainnets & Testnets + Fortitude Maranaia Testnet v0.8.10 / Protocol V16)
 */

export const FORTITUDE_PROTOCOL_VERSION = "v0.8.10";
export const FORTITUDE_PROTOCOL_LABEL = "v0.8.10 / Protocol V16";

export interface NetworkConfig {
  key: string;
  name: string;
  shortName: string;
  chainId: number;
  caip2: string;
  symbol: string;
  decimals: number;
  kind: "evm" | "fortitude";
  isTestnet: boolean;
  isComingSoon?: boolean;
  rpcUrl: string;
  explorerUrl: string;
  genesisHash?: string;
  color: string;
  llamaPriceKey?: string;
  supportsSwap: boolean;
  supportsBridge: boolean;
}

export const DEFAULT_NETWORKS: NetworkConfig[] = [
  // --- Mainnets ---
  {
    key: "fortitude-mainnet",
    name: "Fortitude",
    shortName: "Fortitude",
    chainId: 4134,
    caip2: "fortitude:4134",
    symbol: "FORT",
    decimals: 18,
    kind: "fortitude",
    isTestnet: false,
    isComingSoon: true,
    rpcUrl: "https://rpc.mainnet.fortitude.grexie.com",
    explorerUrl: "https://fortscan.grexie.com/mainnet",
    color: "#9340ff",
    supportsSwap: false,
    supportsBridge: false,
  },
  {
    key: "eth-mainnet",
    name: "Ethereum Mainnet",
    shortName: "Ethereum",
    chainId: 1,
    caip2: "eip155:1",
    symbol: "ETH",
    decimals: 18,
    kind: "evm",
    isTestnet: false,
    rpcUrl: "https://ethereum-rpc.publicnode.com",
    explorerUrl: "https://etherscan.io",
    color: "#627eea",
    llamaPriceKey: "coingecko:ethereum",
    supportsSwap: true,
    supportsBridge: true,
  },
  {
    key: "base-mainnet",
    name: "Base",
    shortName: "Base",
    chainId: 8453,
    caip2: "eip155:8453",
    symbol: "ETH",
    decimals: 18,
    kind: "evm",
    isTestnet: false,
    rpcUrl: "https://base-rpc.publicnode.com",
    explorerUrl: "https://basescan.org",
    color: "#0052ff",
    llamaPriceKey: "coingecko:ethereum",
    supportsSwap: true,
    supportsBridge: true,
  },
  {
    key: "bsc-mainnet",
    name: "BNB Smart Chain",
    shortName: "BSC",
    chainId: 56,
    caip2: "eip155:56",
    symbol: "BNB",
    decimals: 18,
    kind: "evm",
    isTestnet: false,
    rpcUrl: "https://bsc-rpc.publicnode.com",
    explorerUrl: "https://bscscan.com",
    color: "#f0b90b",
    llamaPriceKey: "coingecko:binancecoin",
    supportsSwap: true,
    supportsBridge: true,
  },
  {
    key: "polygon-mainnet",
    name: "Polygon PoS",
    shortName: "Polygon",
    chainId: 137,
    caip2: "eip155:137",
    symbol: "POL",
    decimals: 18,
    kind: "evm",
    isTestnet: false,
    rpcUrl: "https://polygon-bor-rpc.publicnode.com",
    explorerUrl: "https://polygonscan.com",
    color: "#8247e5",
    llamaPriceKey: "coingecko:polygon-ecosystem-token",
    supportsSwap: true,
    supportsBridge: true,
  },
  {
    key: "arbitrum-mainnet",
    name: "Arbitrum One",
    shortName: "Arbitrum",
    chainId: 42161,
    caip2: "eip155:42161",
    symbol: "ETH",
    decimals: 18,
    kind: "evm",
    isTestnet: false,
    rpcUrl: "https://arbitrum-one-rpc.publicnode.com",
    explorerUrl: "https://arbiscan.io",
    color: "#28a0f0",
    llamaPriceKey: "coingecko:ethereum",
    supportsSwap: true,
    supportsBridge: true,
  },
  {
    key: "optimism-mainnet",
    name: "OP Mainnet",
    shortName: "Optimism",
    chainId: 10,
    caip2: "eip155:10",
    symbol: "ETH",
    decimals: 18,
    kind: "evm",
    isTestnet: false,
    rpcUrl: "https://optimism-rpc.publicnode.com",
    explorerUrl: "https://optimistic.etherscan.io",
    color: "#ff0420",
    llamaPriceKey: "coingecko:ethereum",
    supportsSwap: true,
    supportsBridge: true,
  },
  {
    key: "avax-mainnet",
    name: "Avalanche C-Chain",
    shortName: "Avalanche",
    chainId: 43114,
    caip2: "eip155:43114",
    symbol: "AVAX",
    decimals: 18,
    kind: "evm",
    isTestnet: false,
    rpcUrl: "https://avalanche-c-chain-rpc.publicnode.com",
    explorerUrl: "https://snowtrace.io",
    color: "#e84142",
    llamaPriceKey: "coingecko:avalanche-2",
    supportsSwap: true,
    supportsBridge: true,
  },
  // --- Testnets ---
  {
    key: "fortitude-testnet",
    name: "Fortitude Maranaia",
    shortName: "Fortitude",
    chainId: 4314,
    caip2: "fortitude:4314",
    symbol: "FORT",
    decimals: 18,
    kind: "fortitude",
    isTestnet: true,
    rpcUrl: "https://rpc.testnet-maranaia.fortitude.grexie.com",
    explorerUrl: "https://fortscan.grexie.com/testnet-maranaia",
    genesisHash: "d3ea96d20030ba39d0af8a32b6e37ed7feca0c63b565992120583c6669002aad",
    color: "#9340ff",
    supportsSwap: false,
    supportsBridge: false,
  },
  {
    key: "eth-sepolia",
    name: "Ethereum Sepolia",
    shortName: "Sepolia",
    chainId: 11155111,
    caip2: "eip155:11155111",
    symbol: "SepoliaETH",
    decimals: 18,
    kind: "evm",
    isTestnet: true,
    rpcUrl: "https://ethereum-sepolia-rpc.publicnode.com",
    explorerUrl: "https://sepolia.etherscan.io",
    color: "#627eea",
    supportsSwap: false,
    supportsBridge: false,
  },
  {
    key: "base-sepolia",
    name: "Base Sepolia",
    shortName: "Base Sepolia",
    chainId: 84532,
    caip2: "eip155:84532",
    symbol: "ETH",
    decimals: 18,
    kind: "evm",
    isTestnet: true,
    rpcUrl: "https://base-sepolia-rpc.publicnode.com",
    explorerUrl: "https://sepolia.basescan.org",
    color: "#0052ff",
    supportsSwap: false,
    supportsBridge: false,
  },
  {
    key: "polygon-amoy",
    name: "Polygon Amoy",
    shortName: "Amoy",
    chainId: 80002,
    caip2: "eip155:80002",
    symbol: "POL",
    decimals: 18,
    kind: "evm",
    isTestnet: true,
    rpcUrl: "https://polygon-amoy-bor-rpc.publicnode.com",
    explorerUrl: "https://amoy.polygonscan.com",
    color: "#8247e5",
    supportsSwap: false,
    supportsBridge: false,
  },
  {
    key: "bsc-testnet",
    name: "BSC Testnet",
    shortName: "BSC Test",
    chainId: 97,
    caip2: "eip155:97",
    symbol: "tBNB",
    decimals: 18,
    kind: "evm",
    isTestnet: true,
    rpcUrl: "https://bsc-testnet-rpc.publicnode.com",
    explorerUrl: "https://testnet.bscscan.com",
    color: "#f0b90b",
    supportsSwap: false,
    supportsBridge: false,
  },
];

export function findNetwork(
  keyOrChainId: string | number,
  allNetworks: NetworkConfig[] = DEFAULT_NETWORKS
): NetworkConfig | undefined {
  if (typeof keyOrChainId === "number") {
    return allNetworks.find((n) => n.chainId === keyOrChainId);
  }
  return (
    allNetworks.find((n) => n.key === keyOrChainId) ??
    allNetworks.find((n) => n.caip2 === keyOrChainId)
  );
}
