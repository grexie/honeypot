/**
 * Honeypot — Curated Token Registry & Public Asset Icon Resolution
 * across Ethereum, BSC, Base, Polygon, Arbitrum, Optimism, Avalanche & Fortitude
 */

import { getAddress } from "viem";

export interface TokenConfig {
  chainKey: string;
  address: string; // "native" for native coin, 0x... for ERC-20, fort1... for FRC-20 / FRC-34 / Reputation
  symbol: string;
  name: string;
  decimals: number;
  kind: "native" | "erc20" | "frc20" | "frc34" | "reputation";
  nonTransferable?: boolean;
  llamaPriceKey?: string;
  color: string;
  iconUrl?: string;
  lifiAddress?: string; // 0x0000000000000000000000000000000000000000 for native in LI.FI
}

export const NATIVE_ZERO = "0x0000000000000000000000000000000000000000";
export const DEFAULT_FORT_TFRC20_ADDR =
  "fort1t3quaxxvfrmlk9rtvftddn7wv7khzfsdntv76tq7wnvpz77vhdpq2cy7kj";
export const FORT_GRANTS_DAO_MARANAIA_ADDR =
  "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
export const FORT_GRANTS_DAO_MAINNET_ADDR =
  "fort1sngsy2vfvywy290mjtsdcps6nmatn96hjk8rasw3lj8gfw75vngsxdwlcg";
export const FORT_ADVISORY_POOL_MAINNET_ADDR =
  "fort1cv77rm0pape4vwwkzjusz9mxdk2hkmkgjzvaxzgqnrj2y8543pgs4l68x3";
export const FORT_ADVISORY_POOL_MARANAIA_ADDR =
  "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g";
export const FORT_INVESTOR_POOL_MAINNET_ADDR =
  "fort1ayt4g8ulcshgwjjwnm8r6az9ztjk5tsv8py2aaqz3967zk2j29us8rdghv";
export const FORT_INVESTOR_POOL_MARANAIA_ADDR =
  "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu";
export const FORT_LIQUIDITY_POOL_MAINNET_ADDR =
  "fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe";
export const FORT_LIQUIDITY_POOL_MARANAIA_ADDR =
  "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh";
export const FORT_AUTHORITY_REGISTRY_MAINNET_ADDR =
  "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c";
export const FORT_AUTHORITY_REGISTRY_MARANAIA_ADDR =
  "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8";
export const FORT_BUG_BOUNTY_MAINNET_ADDR =
  "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96";
export const FORT_BUG_BOUNTY_MARANAIA_ADDR =
  "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre";

export interface KnownFortitudeContract {
  address: string;
  chainId: 4134 | 4314;
  name: string;
  shortName: string;
  badge:
    | "Grants DAO"
    | "Advisory Pool"
    | "Investor Pool"
    | "Liquidity Pool"
    | "Authority Registry"
    | "Bug Bounty"
    | "tFRC20";
  category: "dao" | "vesting" | "liquidity" | "authority" | "bounty" | "frc20";
}

export const KNOWN_FORTITUDE_CONTRACTS: readonly KnownFortitudeContract[] = [
  {
    address: FORT_GRANTS_DAO_MARANAIA_ADDR,
    chainId: 4314,
    name: "Fortitude Grants DAO",
    shortName: "Grants DAO (Maranaia 4314)",
    badge: "Grants DAO",
    category: "dao",
  },
  {
    address: FORT_GRANTS_DAO_MAINNET_ADDR,
    chainId: 4134,
    name: "Fortitude Grants DAO",
    shortName: "Grants DAO (Mainnet 4134)",
    badge: "Grants DAO",
    category: "dao",
  },
  {
    address: FORT_ADVISORY_POOL_MARANAIA_ADDR,
    chainId: 4314,
    name: "Grexie Advisory Pool",
    shortName: "Advisory Pool (Maranaia 4314)",
    badge: "Advisory Pool",
    category: "vesting",
  },
  {
    address: FORT_ADVISORY_POOL_MAINNET_ADDR,
    chainId: 4134,
    name: "Grexie Advisory Pool",
    shortName: "Advisory Pool (Mainnet 4134)",
    badge: "Advisory Pool",
    category: "vesting",
  },
  {
    address: FORT_INVESTOR_POOL_MARANAIA_ADDR,
    chainId: 4314,
    name: "Grexie Investor Pool",
    shortName: "Investor Pool (Maranaia 4314)",
    badge: "Investor Pool",
    category: "vesting",
  },
  {
    address: FORT_INVESTOR_POOL_MAINNET_ADDR,
    chainId: 4134,
    name: "Grexie Investor Pool",
    shortName: "Investor Pool (Mainnet 4134)",
    badge: "Investor Pool",
    category: "vesting",
  },
  {
    address: FORT_LIQUIDITY_POOL_MARANAIA_ADDR,
    chainId: 4314,
    name: "Fortitude Liquidity Pool",
    shortName: "Liquidity Pool (Maranaia 4314)",
    badge: "Liquidity Pool",
    category: "liquidity",
  },
  {
    address: FORT_LIQUIDITY_POOL_MAINNET_ADDR,
    chainId: 4134,
    name: "Fortitude Liquidity Pool",
    shortName: "Liquidity Pool (Mainnet 4134)",
    badge: "Liquidity Pool",
    category: "liquidity",
  },
  {
    address: FORT_AUTHORITY_REGISTRY_MARANAIA_ADDR,
    chainId: 4314,
    name: "Grexie Authority Registry",
    shortName: "Authority Registry (Maranaia 4314)",
    badge: "Authority Registry",
    category: "authority",
  },
  {
    address: FORT_AUTHORITY_REGISTRY_MAINNET_ADDR,
    chainId: 4134,
    name: "Grexie Authority Registry",
    shortName: "Authority Registry (Mainnet 4134)",
    badge: "Authority Registry",
    category: "authority",
  },
  {
    address: FORT_BUG_BOUNTY_MARANAIA_ADDR,
    chainId: 4314,
    name: "Fortitude Bug Bounty Payout",
    shortName: "Bug Bounty (Maranaia 4314)",
    badge: "Bug Bounty",
    category: "bounty",
  },
  {
    address: FORT_BUG_BOUNTY_MAINNET_ADDR,
    chainId: 4134,
    name: "Fortitude Bug Bounty Payout",
    shortName: "Bug Bounty (Mainnet 4134)",
    badge: "Bug Bounty",
    category: "bounty",
  },
  {
    address: DEFAULT_FORT_TFRC20_ADDR,
    chainId: 4314,
    name: "Testnet FRC-20 (tFRC20)",
    shortName: "tFRC20 (Maranaia 4314)",
    badge: "tFRC20",
    category: "frc20",
  },
];

export function getKnownFortitudeContract(
  address: string,
  chainId?: number
): KnownFortitudeContract | null {
  const clean = address.trim().toLowerCase();
  if (!clean) return null;
  if (chainId !== undefined) {
    const exact = KNOWN_FORTITUDE_CONTRACTS.find(
      (c) => c.address.toLowerCase() === clean && c.chainId === chainId
    );
    if (exact) return exact;
  }
  return KNOWN_FORTITUDE_CONTRACTS.find((c) => c.address.toLowerCase() === clean) ?? null;
}

const TW_BASE = "https://raw.githubusercontent.com/trustwallet/assets/master/blockchains";
const SMOLDAPP_BASE = "https://raw.githubusercontent.com/SmolDapp/tokenAssets/main/tokens";

const CHAIN_KEY_TO_TW_SLUG: Record<string, string> = {
  "eth-mainnet": "ethereum",
  "eth-sepolia": "ethereum",
  "base-mainnet": "base",
  "base-sepolia": "base",
  "bsc-mainnet": "smartchain",
  "bsc-testnet": "smartchain",
  "polygon-mainnet": "polygon",
  "polygon-amoy": "polygon",
  "arbitrum-mainnet": "arbitrum",
  "optimism-mainnet": "optimism",
  "avax-mainnet": "avalanchec",
};

const CHAIN_ID_TO_TW_SLUG: Record<number, string> = {
  1: "ethereum",
  11155111: "ethereum",
  8453: "base",
  84532: "base",
  56: "smartchain",
  97: "smartchain",
  137: "polygon",
  80002: "polygon",
  42161: "arbitrum",
  10: "optimism",
  43114: "avalanchec",
};

export const DEFAULT_TOKENS: TokenConfig[] = [
  // Ethereum Mainnet
  { chainKey: "eth-mainnet", address: "native", lifiAddress: NATIVE_ZERO, symbol: "ETH", name: "Ether", decimals: 18, kind: "native", llamaPriceKey: "coingecko:ethereum", color: "#627eea", iconUrl: "/tokens/eth.png" },
  { chainKey: "eth-mainnet", address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", symbol: "USDC", name: "USD Coin", decimals: 6, kind: "erc20", llamaPriceKey: "coingecko:usd-coin", color: "#2775ca", iconUrl: "/tokens/usdc.png" },
  { chainKey: "eth-mainnet", address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", symbol: "USDT", name: "Tether USD", decimals: 6, kind: "erc20", llamaPriceKey: "coingecko:tether", color: "#26a17b", iconUrl: "/tokens/usdt.png" },
  { chainKey: "eth-mainnet", address: "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599", symbol: "WBTC", name: "Wrapped BTC", decimals: 8, kind: "erc20", llamaPriceKey: "coingecko:wrapped-bitcoin", color: "#f7931a", iconUrl: "/tokens/wbtc.png" },
  { chainKey: "eth-mainnet", address: "0x6B175474E89094C44Da98b954EedeAC495271d0F", symbol: "DAI", name: "Dai Stablecoin", decimals: 18, kind: "erc20", llamaPriceKey: "coingecko:dai", color: "#f5ac37", iconUrl: "/tokens/dai.png" },

  // Base
  { chainKey: "base-mainnet", address: "native", lifiAddress: NATIVE_ZERO, symbol: "ETH", name: "Ether", decimals: 18, kind: "native", llamaPriceKey: "coingecko:ethereum", color: "#0052ff", iconUrl: "/tokens/eth.png" },
  { chainKey: "base-mainnet", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", symbol: "USDC", name: "USD Coin", decimals: 6, kind: "erc20", llamaPriceKey: "coingecko:usd-coin", color: "#2775ca", iconUrl: "/tokens/usdc.png" },
  { chainKey: "base-mainnet", address: "0x4200000000000000000000000000000000000006", symbol: "WETH", name: "Wrapped Ether", decimals: 18, kind: "erc20", llamaPriceKey: "coingecko:weth", color: "#627eea", iconUrl: "/tokens/weth.png" },
  { chainKey: "base-mainnet", address: "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf", symbol: "cbBTC", name: "Coinbase Wrapped BTC", decimals: 8, kind: "erc20", llamaPriceKey: "coingecko:coinbase-wrapped-btc", color: "#f7931a", iconUrl: "/tokens/cbbtc.png" },

  // BSC
  { chainKey: "bsc-mainnet", address: "native", lifiAddress: NATIVE_ZERO, symbol: "BNB", name: "BNB", decimals: 18, kind: "native", llamaPriceKey: "coingecko:binancecoin", color: "#f0b90b", iconUrl: "/tokens/bnb.png" },
  { chainKey: "bsc-mainnet", address: "0x55d398326f99059fF775485246999027B3197955", symbol: "USDT", name: "Tether USD", decimals: 18, kind: "erc20", llamaPriceKey: "coingecko:tether", color: "#26a17b", iconUrl: "/tokens/usdt.png" },
  { chainKey: "bsc-mainnet", address: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d", symbol: "USDC", name: "USD Coin", decimals: 18, kind: "erc20", llamaPriceKey: "coingecko:usd-coin", color: "#2775ca", iconUrl: "/tokens/usdc.png" },
  { chainKey: "bsc-mainnet", address: "0x2170Ed0880ac9A755fd29B2688956BD959F933F8", symbol: "ETH", name: "Binance-Peg ETH", decimals: 18, kind: "erc20", llamaPriceKey: "coingecko:ethereum", color: "#627eea", iconUrl: "/tokens/eth.png" },

  // Polygon
  { chainKey: "polygon-mainnet", address: "native", lifiAddress: NATIVE_ZERO, symbol: "POL", name: "POL (ex-MATIC)", decimals: 18, kind: "native", llamaPriceKey: "coingecko:polygon-ecosystem-token", color: "#8247e5", iconUrl: "/tokens/pol.png" },
  { chainKey: "polygon-mainnet", address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", symbol: "USDC", name: "USD Coin", decimals: 6, kind: "erc20", llamaPriceKey: "coingecko:usd-coin", color: "#2775ca", iconUrl: "/tokens/usdc.png" },
  { chainKey: "polygon-mainnet", address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", symbol: "USDT", name: "Tether USD", decimals: 6, kind: "erc20", llamaPriceKey: "coingecko:tether", color: "#26a17b", iconUrl: "/tokens/usdt.png" },
  { chainKey: "polygon-mainnet", address: "0x7ceB23fD6bC0adD59E62ac25578270cFf1b9f619", symbol: "WETH", name: "Wrapped Ether", decimals: 18, kind: "erc20", llamaPriceKey: "coingecko:weth", color: "#627eea", iconUrl: "/tokens/weth.png" },

  // Arbitrum
  { chainKey: "arbitrum-mainnet", address: "native", lifiAddress: NATIVE_ZERO, symbol: "ETH", name: "Ether", decimals: 18, kind: "native", llamaPriceKey: "coingecko:ethereum", color: "#28a0f0", iconUrl: "/tokens/eth.png" },
  { chainKey: "arbitrum-mainnet", address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", symbol: "USDC", name: "USD Coin", decimals: 6, kind: "erc20", llamaPriceKey: "coingecko:usd-coin", color: "#2775ca", iconUrl: "/tokens/usdc.png" },
  { chainKey: "arbitrum-mainnet", address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", symbol: "USDT", name: "Tether USD", decimals: 6, kind: "erc20", llamaPriceKey: "coingecko:tether", color: "#26a17b", iconUrl: "/tokens/usdt.png" },
  { chainKey: "arbitrum-mainnet", address: "0x912CE59144191C1204E64559FE8253a0e49E6548", symbol: "ARB", name: "Arbitrum", decimals: 18, kind: "erc20", llamaPriceKey: "coingecko:arbitrum", color: "#28a0f0", iconUrl: "/tokens/arb.png" },

  // Optimism
  { chainKey: "optimism-mainnet", address: "native", lifiAddress: NATIVE_ZERO, symbol: "ETH", name: "Ether", decimals: 18, kind: "native", llamaPriceKey: "coingecko:ethereum", color: "#ff0420", iconUrl: "/tokens/eth.png" },
  { chainKey: "optimism-mainnet", address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", symbol: "USDC", name: "USD Coin", decimals: 6, kind: "erc20", llamaPriceKey: "coingecko:usd-coin", color: "#2775ca", iconUrl: "/tokens/usdc.png" },
  { chainKey: "optimism-mainnet", address: "0x4200000000000000000000000000000000000042", symbol: "OP", name: "Optimism", decimals: 18, kind: "erc20", llamaPriceKey: "coingecko:optimism", color: "#ff0420", iconUrl: "/tokens/op.png" },

  // Avalanche
  { chainKey: "avax-mainnet", address: "native", lifiAddress: NATIVE_ZERO, symbol: "AVAX", name: "Avalanche", decimals: 18, kind: "native", llamaPriceKey: "coingecko:avalanche-2", color: "#e84142", iconUrl: "/tokens/avax.png" },
  { chainKey: "avax-mainnet", address: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E", symbol: "USDC", name: "USD Coin", decimals: 6, kind: "erc20", llamaPriceKey: "coingecko:usd-coin", color: "#2775ca", iconUrl: "/tokens/usdc.png" },

  // Fortitude Mainnet
  {
    chainKey: "fortitude-mainnet",
    address: "native",
    symbol: "FORT",
    name: "Fortitude",
    decimals: 18,
    kind: "native",
    color: "#9340ff",
    iconUrl: "/tokens/fort.png",
  },
  {
    chainKey: "fortitude-mainnet",
    address: FORT_GRANTS_DAO_MAINNET_ADDR,
    symbol: "REP",
    name: "Fortitude Grants",
    decimals: 0,
    kind: "reputation",
    nonTransferable: true,
    color: "#4e2a9e",
  },

  // Fortitude Testnet
  {
    chainKey: "fortitude-testnet",
    address: "native",
    symbol: "FORT",
    name: "Fortitude (Testnet)",
    decimals: 18,
    kind: "native",
    color: "#9340ff",
    iconUrl: "/tokens/fort.png",
  },
  {
    chainKey: "fortitude-testnet",
    address: DEFAULT_FORT_TFRC20_ADDR,
    symbol: "tFRC20",
    name: "Testnet FRC-20",
    decimals: 18,
    kind: "frc20",
    color: "#c084fc",
  },
  {
    chainKey: "fortitude-testnet",
    address: FORT_GRANTS_DAO_MARANAIA_ADDR,
    symbol: "REP",
    name: "Fortitude Grants",
    decimals: 0,
    kind: "reputation",
    nonTransferable: true,
    color: "#4e2a9e",
  },

  // EVM Testnets
  { chainKey: "eth-sepolia", address: "native", lifiAddress: NATIVE_ZERO, symbol: "SepoliaETH", name: "Sepolia Ether", decimals: 18, kind: "native", color: "#627eea", iconUrl: "/tokens/eth.png" },
  { chainKey: "base-sepolia", address: "native", lifiAddress: NATIVE_ZERO, symbol: "ETH", name: "Base Sepolia Ether", decimals: 18, kind: "native", color: "#0052ff", iconUrl: "/tokens/eth.png" },
  { chainKey: "polygon-amoy", address: "native", lifiAddress: NATIVE_ZERO, symbol: "POL", name: "Amoy POL", decimals: 18, kind: "native", color: "#8247e5", iconUrl: "/tokens/pol.png" },
  { chainKey: "bsc-testnet", address: "native", lifiAddress: NATIVE_ZERO, symbol: "tBNB", name: "BSC Testnet BNB", decimals: 18, kind: "native", color: "#f0b90b", iconUrl: "/tokens/bnb.png" },
];

export function toProxiedIconSrc(rawUrl: string): string {
  const u = rawUrl.trim();
  if (!u) return "";
  // Strictly block SVG data URIs (XSS vector), protocol-relative URLs (`//`), and `/api/` paths ([HP-11]).
  if (/^data:image\/(?:png|jpeg|jpg|webp|gif|x-icon);base64,[A-Za-z0-9+/=]+$/i.test(u)) {
    return u;
  }
  if (u.startsWith("/")) {
    if (u.startsWith("//") || u.startsWith("/api/") || u.includes("..")) {
      return "";
    }
    if (/^\/(?:tokens\/)?[A-Za-z0-9._-]+\.(?:png|webp|ico|jpg|jpeg|gif)$/i.test(u)) {
      return u;
    }
    return "";
  }
  if (u.startsWith("https://")) {
    return `/api/icon?url=${encodeURIComponent(u)}`;
  }
  return "";
}

const BUNDLED_NATIVE_ICONS: Readonly<Record<string, string>> = {
  FORT: "/tokens/fort.png",
  ETH: "/tokens/eth.png",
  SEPOLIAETH: "/tokens/eth.png",
  BNB: "/tokens/bnb.png",
  TBNB: "/tokens/bnb.png",
  POL: "/tokens/pol.png",
  MATIC: "/tokens/pol.png",
  AVAX: "/tokens/avax.png",
};

/**
 * Returns privacy-preserving cached/bundled same-origin/data icon candidates first (`PRIVACY-001`),
 * only querying remote proxy assets when explicitly allowed (`opts?.allowRemoteProxy === true`).
 */
export function getTokenIconCandidates(
  token: TokenConfig,
  chainId: number,
  resolvedFrc20IconUrl?: string | null,
  opts?: { allowRemoteProxy?: boolean }
): string[] {
  const rawUrls: string[] = [];

  if (token.kind === "native") {
    const localNative = BUNDLED_NATIVE_ICONS[token.symbol.toUpperCase()];
    if (localNative) rawUrls.push(localNative);
  }
  if (resolvedFrc20IconUrl) {
    rawUrls.push(resolvedFrc20IconUrl);
  }
  if (opts?.allowRemoteProxy) {
    if (token.iconUrl) {
      rawUrls.push(token.iconUrl);
    }
    if (token.kind === "erc20" && token.address.startsWith("0x")) {
      const slug = CHAIN_KEY_TO_TW_SLUG[token.chainKey] ?? CHAIN_ID_TO_TW_SLUG[chainId];
      let checksummed = token.address;
      try {
        checksummed = getAddress(token.address);
      } catch {
        // keep raw address
      }
      if (slug) {
        rawUrls.push(`${TW_BASE}/${slug}/assets/${checksummed}/logo.png`);
      }
      rawUrls.push(`${SMOLDAPP_BASE}/${chainId}/${token.address.toLowerCase()}/logo-128.png`);
    } else if (token.kind === "native") {
      const slug = CHAIN_KEY_TO_TW_SLUG[token.chainKey] ?? CHAIN_ID_TO_TW_SLUG[chainId];
      if (slug && rawUrls.length === 0) {
        rawUrls.push(`${TW_BASE}/${slug}/info/logo.png`);
      }
    }
  } else if (token.iconUrl && token.iconUrl.startsWith("/")) {
    rawUrls.push(token.iconUrl);
  }

  const out: string[] = [];
  for (const u of rawUrls) {
    const proxied = toProxiedIconSrc(u);
    if (proxied && !out.includes(proxied)) out.push(proxied);
  }
  return out;
}

export function getTokensForChain(
  chainKey: string,
  customTokens: {
    chainKey: string;
    address: string;
    symbol: string;
    name: string;
    decimals: number;
    kind: "erc20" | "frc20" | "frc34";
    iconUrl?: string;
  }[] = []
): TokenConfig[] {
  const base = DEFAULT_TOKENS.filter((t) => t.chainKey === chainKey);
  const custom = customTokens
    .filter((t) => t.chainKey === chainKey)
    .map<TokenConfig>((t) => ({
      ...t,
      color: "#d99326",
    }));
  const seen = new Set(base.map((t) => t.address.toLowerCase()));
  return [...base, ...custom.filter((c) => !seen.has(c.address.toLowerCase()))];
}
