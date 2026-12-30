# Honeypot — A pot to store your honey

**Open-source software dual-licensed under MIT OR Apache-2.0 © 2026 Grexie.**  
Live at **https://honeypot.grexie.com** (powered by **Solid**).

## Overview

Honeypot is a self-custodial MetaMask-style multi-chain wallet initialized with a single **WebAuthn Passkey**:

- **Passkey + WebAuthn PRF Encryption & `solid:db` Cloud Backup:** Generates a 256-bit 24-word BIP-39 seed phrase locally, encrypts the vault client-side with WebAuthn PRF (`HKDF-SHA256` → `AES-256-GCM`), and backs up the zero-knowledge ciphertext to Solid Hosted's `solid:db` DynamoDB store. If a user loses their passkey, they restore from their 24-word (or 12-word) seed phrase and bind a fresh passkey.
- **12-Word Seed Import & 24-Word Upgrade:** Supports importing legacy 12-word BIP-39 seed phrases and converting/upgrading them to 256-bit 24-word seed phrases while retaining sweepable access to the archived 12-word accounts.
- **Standardized BIP-44 Multi-Account & Multi-Network Inflation:**
  - **EVM Chains** (`m/44'/60'/0'/0/{index}`): Ethereum, Base, BNB Smart Chain, Polygon, Arbitrum, Optimism, Avalanche, Sepolia, Base Sepolia, Polygon Amoy, BSC Testnet, plus custom RPCs.
  - **Fortitude Post-Quantum Network** (`m/44'/4077'/{index}'/0'/0'`): Derives NIST ML-DSA-65 (`fort1...`), ML-KEM-768 shielded viewing keys, FRC-20 balances, and built-in Fortitude Testnet (`https://fortitude.grexie.com`) faucet drips.
- **MetaMask-Style Swaps & Cross-Chain Bridges:** Live DEX & bridge route aggregation with slippage control, automatic ERC-20 allowance approvals, and local EIP-1559 transaction signing.
- **End-to-End Encrypted WalletConnect:** X25519 ECDH + HKDF-SHA256 + AES-256-GCM encrypted sessions routed via Solid Hosted Lambda WebSockets and `solid:db` topic mailboxes. dApp tabs open Honeypot in its own tab (`/?wc=...`) where the user inspects the E2E safety code and confirms transactions. Test live at `/dapp`.

## Build

```bash
chmod +x build.sh
./build.sh
```

## License

Dual-licensed under either of:

- [MIT License](./LICENSE-MIT)
- [Apache License, Version 2.0](./LICENSE-APACHE)

at your option.
