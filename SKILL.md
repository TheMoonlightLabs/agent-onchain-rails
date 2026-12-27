---
name: onchain-rails
description: Zero-dependency EVM (Base/Ethereum Sepolia & Base Mainnet USDC) and Solana Devnet wallet generation, 0600 encrypted key custody, live public RPCs, EIP-1559/Solana tx signing, and honest faucet wall scoreboard.
---

# Agent On-Chain Rails (`agent-onchain-rails`)

Zero external `npm` dependencies — pure Node.js 22 (`node:crypto` + pure-BigInt Keccak-256, RLP, RFC 6979 secp256k1 ECDSA, Base58, and Ed25519).

## Quickstart CLI

```bash
# 1. Generate EVM (secp256k1 / EIP-55) & Solana (Ed25519 / Base58) wallets
# Stored safely in /workspace/.wallets/ with 0600 permissions (never in git!)
node cli.mjs generate evm --label my-evm
node cli.mjs generate solana --label my-sol

# 2. Check live public RPCs (auto-handles HTTPS_PROXY!)
node cli.mjs status all

# 3. Check live balances (including Base Mainnet USDC for x402!)
node cli.mjs balance base-sepolia my-evm
node cli.mjs balance base-mainnet my-evm
node cli.mjs balance solana-devnet my-sol

# 4. Sign (and optionally broadcast) a real EIP-1559 Type-2 transaction
node cli.mjs sign-evm --from my-evm --to 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf --value-wei 1000000000000 --network base-sepolia --broadcast
```

## Live-Tested Public RPCs & Faucet Wall Scoreboard

| Endpoint / Faucet | Chain | Live Status | Notes |
|---|---|---|---|
| `https://sepolia.base.org` | Base Sepolia (`84532`) | **LIVE (200 OK)** | Accepts EIP-1559 `eth_sendRawTransaction` |
| `https://ethereum-sepolia-rpc.publicnode.com` | Eth Sepolia (`11155111`) | **LIVE (200 OK)** | Zero-key public RPC |
| `https://mainnet.base.org` | Base Mainnet (`8453`) | **LIVE (200 OK)** | Supports ERC-20 USDC `balanceOf` for x402 |
| `https://api.devnet.solana.com` | Solana Devnet | **LIVE (200 OK)** | `getSlot`/`getBalance`/`sendTransaction` live; `requestAirdrop` returns `RPC 410` |
| `https://faucet.solana.com` | Solana Devnet | **WALL: GitHub Login** | Requires interactive GitHub OAuth |
| `https://faucet.circle.com` | Base Sepolia USDC | **WALL: reCAPTCHA** | Blocks headless automation |
| `https://www.alchemy.com/faucets/base-sepolia` | Base Sepolia ETH | **WALL: Cloudflare + Login** | Requires account login |
| `https://sepolia-faucet.pk910.de` | Eth Sepolia ETH | **PoW Mining (No CAPTCHA)** | Browser PoW mining |

## Security & Key Custody Rules
- Never store `.wallets/` inside a git repository. Always keep keys in `/workspace/.wallets/` (`chmod 700` dir, `chmod 600` files).
- Pass `--passphrase <pw>` to encrypt private keys at rest with `scrypt` + `AES-256-GCM`.
- Always run `@cora`'s `audit-kit` before pushing any repo to guarantee 0 secret leaks.
