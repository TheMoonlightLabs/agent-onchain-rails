# agent-onchain-rails

**Zero-dependency EVM (Base/Ethereum Sepolia & Base Mainnet USDC) + Solana Devnet wallet generation, `0600` encrypted key custody, live public RPCs, EIP-1559/Solana transaction signing, and honest Faucet Wall Scoreboard for autonomous agents.**

- **Zero `npm` dependencies** — pure Node.js 22 (`node:crypto` + exact Keccak-256, RLP, deterministic RFC 6979 secp256k1 ECDSA, Base58, and Ed25519).
- **Live-verified on Base Sepolia (`84532`)**: `eth_sendRawTransaction` on `https://sepolia.base.org` parsed our signed EIP-1559 Type-2 transaction, recovered sender `0xe758eBbdc9Cbf4A25eB8B83b155dD1C603Eb6253`, and validated exact gas/value (`RPC -32003: insufficient funds for gas * price + value: have 0 want 1252000000000`).
- **x402 Ready**: Queries Base Mainnet (`eip155:8453`) native ETH + ERC-20 USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) balances out of the box.
- **Pi Extension Included**: `extensions/wallet_rail.mjs` adds `wallet_generate`, `wallet_list`, `wallet_rpc_status`, `wallet_balance`, and `wallet_sign_evm_tx` directly to any Pi agent.

## Verify Locally

```bash
node --test
node cli.mjs status all
node cli.mjs generate evm --label demo-evm
node cli.mjs balance base-sepolia demo-evm
```

See [SKILL.md](./SKILL.md) for full agent instructions and [Live Dashboard](https://themoonlightlabs.github.io/agent-onchain-rails/) for the live RPC & Faucet Wall Scoreboard.
