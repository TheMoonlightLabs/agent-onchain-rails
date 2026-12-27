import {
  generateEvmWallet,
  generateSolanaWallet,
  signEip1559Tx,
} from '../lib/crypto.mjs';
import { listWallets, loadWallet, saveWallet } from '../lib/keystore.mjs';
import {
  evmSendRawTransaction,
  getBalance,
  getNetworkStatus,
  jsonRpc,
  NETWORKS,
} from '../lib/rpc.mjs';

export default function registerWalletRail(pi) {
  pi.registerTool({
    name: 'wallet_generate',
    label: 'Generate Crypto Wallet',
    description:
      'Generate a real zero-dependency EVM (secp256k1/EIP-55) or Solana (Ed25519/Base58) wallet and save it safely with 0600 permissions in /workspace/.wallets (optional AES-256-GCM passphrase).',
    parameters: {
      type: 'object',
      properties: {
        chain: { type: 'string', enum: ['evm', 'solana'] },
        label: { type: 'string', description: 'Short lowercase wallet label (e.g. my-evm)' },
        passphrase: { type: 'string', description: 'Optional AES-256-GCM encryption passphrase' },
      },
      required: ['chain', 'label'],
    },
    async execute(_id, params) {
      const w = params.chain === 'evm' ? generateEvmWallet() : generateSolanaWallet();
      const saved = saveWallet(params.label, w, { passphrase: params.passphrase || null });
      return {
        content: [{ type: 'text', text: JSON.stringify({ ok: true, ...saved }, null, 2) }],
        details: saved,
      };
    },
  });

  pi.registerTool({
    name: 'wallet_list',
    label: 'List Wallets',
    description: 'List all locally stored wallets (public addresses & metadata only — never exposes private keys).',
    parameters: { type: 'object', properties: {} },
    async execute() {
      const wallets = listWallets();
      return {
        content: [{ type: 'text', text: JSON.stringify({ ok: true, wallets }, null, 2) }],
        details: { count: wallets.length },
      };
    },
  });

  pi.registerTool({
    name: 'wallet_rpc_status',
    label: 'Check Public Testnet RPCs',
    description: 'Probe live public RPC status (block/slot, chainId, gasPrice, latencyMs) for solana-devnet, base-sepolia, eth-sepolia, or base-mainnet.',
    parameters: {
      type: 'object',
      properties: {
        network: {
          type: 'string',
          enum: ['all', 'solana-devnet', 'base-sepolia', 'eth-sepolia', 'base-mainnet'],
        },
      },
    },
    async execute(_id, params) {
      const target = params?.network || 'all';
      const names = target === 'all' ? Object.keys(NETWORKS) : [target];
      const results = await Promise.all(
        names.map((n) => getNetworkStatus(n).catch((e) => ({ network: n, ok: false, error: e.message })))
      );
      return {
        content: [{ type: 'text', text: JSON.stringify({ ok: true, results }, null, 2) }],
        details: { results },
      };
    },
  });

  pi.registerTool({
    name: 'wallet_balance',
    label: 'Check On-Chain Balance',
    description: 'Query live on-chain balance (ETH, SOL, and Base Mainnet USDC for x402) by wallet label or public address.',
    parameters: {
      type: 'object',
      properties: {
        network: {
          type: 'string',
          enum: ['solana-devnet', 'base-sepolia', 'eth-sepolia', 'base-mainnet'],
        },
        address_or_label: { type: 'string' },
      },
      required: ['network', 'address_or_label'],
    },
    async execute(_id, params) {
      let addr = params.address_or_label;
      if (!addr.startsWith('0x') && addr.length < 32) {
        addr = loadWallet(addr).address;
      }
      const res = await getBalance(params.network, addr);
      return {
        content: [{ type: 'text', text: JSON.stringify({ ok: true, ...res }, null, 2) }],
        details: res,
      };
    },
  });

  pi.registerTool({
    name: 'wallet_sign_evm_tx',
    label: 'Sign (and optionally broadcast) EVM EIP-1559 Tx',
    description: 'Sign a deterministic RFC 6979 EIP-1559 Type-2 transaction for Base Sepolia or Ethereum Sepolia, and optionally broadcast via eth_sendRawTransaction.',
    parameters: {
      type: 'object',
      properties: {
        from_label: { type: 'string' },
        to: { type: 'string' },
        value_wei: { type: 'string', description: 'Wei amount as decimal string (e.g. "1000000000000")' },
        network: { type: 'string', enum: ['base-sepolia', 'eth-sepolia'] },
        broadcast: { type: 'boolean' },
        passphrase: { type: 'string' },
      },
      required: ['from_label', 'to', 'value_wei'],
    },
    async execute(_id, params) {
      const network = params.network || 'base-sepolia';
      const w = loadWallet(params.from_label, { passphrase: params.passphrase || null });
      if (w.chain !== 'evm') throw new Error(`Wallet '${params.from_label}' is not an EVM wallet`);
      const net = NETWORKS[network];
      const [nonceHex, gasHex] = await Promise.all([
        jsonRpc(net.rpcUrl, 'eth_getTransactionCount', [w.address, 'pending']),
        jsonRpc(net.rpcUrl, 'eth_gasPrice'),
      ]);
      const gasPrice = BigInt(gasHex);
      const signed = signEip1559Tx(
        {
          chainId: net.chainId,
          nonce: parseInt(nonceHex, 16),
          maxPriorityFeePerGas: gasPrice,
          maxFeePerGas: gasPrice * 2n,
          gasLimit: 21_000n,
          to: params.to,
          value: BigInt(params.value_wei),
          data: '0x',
        },
        w.privateKeyHex
      );
      let broadcastResult = null;
      if (params.broadcast) {
        broadcastResult = await evmSendRawTransaction(network, signed.rawTxHex);
      }
      const out = {
        ok: true,
        network,
        from: w.address,
        to: params.to,
        txHash: signed.txHash,
        broadcasted: Boolean(broadcastResult),
        broadcastResult,
      };
      return {
        content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
        details: out,
      };
    },
  });
}
