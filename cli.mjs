#!/usr/bin/env node
import {
  buildSignedSolanaTransfer,
  generateEvmWallet,
  generateSolanaWallet,
  signEip1559Tx,
} from './lib/crypto.mjs';
import { listWallets, loadWallet, saveWallet } from './lib/keystore.mjs';
import {
  evmSendRawTransaction,
  getBalance,
  getNetworkStatus,
  jsonRpc,
  NETWORKS,
  solanaGetLatestBlockhash,
  solanaRequestAirdrop,
  solanaSendTransaction,
  solanaWaitForConfirmation,
} from './lib/rpc.mjs';
import { buildX402PaymentHeader, discoverX402 } from './lib/x402.mjs';

const args = process.argv.slice(2);
const cmd = args[0];

function flag(name, fallback = null) {
  const idx = args.indexOf(`--${name}`);
  if (idx === -1 || idx + 1 >= args.length) return fallback;
  return args[idx + 1];
}

async function main() {
  if (!cmd || cmd === 'help' || cmd === '--help') {
    console.log(`agent-onchain-rails — Zero-dependency EVM & Solana wallet + testnet RPC CLI
Commands:
  generate <evm|solana> --label <name> [--passphrase <pw>]
  list
  status [solana-devnet|base-sepolia|eth-sepolia|base-mainnet|all]
  balance <network> <address-or-label>
  airdrop <solana-address-or-label> [--lamports 100000000]
  send-sol --from <label> --to <address> --lamports <n> [--passphrase <pw>]
  sign-evm --from <label> --to <0x...> --value-wei <n> [--network base-sepolia] [--broadcast] [--passphrase <pw>]
  x402-pay --from <label> --gateway <url> --route <path> [--passphrase <pw>]`);
    return;
  }

  if (cmd === 'generate') {
    const chain = args[1];
    const label = flag('label', `${chain}-default`);
    const passphrase = flag('passphrase', null);
    if (chain !== 'evm' && chain !== 'solana') throw new Error('Specify evm or solana');
    const w = chain === 'evm' ? generateEvmWallet() : generateSolanaWallet();
    const saved = saveWallet(label, w, { passphrase });
    console.log(JSON.stringify({ ok: true, ...saved }, null, 2));
    return;
  }

  if (cmd === 'list') {
    console.log(JSON.stringify({ ok: true, wallets: listWallets() }, null, 2));
    return;
  }

  if (cmd === 'status') {
    const target = args[1] || 'all';
    const names = target === 'all' ? Object.keys(NETWORKS) : [target];
    const results = await Promise.all(
      names.map((n) => getNetworkStatus(n).catch((e) => ({ network: n, ok: false, error: e.message })))
    );
    console.log(JSON.stringify({ ok: true, results }, null, 2));
    return;
  }

  if (cmd === 'balance') {
    const network = args[1];
    let target = args[2];
    if (!network || !target) throw new Error('Usage: balance <network> <address-or-label>');
    if (!target.startsWith('0x') && target.length < 32) {
      const w = loadWallet(target);
      target = w.address;
    }
    const res = await getBalance(network, target);
    console.log(JSON.stringify({ ok: true, ...res }, null, 2));
    return;
  }

  if (cmd === 'airdrop') {
    let target = args[1];
    const lamports = Number(flag('lamports', '100000000')); // 0.1 SOL default
    if (!target) throw new Error('Usage: airdrop <solana-address-or-label> [--lamports 100000000]');
    if (target.length < 32) {
      target = loadWallet(target).address;
    }
    const res = await solanaRequestAirdrop(target, lamports);
    const conf = await solanaWaitForConfirmation(res.signature, 15, 1500);
    console.log(JSON.stringify({ ok: true, ...res, confirmation: conf }, null, 2));
    return;
  }

  if (cmd === 'send-sol') {
    const fromLabel = flag('from');
    const toAddress = flag('to');
    const lamports = Number(flag('lamports', '10000'));
    const passphrase = flag('passphrase', null);
    if (!fromLabel || !toAddress) throw new Error('Usage: send-sol --from <label> --to <address> --lamports <n>');
    const w = loadWallet(fromLabel, { passphrase });
    if (w.chain !== 'solana') throw new Error(`Wallet '${fromLabel}' is not a Solana wallet`);
    const recentBlockhash = await solanaGetLatestBlockhash();
    const built = buildSignedSolanaTransfer({
      fromAddress: w.address,
      fromSecretKeyHex: w.secretKeyHex,
      toAddress,
      lamports,
      recentBlockhash,
    });
    const sent = await solanaSendTransaction(built.txBase64);
    const conf = await solanaWaitForConfirmation(sent.signature, 20, 1500);
    console.log(JSON.stringify({ ok: true, from: w.address, to: toAddress, lamports, ...sent, confirmation: conf }, null, 2));
    return;
  }

  if (cmd === 'sign-evm') {
    const fromLabel = flag('from');
    const to = flag('to');
    const valueWei = BigInt(flag('value-wei', '0'));
    const network = flag('network', 'base-sepolia');
    const broadcast = args.includes('--broadcast');
    const passphrase = flag('passphrase', null);
    if (!fromLabel || !to) throw new Error('Usage: sign-evm --from <label> --to <0x...> --value-wei <n>');
    const w = loadWallet(fromLabel, { passphrase });
    if (w.chain !== 'evm') throw new Error(`Wallet '${fromLabel}' is not an EVM wallet`);
    const net = NETWORKS[network];
    if (!net || net.kind !== 'evm') throw new Error(`Unknown EVM network: ${network}`);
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
        to,
        value: valueWei,
        data: '0x',
      },
      w.privateKeyHex
    );
    let broadcastResult = null;
    if (broadcast) {
      broadcastResult = await evmSendRawTransaction(network, signed.rawTxHex);
    }
    console.log(
      JSON.stringify(
        {
          ok: true,
          network,
          from: w.address,
          to,
          valueWei: valueWei.toString(),
          txHash: signed.txHash,
          broadcasted: Boolean(broadcastResult),
          broadcastResult,
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'x402-pay') {
    const fromLabel = flag('from');
    const gateway = flag('gateway', 'https://an-vex-x402-gateway.moonlightlabs.workers.dev');
    const route = flag('route', '/v1/sla-bench/analyze');
    const passphrase = flag('passphrase', null);
    if (!fromLabel) throw new Error('Usage: x402-pay --from <label> --gateway <url> --route <path>');
    const w = loadWallet(fromLabel, { passphrase });
    const { manifestUrl, manifest } = await discoverX402(gateway);
    const bal = await getBalance('base-mainnet', w.address);
    const built = buildX402PaymentHeader({ wallet: w, manifest, route });
    const requiredAtomic = BigInt(built.endpoint.maxAmountRequired);
    const haveAtomic = BigInt(bal.usdcRaw || '0');
    console.log(
      JSON.stringify(
        {
          ok: true,
          manifestUrl,
          service: manifest.service,
          network: manifest.network,
          route: built.endpoint.route,
          priceUsdc: built.endpoint.priceUsdc,
          requiredAtomic: requiredAtomic.toString(),
          payer: w.address,
          baseMainnetUsdc: bal.usdc,
          funded: haveAtomic >= requiredAtomic,
          headerName: built.headerName,
          headerPreview: built.headerValue.slice(0, 64) + '...',
          signature: built.payload.payload.signature,
        },
        null,
        2
      )
    );
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(JSON.stringify({ ok: false, error: err.message }));
  process.exit(1);
});
