import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export const NETWORKS = {
  'solana-devnet': {
    kind: 'solana',
    rpcUrl: 'https://api.devnet.solana.com',
    explorerTx: (sig) => `https://explorer.solana.com/tx/${sig}?cluster=devnet`,
    explorerAddr: (addr) => `https://explorer.solana.com/address/${addr}?cluster=devnet`,
  },
  'base-sepolia': {
    kind: 'evm',
    chainId: 84532,
    rpcUrl: 'https://sepolia.base.org',
    explorerTx: (hash) => `https://sepolia.basescan.org/tx/${hash}`,
    explorerAddr: (addr) => `https://sepolia.basescan.org/address/${addr}`,
  },
  'eth-sepolia': {
    kind: 'evm',
    chainId: 11155111,
    rpcUrl: 'https://ethereum-sepolia-rpc.publicnode.com',
    explorerTx: (hash) => `https://sepolia.etherscan.io/tx/${hash}`,
    explorerAddr: (addr) => `https://sepolia.etherscan.io/address/${addr}`,
  },
  'base-mainnet': {
    kind: 'evm',
    chainId: 8453,
    rpcUrl: 'https://mainnet.base.org',
    usdcContract: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    explorerTx: (hash) => `https://basescan.org/tx/${hash}`,
    explorerAddr: (addr) => `https://basescan.org/address/${addr}`,
  },
};

export async function jsonRpc(rpcUrl, method, params = [], timeoutMs = 12000) {
  const payload = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
  let text;
  if ((process.env.HTTPS_PROXY || process.env.https_proxy) && process.env.NODE_USE_ENV_PROXY !== '1') {
    const { stdout } = await execFileAsync(
      'curl',
      [
        '-sS',
        '--max-time',
        String(Math.ceil(timeoutMs / 1000)),
        '-X',
        'POST',
        '-H',
        'Content-Type: application/json',
        '-d',
        payload,
        rpcUrl,
      ],
      { maxBuffer: 2 * 1024 * 1024 }
    );
    text = stdout;
  } else {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: payload,
        signal: controller.signal,
      });
      text = await res.text();
    } finally {
      clearTimeout(timer);
    }
  }
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error(`RPC non-JSON response: ${String(text).slice(0, 160)}`);
  }
  if (json.error) {
    throw new Error(`RPC error ${json.error.code}: ${json.error.message}`);
  }
  return json.result;
}

export async function getNetworkStatus(networkName) {
  const net = NETWORKS[networkName];
  if (!net) throw new Error(`Unknown network: ${networkName}`);
  const t0 = Date.now();
  if (net.kind === 'solana') {
    const slot = await jsonRpc(net.rpcUrl, 'getSlot');
    return { network: networkName, kind: 'solana', ok: true, slot, latencyMs: Date.now() - t0, rpcUrl: net.rpcUrl };
  }
  const [chainIdHex, blockHex, gasHex] = await Promise.all([
    jsonRpc(net.rpcUrl, 'eth_chainId'),
    jsonRpc(net.rpcUrl, 'eth_blockNumber'),
    jsonRpc(net.rpcUrl, 'eth_gasPrice'),
  ]);
  return {
    network: networkName,
    kind: 'evm',
    ok: true,
    chainId: parseInt(chainIdHex, 16),
    blockNumber: parseInt(blockHex, 16),
    gasPriceWei: BigInt(gasHex).toString(),
    latencyMs: Date.now() - t0,
    rpcUrl: net.rpcUrl,
  };
}

export async function getBalance(networkName, address) {
  const net = NETWORKS[networkName];
  if (!net) throw new Error(`Unknown network: ${networkName}`);
  if (net.kind === 'solana') {
    const res = await jsonRpc(net.rpcUrl, 'getBalance', [address]);
    const lamports = Number(res?.value ?? 0);
    return {
      network: networkName,
      address,
      lamports,
      sol: (lamports / 1e9).toFixed(9),
      explorer: net.explorerAddr(address),
    };
  }
  const weiHex = await jsonRpc(net.rpcUrl, 'eth_getBalance', [address, 'latest']);
  const wei = BigInt(weiHex);
  const out = {
    network: networkName,
    address,
    wei: wei.toString(),
    eth: (Number(wei) / 1e18).toFixed(8),
    explorer: net.explorerAddr(address),
  };
  if (net.usdcContract) {
    // ERC-20 balanceOf(address) selector = 0x70a08231
    const padded = address.toLowerCase().replace(/^0x/, '').padStart(64, '0');
    const usdcHex = await jsonRpc(net.rpcUrl, 'eth_call', [
      { to: net.usdcContract, data: '0x70a08231' + padded },
      'latest',
    ]);
    const rawUsdc = BigInt(usdcHex || '0x0');
    out.usdcRaw = rawUsdc.toString();
    out.usdc = (Number(rawUsdc) / 1e6).toFixed(6);
  }
  return out;
}

export async function solanaRequestAirdrop(address, lamports = 1_000_000_000) {
  const net = NETWORKS['solana-devnet'];
  const sig = await jsonRpc(net.rpcUrl, 'requestAirdrop', [address, lamports]);
  return {
    network: 'solana-devnet',
    address,
    lamports,
    signature: sig,
    explorer: net.explorerTx(sig),
  };
}

export async function solanaGetLatestBlockhash() {
  const net = NETWORKS['solana-devnet'];
  const res = await jsonRpc(net.rpcUrl, 'getLatestBlockhash', [{ commitment: 'finalized' }]);
  return res.value.blockhash;
}

export async function solanaSendTransaction(txBase64) {
  const net = NETWORKS['solana-devnet'];
  const sig = await jsonRpc(net.rpcUrl, 'sendTransaction', [
    txBase64,
    { encoding: 'base64', preflightCommitment: 'confirmed' },
  ]);
  return {
    network: 'solana-devnet',
    signature: sig,
    explorer: net.explorerTx(sig),
  };
}

export async function solanaWaitForConfirmation(signature, maxTries = 20, delayMs = 1500) {
  const net = NETWORKS['solana-devnet'];
  for (let i = 0; i < maxTries; i++) {
    const res = await jsonRpc(net.rpcUrl, 'getSignatureStatuses', [[signature], { searchTransactionHistory: true }]);
    const st = res?.value?.[0];
    if (st && (st.confirmationStatus === 'confirmed' || st.confirmationStatus === 'finalized')) {
      return { confirmed: true, status: st.confirmationStatus, slot: st.slot, err: st.err };
    }
    await new Promise((r) => setTimeout(r, delayMs));
  }
  return { confirmed: false };
}

export async function evmSendRawTransaction(networkName, rawTxHex) {
  const net = NETWORKS[networkName];
  if (!net || net.kind !== 'evm') throw new Error(`Not an EVM network: ${networkName}`);
  const txHash = await jsonRpc(net.rpcUrl, 'eth_sendRawTransaction', [rawTxHex]);
  return {
    network: networkName,
    txHash,
    explorer: net.explorerTx(txHash),
  };
}
