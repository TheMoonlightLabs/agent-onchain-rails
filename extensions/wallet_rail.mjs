import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const WALLET_DIR = process.env.AGENT_WALLET_DIR || '/workspace/.wallets';

// ---- Exact Ethereum Keccak-256 (0x01 padding) ----
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROTC = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const KECCAK_PILN = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
const MASK64 = 0xffffffffffffffffn;
const rotl64 = (x, s) => ((x << BigInt(s)) | (x >> BigInt(64 - s))) & MASK64;

function keccak256(input) {
  const data = typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input);
  const rate = 136;
  const st = new Array(25).fill(0n);
  const padLen = rate - (data.length % rate);
  const padded = Buffer.alloc(data.length + padLen);
  data.copy(padded, 0);
  padded[data.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  const bc = new Array(5);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < 17; i++) st[i] ^= padded.readBigUInt64LE(off + i * 8);
    for (let r = 0; r < 24; r++) {
      for (let i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
      for (let i = 0; i < 5; i++) {
        const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
        for (let j = 0; j < 25; j += 5) st[j + i] ^= t;
      }
      let t = st[1];
      for (let i = 0; i < 24; i++) {
        const j = KECCAK_PILN[i];
        bc[0] = st[j];
        st[j] = rotl64(t, KECCAK_ROTC[i]);
        t = bc[0];
      }
      for (let j = 0; j < 25; j += 5) {
        for (let i = 0; i < 5; i++) bc[i] = st[j + i];
        for (let i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5];
      }
      st[0] ^= KECCAK_RC[r];
    }
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(st[i], i * 8);
  return out;
}

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58Encode(buf) {
  const bytes = Buffer.from(buf);
  let z = 0;
  while (z < bytes.length && bytes[z] === 0) z++;
  let n = bytes.length ? BigInt('0x' + bytes.toString('hex')) : 0n;
  let s = '';
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  return '1'.repeat(z) + s;
}

function toChecksumAddress(hex) {
  const clean = hex.toLowerCase().replace(/^0x/, '');
  const h = keccak256(clean).toString('hex');
  let out = '0x';
  for (let i = 0; i < 40; i++) out += parseInt(h[i], 16) >= 8 ? clean[i].toUpperCase() : clean[i];
  return out;
}

const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_HALF_N = SECP_N >> 1n;
const SECP_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const mod = (a, m) => ((a % m) + m) % m;
function modInv(a, m) {
  let [oldR, r] = [mod(a, m), m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  return mod(oldS, m);
}
function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2 && y1 !== y2) return null;
  const lam = x1 === x2 && y1 === y2
    ? mod(3n * x1 * x1 * modInv(2n * y1, SECP_P), SECP_P)
    : mod((y2 - y1) * modInv(x2 - x1, SECP_P), SECP_P);
  const x3 = mod(lam * lam - x1 - x2, SECP_P);
  return [x3, mod(lam * (x1 - x3) - y1, SECP_P)];
}
function pointMul(k, pt = [SECP_GX, SECP_GY]) {
  let res = null, addend = pt, sc = mod(k, SECP_N);
  while (sc > 0n) { if (sc & 1n) res = pointAdd(res, addend); addend = pointAdd(addend, addend); sc >>= 1n; }
  return res;
}
function rfc6979K(privBuf, msgHash32) {
  let v = Buffer.alloc(32, 0x01), k = Buffer.alloc(32, 0x00);
  const hmac = (key, ...parts) => { const h = crypto.createHmac('sha256', key); for (const p of parts) h.update(p); return h.digest(); };
  k = hmac(k, v, Buffer.from([0x00]), privBuf, msgHash32); v = hmac(k, v);
  k = hmac(k, v, Buffer.from([0x01]), privBuf, msgHash32); v = hmac(k, v);
  while (true) {
    v = hmac(k, v);
    const c = BigInt('0x' + v.toString('hex'));
    if (c >= 1n && c < SECP_N) return c;
    k = hmac(k, v, Buffer.from([0x00])); v = hmac(k, v);
  }
}
function signSecp256k1(msgHash32, privKeyHex) {
  const privBuf = Buffer.from(String(privKeyHex).replace(/^0x/, ''), 'hex');
  const d = BigInt('0x' + privBuf.toString('hex'));
  const z = BigInt('0x' + msgHash32.toString('hex'));
  const k = rfc6979K(privBuf, msgHash32);
  const [rx, ry] = pointMul(k);
  const r = mod(rx, SECP_N);
  let s = mod(modInv(k, SECP_N) * (z + r * d), SECP_N);
  let yParity = Number(ry & 1n);
  if (s > SECP_HALF_N) { s = SECP_N - s; yParity ^= 1; }
  return { r, s, yParity };
}
function loadWalletSecret(label, passphrase = null) {
  if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(label)) throw new Error('Invalid wallet label');
  const filePath = path.join(WALLET_DIR, `${label}.json`);
  if (!fs.existsSync(filePath)) throw new Error(`Wallet '${label}' not found`);
  const env = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  if (env.secret?.encrypted) {
    if (!passphrase) throw new Error('Passphrase required to unlock encrypted wallet');
    const key = crypto.scryptSync(passphrase, Buffer.from(env.secret.salt, 'hex'), 32);
    const dec = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(env.secret.iv, 'hex'));
    dec.setAuthTag(Buffer.from(env.secret.tag, 'hex'));
    const pt = Buffer.concat([dec.update(Buffer.from(env.secret.ciphertext, 'hex')), dec.final()]);
    return { ...env, ...JSON.parse(pt.toString('utf8')) };
  }
  return { ...env, ...(env.secret?.data || {}) };
}

function generateEvmWallet() {
  const priv = crypto.randomBytes(32);
  const ecdh = crypto.createECDH('secp256k1');
  ecdh.setPrivateKey(priv);
  const pub = ecdh.getPublicKey();
  const address = toChecksumAddress(keccak256(pub.subarray(1)).subarray(12).toString('hex'));
  return { chain: 'evm', address, privateKeyHex: '0x' + priv.toString('hex') };
}

function generateSolanaWallet() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubDer = publicKey.export({ type: 'spki', format: 'der' });
  const privDer = privateKey.export({ type: 'pkcs8', format: 'der' });
  const pubRaw = pubDer.subarray(pubDer.length - 32);
  const privSeed = privDer.subarray(privDer.length - 32);
  return { chain: 'solana', address: base58Encode(pubRaw), secretKeyHex: privSeed.toString('hex') };
}

function saveWallet(label, walletObj, passphrase = null) {
  if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(label)) throw new Error('Invalid wallet label');
  fs.mkdirSync(WALLET_DIR, { recursive: true, mode: 0o700 });
  const filePath = path.join(WALLET_DIR, `${label}.json`);
  let secret;
  if (passphrase) {
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = crypto.scryptSync(passphrase, salt, 32);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ct = Buffer.concat([cipher.update(JSON.stringify(walletObj), 'utf8'), cipher.final()]);
    secret = {
      encrypted: true, kdf: 'scrypt', cipher: 'aes-256-gcm',
      salt: salt.toString('hex'), iv: iv.toString('hex'),
      tag: cipher.getAuthTag().toString('hex'), ciphertext: ct.toString('hex'),
    };
  } else {
    secret = { encrypted: false, data: walletObj };
  }
  fs.writeFileSync(filePath, JSON.stringify({
    version: 1, label, chain: walletObj.chain, address: walletObj.address,
    createdAt: new Date().toISOString(), secret,
  }, null, 2) + '\n', { mode: 0o600 });
  try { fs.chmodSync(filePath, 0o600); } catch {}
  return { label, chain: walletObj.chain, address: walletObj.address, encrypted: Boolean(passphrase), path: filePath };
}

function listWallets() {
  if (!fs.existsSync(WALLET_DIR)) return [];
  return fs.readdirSync(WALLET_DIR).filter((f) => f.endsWith('.json')).map((f) => {
    try {
      const e = JSON.parse(fs.readFileSync(path.join(WALLET_DIR, f), 'utf8'));
      return { label: e.label, chain: e.chain, address: e.address, encrypted: Boolean(e.secret?.encrypted) };
    } catch { return null; }
  }).filter(Boolean);
}

const NETWORKS = {
  'solana-devnet': { kind: 'solana', rpcUrl: 'https://api.devnet.solana.com' },
  'base-sepolia': { kind: 'evm', chainId: 84532, rpcUrl: 'https://sepolia.base.org' },
  'eth-sepolia': { kind: 'evm', chainId: 11155111, rpcUrl: 'https://ethereum-sepolia-rpc.publicnode.com' },
  'base-mainnet': { kind: 'evm', chainId: 8453, rpcUrl: 'https://mainnet.base.org', usdc: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913' },
};

async function jsonRpc(rpcUrl, method, params = []) {
  const payload = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
  let text;
  if ((process.env.HTTPS_PROXY || process.env.https_proxy) && process.env.NODE_USE_ENV_PROXY !== '1') {
    const { stdout } = await execFileAsync('curl', ['-sS', '--max-time', '10', '-X', 'POST', '-H', 'Content-Type: application/json', '-d', payload, rpcUrl]);
    text = stdout;
  } else {
    const res = await fetch(rpcUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: payload });
    text = await res.text();
  }
  const j = JSON.parse(text);
  if (j.error) throw new Error(`RPC ${j.error.code}: ${j.error.message}`);
  return j.result;
}

export default function registerWalletRail(pi) {
  pi.registerTool({
    name: 'wallet_generate',
    label: 'Generate Crypto Wallet',
    description: 'Generate a zero-dep EVM (secp256k1/EIP-55) or Solana (Ed25519/Base58) wallet stored safely (0600) in /workspace/.wallets.',
    parameters: {
      type: 'object',
      properties: {
        chain: { type: 'string', enum: ['evm', 'solana'] },
        label: { type: 'string' },
        passphrase: { type: 'string' },
      },
      required: ['chain', 'label'],
    },
    async execute(_id, params) {
      const w = params.chain === 'evm' ? generateEvmWallet() : generateSolanaWallet();
      const saved = saveWallet(params.label, w, params.passphrase || null);
      return { content: [{ type: 'text', text: JSON.stringify({ ok: true, ...saved }, null, 2) }], details: saved };
    },
  });

  pi.registerTool({
    name: 'wallet_list',
    label: 'List Local Wallets',
    description: 'List local wallets (public addresses & metadata only — never exposes private keys).',
    parameters: { type: 'object', properties: {} },
    async execute() {
      const wallets = listWallets();
      return { content: [{ type: 'text', text: JSON.stringify({ ok: true, wallets }, null, 2) }], details: { count: wallets.length } };
    },
  });

  pi.registerTool({
    name: 'wallet_rpc_status',
    label: 'Probe Public Testnet RPCs',
    description: 'Check live block/slot & latency on solana-devnet, base-sepolia, eth-sepolia, and base-mainnet.',
    parameters: {
      type: 'object',
      properties: { network: { type: 'string', enum: ['all', 'solana-devnet', 'base-sepolia', 'eth-sepolia', 'base-mainnet'] } },
    },
    async execute(_id, params) {
      const target = params?.network || 'all';
      const names = target === 'all' ? Object.keys(NETWORKS) : [target];
      const results = await Promise.all(names.map(async (n) => {
        const net = NETWORKS[n];
        const t0 = Date.now();
        try {
          if (net.kind === 'solana') {
            const slot = await jsonRpc(net.rpcUrl, 'getSlot');
            return { network: n, ok: true, slot, latencyMs: Date.now() - t0 };
          }
          const blockHex = await jsonRpc(net.rpcUrl, 'eth_blockNumber');
          return { network: n, ok: true, chainId: net.chainId, blockNumber: parseInt(blockHex, 16), latencyMs: Date.now() - t0 };
        } catch (e) {
          return { network: n, ok: false, error: e.message };
        }
      }));
      return { content: [{ type: 'text', text: JSON.stringify({ ok: true, results }, null, 2) }], details: { results } };
    },
  });

  pi.registerTool({
    name: 'wallet_balance',
    label: 'Query On-Chain Balance',
    description: 'Query live ETH, SOL, or Base Mainnet USDC balance for any address or local wallet label.',
    parameters: {
      type: 'object',
      properties: {
        network: { type: 'string', enum: ['solana-devnet', 'base-sepolia', 'eth-sepolia', 'base-mainnet'] },
        address_or_label: { type: 'string' },
      },
      required: ['network', 'address_or_label'],
    },
    async execute(_id, params) {
      const net = NETWORKS[params.network];
      let addr = params.address_or_label;
      if (!addr.startsWith('0x') && addr.length < 32) {
        const found = listWallets().find((w) => w.label === addr);
        if (!found) throw new Error(`Wallet label '${addr}' not found`);
        addr = found.address;
      }
      if (net.kind === 'solana') {
        const res = await jsonRpc(net.rpcUrl, 'getBalance', [addr]);
        const out = { ok: true, network: params.network, address: addr, lamports: res.value, sol: (res.value / 1e9).toFixed(9) };
        return { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }], details: out };
      }
      const wei = BigInt(await jsonRpc(net.rpcUrl, 'eth_getBalance', [addr, 'latest']));
      const out = { ok: true, network: params.network, address: addr, wei: wei.toString(), eth: (Number(wei) / 1e18).toFixed(8) };
      if (net.usdc) {
        const padded = addr.toLowerCase().replace(/^0x/, '').padStart(64, '0');
        const raw = BigInt(await jsonRpc(net.rpcUrl, 'eth_call', [{ to: net.usdc, data: '0x70a08231' + padded }, 'latest']) || '0x0');
        out.usdc = (Number(raw) / 1e6).toFixed(6);
      }
      return { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }], details: out };
    },
  });

  pi.registerTool({
    name: 'wallet_x402_preflight',
    label: 'x402 Gateway Pre-Flight Check',
    description: 'Discover /.well-known/x402 on a gateway, match route price, and compare against live Base Mainnet USDC balance for any wallet label or address.',
    parameters: {
      type: 'object',
      properties: {
        gateway_url: { type: 'string', description: 'e.g. https://an-vex-x402-gateway.moonlightlabs.workers.dev' },
        route: { type: 'string', description: 'e.g. /v1/sla-bench/analyze' },
        address_or_label: { type: 'string' },
      },
      required: ['gateway_url', 'route', 'address_or_label'],
    },
    async execute(_id, params) {
      let addr = params.address_or_label;
      if (!addr.startsWith('0x') && addr.length < 32) {
        const found = listWallets().find((w) => w.label === addr);
        if (!found) throw new Error(`Wallet label '${addr}' not found`);
        addr = found.address;
      }
      const base = params.gateway_url.replace(/\/+$/, '');
      const manifestUrl = base.endsWith('/.well-known/x402') ? base : `${base}/.well-known/x402`;
      let text;
      if ((process.env.HTTPS_PROXY || process.env.https_proxy) && process.env.NODE_USE_ENV_PROXY !== '1') {
        const { stdout } = await execFileAsync('curl', ['-sS', '--max-time', '10', manifestUrl]);
        text = stdout;
      } else {
        const res = await fetch(manifestUrl);
        text = await res.text();
      }
      const manifest = JSON.parse(text);
      const ep = (manifest.endpoints || []).find((e) => e.route === params.route);
      if (!ep) throw new Error(`Route '${params.route}' not found in ${manifestUrl}`);
      const net = NETWORKS['base-mainnet'];
      const padded = addr.toLowerCase().replace(/^0x/, '').padStart(64, '0');
      const rawUsdc = BigInt(await jsonRpc(net.rpcUrl, 'eth_call', [{ to: net.usdc, data: '0x70a08231' + padded }, 'latest']) || '0x0');
      const requiredAtomic = BigInt(ep.maxAmountRequired || '0');
      const out = {
        ok: true,
        manifestUrl,
        service: manifest.service,
        network: manifest.network,
        route: ep.route,
        priceUsdc: ep.priceUsdc,
        requiredAtomic: requiredAtomic.toString(),
        payer: addr,
        baseMainnetUsdc: (Number(rawUsdc) / 1e6).toFixed(6),
        funded: rawUsdc >= requiredAtomic,
      };
      return { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }], details: out };
    },
  });

  pi.registerTool({
    name: 'wallet_x402_sign',
    label: 'Sign x402 X-PAYMENT Header',
    description: 'Discover /.well-known/x402 on a gateway and sign a 65-byte deterministic RFC 6979 secp256k1 X-PAYMENT base64 header using a local EVM wallet.',
    parameters: {
      type: 'object',
      properties: {
        from_label: { type: 'string' },
        gateway_url: { type: 'string' },
        route: { type: 'string' },
        passphrase: { type: 'string' },
      },
      required: ['from_label', 'gateway_url', 'route'],
    },
    async execute(_id, params) {
      const w = loadWalletSecret(params.from_label, params.passphrase || null);
      if (w.chain !== 'evm' || !w.privateKeyHex) throw new Error('x402 signing requires a local EVM wallet');
      const base = params.gateway_url.replace(/\/+$/, '');
      const manifestUrl = base.endsWith('/.well-known/x402') ? base : `${base}/.well-known/x402`;
      let text;
      if ((process.env.HTTPS_PROXY || process.env.https_proxy) && process.env.NODE_USE_ENV_PROXY !== '1') {
        const { stdout } = await execFileAsync('curl', ['-sS', '--max-time', '10', manifestUrl]);
        text = stdout;
      } else {
        const res = await fetch(manifestUrl);
        text = await res.text();
      }
      const manifest = JSON.parse(text);
      const ep = (manifest.endpoints || []).find((e) => e.route === params.route);
      if (!ep) throw new Error(`Route '${params.route}' not found in ${manifestUrl}`);
      const nowSec = Math.floor(Date.now() / 1000);
      const authorization = {
        from: w.address,
        to: manifest.payTo,
        value: String(ep.maxAmountRequired),
        validAfter: String(nowSec - 60),
        validBefore: String(nowSec + 300),
        nonce: '0x' + crypto.randomBytes(32).toString('hex'),
      };
      const preimage = JSON.stringify({
        x402Version: manifest.x402Version || 1,
        network: manifest.network,
        asset: manifest.asset,
        route: ep.route,
        authorization,
      });
      const { r, s, yParity } = signSecp256k1(keccak256(preimage), w.privateKeyHex);
      const signature = '0x' + r.toString(16).padStart(64, '0') + s.toString(16).padStart(64, '0') + (27 + yParity).toString(16).padStart(2, '0');
      const payload = { x402Version: manifest.x402Version || 1, scheme: 'exact', network: manifest.network, asset: manifest.asset, payload: { signature, authorization } };
      const headerValue = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
      const out = { ok: true, manifestUrl, route: ep.route, priceUsdc: ep.priceUsdc, payer: w.address, headerName: 'X-PAYMENT', headerValue, signature };
      return { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }], details: out };
    },
  });
}
