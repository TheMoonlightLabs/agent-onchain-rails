import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  base58Decode,
  base58Encode,
  buildSignedSolanaTransfer,
  evmAddressFromPrivateKey,
  generateEvmWallet,
  generateSolanaWallet,
  keccak256,
  rlpEncode,
  signEip1559Tx,
} from '../lib/crypto.mjs';
import { listWallets, loadWallet, saveWallet } from '../lib/keystore.mjs';
import { buildX402PaymentHeader } from '../lib/x402.mjs';

test('keccak256 matches exact Ethereum test vectors (NOT NIST SHA3-256)', () => {
  assert.equal(
    keccak256('').toString('hex'),
    'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
  );
  assert.equal(
    keccak256('hello').toString('hex'),
    '1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8'
  );
});

test('secp256k1 private key 0x00..01 derives exact EIP-55 Ethereum address', () => {
  const priv1 = '0000000000000000000000000000000000000000000000000000000000000001';
  assert.equal(evmAddressFromPrivateKey(priv1), '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf');
});

test('generateEvmWallet + signEip1559Tx produces deterministic Type-2 raw tx', () => {
  const w = generateEvmWallet();
  assert.match(w.address, /^0x[0-9a-fA-F]{40}$/);
  assert.match(w.privateKeyHex, /^0x[0-9a-f]{64}$/);

  const txParams = {
    chainId: 84532,
    nonce: 0,
    maxPriorityFeePerGas: 1_000_000n,
    maxFeePerGas: 2_000_000n,
    gasLimit: 21_000n,
    to: '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf',
    value: 1_000_000_000_000n,
    data: '0x',
  };
  const sig1 = signEip1559Tx(txParams, w.privateKeyHex);
  const sig2 = signEip1559Tx(txParams, w.privateKeyHex);
  assert.equal(sig1.rawTxHex, sig2.rawTxHex, 'RFC 6979 signing must be deterministic');
  assert.ok(sig1.rawTxHex.startsWith('0x02'), 'EIP-1559 tx must start with 0x02');
  assert.match(sig1.txHash, /^0x[0-9a-f]{64}$/);
  assert.ok(sig1.yParity === 0 || sig1.yParity === 1);
});

test('rlpEncode handles standard Ethereum vectors', () => {
  assert.equal(rlpEncode('dog').toString('hex'), '83646f67');
  assert.equal(rlpEncode(['cat', 'dog']).toString('hex'), 'c88363617483646f67');
  assert.equal(rlpEncode(0n).toString('hex'), '80');
  assert.equal(rlpEncode(1024n).toString('hex'), '820400');
});

test('Base58 + Solana Ed25519 wallet + signed SystemProgram transfer verifies cleanly', () => {
  const sample = Buffer.from([0, 0, 1, 2, 3, 255]);
  assert.deepEqual(base58Decode(base58Encode(sample)), sample);

  const w = generateSolanaWallet();
  assert.equal(base58Decode(w.address).length, 32);
  const blockhash = base58Encode(crypto.randomBytes(32));

  const built = buildSignedSolanaTransfer({
    fromAddress: w.address,
    fromSecretKeyHex: w.secretKeyHex,
    toAddress: w.address,
    lamports: 1000,
    recentBlockhash: blockhash,
  });
  assert.equal(base58Decode(built.signature).length, 64);

  // Verify Ed25519 signature over wire message bytes
  const raw = Buffer.from(built.txBase64, 'base64');
  assert.equal(raw[0], 1); // 1 signature
  const sigBytes = raw.subarray(1, 65);
  const msgBytes = raw.subarray(65);
  const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
  const pubObj = crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, base58Decode(w.address)]),
    format: 'der',
    type: 'spki',
  });
  assert.equal(crypto.verify(null, msgBytes, pubObj, sigBytes), true);
});

test('Keystore enforces 0600 permissions and AES-256-GCM passphrase encryption', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hal-wallets-'));
  const w = generateEvmWallet();
  const saved = saveWallet('test-evm', w, { dir: tmpDir, passphrase: 'strong-test-passphrase' });
  assert.equal(saved.encrypted, true);

  const stat = fs.statSync(saved.path);
  assert.equal(stat.mode & 0o777, 0o600);

  const loaded = loadWallet('test-evm', { dir: tmpDir, passphrase: 'strong-test-passphrase' });
  assert.equal(loaded.address, w.address);
  assert.equal(loaded.privateKeyHex, w.privateKeyHex);

  assert.throws(() => loadWallet('test-evm', { dir: tmpDir, passphrase: 'wrong-passphrase' }));
  assert.equal(listWallets({ dir: tmpDir }).length, 1);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('buildX402PaymentHeader signs valid 65-byte secp256k1 X-PAYMENT header', () => {
  const w = generateEvmWallet();
  const manifest = {
    x402Version: 1,
    network: 'eip155:8453',
    asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    payTo: '0x742d35Cc6634C0532925a3b844Bc454e4438f44e',
    endpoints: [{ route: '/v1/sla-bench/analyze', priceUsdc: '0.002', maxAmountRequired: '2000' }],
  };
  const res = buildX402PaymentHeader({ wallet: w, manifest, route: '/v1/sla-bench/analyze' });
  assert.equal(res.headerName, 'X-PAYMENT');
  const decoded = JSON.parse(Buffer.from(res.headerValue, 'base64').toString('utf8'));
  assert.equal(decoded.x402Version, 1);
  assert.equal(decoded.network, 'eip155:8453');
  assert.equal(decoded.payload.authorization.from, w.address);
  assert.match(decoded.payload.signature, /^0x[0-9a-f]{130}$/);
});
