import crypto from 'node:crypto';

// ============================================================================
// 1. Exact Ethereum Keccak-256 (padding 0x01, NOT NIST SHA3-256 0x06)
// ============================================================================
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const KECCAK_ROTC = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

const MASK64 = 0xffffffffffffffffn;
const rotl64 = (x, s) => ((x << BigInt(s)) | (x >> BigInt(64 - s))) & MASK64;

function keccakF1600(st) {
  const bc = new Array(5);
  for (let round = 0; round < 24; round++) {
    // Theta
    for (let i = 0; i < 5; i++) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (let j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    // Rho + Pi
    let t = st[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      bc[0] = st[j];
      st[j] = rotl64(t, KECCAK_ROTC[i]);
      t = bc[0];
    }
    // Chi
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) bc[i] = st[j + i];
      for (let i = 0; i < 5; i++) {
        st[j + i] ^= (~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5];
      }
    }
    // Iota
    st[0] ^= KECCAK_RC[round];
  }
}

export function keccak256(input) {
  const data = typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input);
  const rate = 136; // 1088 bits for Keccak-256
  const state = new Array(25).fill(0n);

  // Pad with 0x01 ... 0x80 (Keccak, not SHA-3)
  const padLen = rate - (data.length % rate);
  const padded = Buffer.alloc(data.length + padLen);
  data.copy(padded, 0);
  padded[data.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;

  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      state[i] ^= padded.readBigUInt64LE(off + i * 8);
    }
    keccakF1600(state);
  }

  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) {
    out.writeBigUInt64LE(state[i], i * 8);
  }
  return out;
}

// ============================================================================
// 2. Base58 (Bitcoin/Solana alphabet)
// ============================================================================
const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B58_MAP = new Map([...B58_ALPHABET].map((c, i) => [c, BigInt(i)]));

export function base58Encode(buf) {
  const bytes = Buffer.from(buf);
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let num = bytes.length ? BigInt('0x' + bytes.toString('hex')) : 0n;
  let str = '';
  while (num > 0n) {
    str = B58_ALPHABET[Number(num % 58n)] + str;
    num /= 58n;
  }
  return '1'.repeat(zeros) + str;
}

export function base58Decode(str) {
  if (typeof str !== 'string' || str.length === 0) return Buffer.alloc(0);
  let zeros = 0;
  while (zeros < str.length && str[zeros] === '1') zeros++;
  let num = 0n;
  for (const ch of str) {
    const val = B58_MAP.get(ch);
    if (val === undefined) throw new Error(`Invalid Base58 character: ${ch}`);
    num = num * 58n + val;
  }
  const hex = num === 0n ? '' : num.toString(16);
  const paddedHex = hex.length % 2 ? '0' + hex : hex;
  const body = paddedHex ? Buffer.from(paddedHex, 'hex') : Buffer.alloc(0);
  return Buffer.concat([Buffer.alloc(zeros), body]);
}

// ============================================================================
// 3. secp256k1 Pure-BigInt Math + RFC 6979 Deterministic ECDSA + EIP-55
// ============================================================================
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
  if (oldR !== 1n) throw new Error('Modular inverse does not exist');
  return mod(oldS, m);
}

function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2 && y1 !== y2) return null;
  let lam;
  if (x1 === x2 && y1 === y2) {
    lam = mod(3n * x1 * x1 * modInv(2n * y1, SECP_P), SECP_P);
  } else {
    lam = mod((y2 - y1) * modInv(x2 - x1, SECP_P), SECP_P);
  }
  const x3 = mod(lam * lam - x1 - x2, SECP_P);
  const y3 = mod(lam * (x1 - x3) - y1, SECP_P);
  return [x3, y3];
}

function pointMul(k, pt = [SECP_GX, SECP_GY]) {
  let result = null;
  let addend = pt;
  let scalar = mod(k, SECP_N);
  while (scalar > 0n) {
    if (scalar & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    scalar >>= 1n;
  }
  return result;
}

export function toChecksumAddress(hexAddr) {
  const clean = hexAddr.toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(clean)) throw new Error('Invalid 20-byte hex address');
  const hashHex = keccak256(clean).toString('hex');
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    out += parseInt(hashHex[i], 16) >= 8 ? clean[i].toUpperCase() : clean[i];
  }
  return out;
}

export function evmAddressFromPrivateKey(privKeyBuf) {
  const key = Buffer.isBuffer(privKeyBuf)
    ? privKeyBuf
    : Buffer.from(String(privKeyBuf).replace(/^0x/, ''), 'hex');
  if (key.length !== 32) throw new Error('EVM private key must be 32 bytes');
  const ecdh = crypto.createECDH('secp256k1');
  ecdh.setPrivateKey(key);
  const pubUncompressed = ecdh.getPublicKey(); // 65 bytes: 0x04 + X(32) + Y(32)
  const hash = keccak256(pubUncompressed.subarray(1));
  return toChecksumAddress(hash.subarray(12).toString('hex'));
}

export function generateEvmWallet() {
  let priv;
  while (true) {
    priv = crypto.randomBytes(32);
    const val = BigInt('0x' + priv.toString('hex'));
    if (val > 0n && val < SECP_N) break;
  }
  const address = evmAddressFromPrivateKey(priv);
  return {
    chain: 'evm',
    address,
    privateKeyHex: '0x' + priv.toString('hex'),
  };
}

// RFC 6979 deterministic k generation with HMAC-SHA256
function rfc6979K(privBuf, msgHash32) {
  let v = Buffer.alloc(32, 0x01);
  let k = Buffer.alloc(32, 0x00);
  const hmac = (key, ...parts) => {
    const h = crypto.createHmac('sha256', key);
    for (const p of parts) h.update(p);
    return h.digest();
  };
  k = hmac(k, v, Buffer.from([0x00]), privBuf, msgHash32);
  v = hmac(k, v);
  k = hmac(k, v, Buffer.from([0x01]), privBuf, msgHash32);
  v = hmac(k, v);
  while (true) {
    v = hmac(k, v);
    const candidate = BigInt('0x' + v.toString('hex'));
    if (candidate >= 1n && candidate < SECP_N) return candidate;
    k = hmac(k, v, Buffer.from([0x00]));
    v = hmac(k, v);
  }
}

export function signSecp256k1(msgHash32, privKeyHex) {
  const privBuf = Buffer.from(String(privKeyHex).replace(/^0x/, ''), 'hex');
  const hashBuf = Buffer.isBuffer(msgHash32) ? msgHash32 : Buffer.from(msgHash32, 'hex');
  if (privBuf.length !== 32 || hashBuf.length !== 32) {
    throw new Error('signSecp256k1 requires 32-byte hash and 32-byte private key');
  }
  const d = BigInt('0x' + privBuf.toString('hex'));
  const z = BigInt('0x' + hashBuf.toString('hex'));
  const k = rfc6979K(privBuf, hashBuf);
  const [rx, ry] = pointMul(k);
  const r = mod(rx, SECP_N);
  let s = mod(modInv(k, SECP_N) * (z + r * d), SECP_N);
  let yParity = Number(ry & 1n);
  // EIP-2 low-S normalization
  if (s > SECP_HALF_N) {
    s = SECP_N - s;
    yParity ^= 1;
  }
  return { r, s, yParity };
}

// ============================================================================
// 4. RLP Encoding & EIP-1559 (Type 2) Transaction Signing
// ============================================================================
function intToMinBytes(val) {
  const n = typeof val === 'bigint' ? val : BigInt(val);
  if (n === 0n) return Buffer.alloc(0);
  let hex = n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  return Buffer.from(hex, 'hex');
}

function encodeLength(len, offset) {
  if (len < 56) return Buffer.from([len + offset]);
  const lenBytes = intToMinBytes(BigInt(len));
  return Buffer.concat([Buffer.from([offset + 55 + lenBytes.length]), lenBytes]);
}

export function rlpEncode(item) {
  if (Array.isArray(item)) {
    const body = Buffer.concat(item.map(rlpEncode));
    return Buffer.concat([encodeLength(body.length, 0xc0), body]);
  }
  const buf = Buffer.isBuffer(item)
    ? item
    : typeof item === 'bigint' || typeof item === 'number'
      ? intToMinBytes(item)
      : typeof item === 'string' && item.startsWith('0x')
        ? Buffer.from(item.slice(2), 'hex')
        : Buffer.from(item || '');
  if (buf.length === 1 && buf[0] < 0x80) return buf;
  return Buffer.concat([encodeLength(buf.length, 0x80), buf]);
}

export function signEip1559Tx(tx, privKeyHex) {
  const toBuf = tx.to ? Buffer.from(tx.to.replace(/^0x/, ''), 'hex') : Buffer.alloc(0);
  const dataBuf = tx.data ? Buffer.from(tx.data.replace(/^0x/, ''), 'hex') : Buffer.alloc(0);
  const unsignedFields = [
    BigInt(tx.chainId),
    BigInt(tx.nonce),
    BigInt(tx.maxPriorityFeePerGas),
    BigInt(tx.maxFeePerGas),
    BigInt(tx.gasLimit),
    toBuf,
    BigInt(tx.value || 0n),
    dataBuf,
    tx.accessList || [],
  ];
  const unsignedPayload = Buffer.concat([Buffer.from([0x02]), rlpEncode(unsignedFields)]);
  const msgHash = keccak256(unsignedPayload);
  const { r, s, yParity } = signSecp256k1(msgHash, privKeyHex);
  const signedFields = [...unsignedFields, BigInt(yParity), r, s];
  const rawTx = Buffer.concat([Buffer.from([0x02]), rlpEncode(signedFields)]);
  const txHash = '0x' + keccak256(rawTx).toString('hex');
  return {
    rawTxHex: '0x' + rawTx.toString('hex'),
    txHash,
    r: '0x' + r.toString(16).padStart(64, '0'),
    s: '0x' + s.toString(16).padStart(64, '0'),
    yParity,
  };
}

// ============================================================================
// 5. Solana Ed25519 Wallet Generation & Legacy Transaction Signing
// ============================================================================
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

export function generateSolanaWallet() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubDer = publicKey.export({ type: 'spki', format: 'der' });
  const privDer = privateKey.export({ type: 'pkcs8', format: 'der' });
  const pubRaw = pubDer.subarray(pubDer.length - 32);
  const privSeed = privDer.subarray(privDer.length - 32);
  const keypair64 = Buffer.concat([privSeed, pubRaw]);
  return {
    chain: 'solana',
    address: base58Encode(pubRaw),
    secretKeyHex: privSeed.toString('hex'),
    keypairBase58: base58Encode(keypair64),
  };
}

export function solanaPrivateKeyObject(secretKeyHex) {
  const seed = Buffer.from(secretKeyHex, 'hex');
  if (seed.length !== 32) throw new Error('Solana secret seed must be 32 bytes');
  return crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
}

function encodeShortVec(n) {
  const out = [];
  let rem = n;
  while (true) {
    let b = rem & 0x7f;
    rem >>= 7;
    if (rem === 0) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return Buffer.from(out);
}

/**
 * Build and sign a real Solana SystemProgram.transfer transaction (wire format, base64).
 */
export function buildSignedSolanaTransfer({ fromAddress, fromSecretKeyHex, toAddress, lamports, recentBlockhash }) {
  const fromPub = base58Decode(fromAddress);
  const toPub = base58Decode(toAddress);
  const sysProg = Buffer.alloc(32, 0); // 11111111111111111111111111111111
  const blockhashBytes = base58Decode(recentBlockhash);
  if (fromPub.length !== 32 || toPub.length !== 32 || blockhashBytes.length !== 32) {
    throw new Error('Invalid Solana 32-byte pubkey or blockhash');
  }

  const sameAccount = fromPub.equals(toPub);
  const accounts = sameAccount ? [fromPub, sysProg] : [fromPub, toPub, sysProg];
  const header = Buffer.from([1, 0, 1]); // 1 required sig, 0 ro signed, 1 ro unsigned (SystemProgram)

  // SystemProgram Transfer instruction: u32 LE index = 2, u64 LE lamports
  const ixData = Buffer.alloc(12);
  ixData.writeUInt32LE(2, 0);
  ixData.writeBigUInt64LE(BigInt(lamports), 4);

  const progIdx = sameAccount ? 1 : 2;
  const toIdx = sameAccount ? 0 : 1;
  const instruction = Buffer.concat([
    Buffer.from([progIdx]),
    encodeShortVec(2),
    Buffer.from([0, toIdx]),
    encodeShortVec(ixData.length),
    ixData,
  ]);

  const message = Buffer.concat([
    header,
    encodeShortVec(accounts.length),
    ...accounts,
    blockhashBytes,
    encodeShortVec(1),
    instruction,
  ]);

  const privObj = solanaPrivateKeyObject(fromSecretKeyHex);
  const signature = crypto.sign(null, message, privObj); // 64 bytes
  const txBytes = Buffer.concat([encodeShortVec(1), signature, message]);

  return {
    signature: base58Encode(signature),
    txBase64: txBytes.toString('base64'),
  };
}
