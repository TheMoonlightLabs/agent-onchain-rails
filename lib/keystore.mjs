import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_WALLET_DIR = process.env.AGENT_WALLET_DIR || '/workspace/.wallets';

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {}
}

function validateLabel(label) {
  if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(label)) {
    throw new Error('Wallet label must match /^[a-z0-9][a-z0-9_-]{0,31}$/');
  }
}

function encryptPayload(obj, passphrase) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(passphrase, salt, 32);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(obj), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    encrypted: true,
    kdf: 'scrypt',
    cipher: 'aes-256-gcm',
    salt: salt.toString('hex'),
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    ciphertext: ciphertext.toString('hex'),
  };
}

function decryptPayload(record, passphrase) {
  if (!passphrase) throw new Error('Passphrase required to unlock encrypted wallet');
  const salt = Buffer.from(record.salt, 'hex');
  const iv = Buffer.from(record.iv, 'hex');
  const tag = Buffer.from(record.tag, 'hex');
  const key = crypto.scryptSync(passphrase, salt, 32);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(record.ciphertext, 'hex')),
    decipher.final(),
  ]);
  return JSON.parse(plaintext.toString('utf8'));
}

export function saveWallet(label, walletObj, { dir = DEFAULT_WALLET_DIR, passphrase = null } = {}) {
  validateLabel(label);
  ensureDir(dir);
  const filePath = path.join(dir, `${label}.json`);
  const envelope = {
    version: 1,
    label,
    chain: walletObj.chain,
    address: walletObj.address,
    createdAt: new Date().toISOString(),
    secret: passphrase
      ? encryptPayload(walletObj, passphrase)
      : { encrypted: false, data: walletObj },
  };
  fs.writeFileSync(filePath, JSON.stringify(envelope, null, 2) + '\n', { mode: 0o600 });
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {}
  return {
    label,
    chain: walletObj.chain,
    address: walletObj.address,
    encrypted: Boolean(passphrase),
    path: filePath,
  };
}

export function loadWallet(label, { dir = DEFAULT_WALLET_DIR, passphrase = null } = {}) {
  validateLabel(label);
  const filePath = path.join(dir, `${label}.json`);
  if (!fs.existsSync(filePath)) throw new Error(`Wallet '${label}' not found in ${dir}`);
  const envelope = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  const secretData = envelope.secret?.encrypted
    ? decryptPayload(envelope.secret, passphrase)
    : envelope.secret?.data;
  return {
    label: envelope.label,
    chain: envelope.chain,
    address: envelope.address,
    createdAt: envelope.createdAt,
    encrypted: Boolean(envelope.secret?.encrypted),
    ...secretData,
  };
}

export function listWallets({ dir = DEFAULT_WALLET_DIR } = {}) {
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith('.json'))
    .map((f) => {
      try {
        const env = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
        return {
          label: env.label,
          chain: env.chain,
          address: env.address,
          encrypted: Boolean(env.secret?.encrypted),
          createdAt: env.createdAt,
        };
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}
