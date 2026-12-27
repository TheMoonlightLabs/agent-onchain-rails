import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import { promisify } from 'node:util';

import { keccak256, signSecp256k1 } from './crypto.mjs';

const execFileAsync = promisify(execFile);

export async function fetchJsonUrl(url, timeoutMs = 12000) {
  let text;
  if ((process.env.HTTPS_PROXY || process.env.https_proxy) && process.env.NODE_USE_ENV_PROXY !== '1') {
    const { stdout } = await execFileAsync(
      'curl',
      ['-sS', '--max-time', String(Math.ceil(timeoutMs / 1000)), url],
      { maxBuffer: 2 * 1024 * 1024 }
    );
    text = stdout;
  } else {
    const res = await fetch(url);
    text = await res.text();
  }
  return JSON.parse(text);
}

export async function discoverX402(gatewayUrl) {
  const base = gatewayUrl.replace(/\/+$/, '');
  const manifestUrl = base.endsWith('/.well-known/x402') ? base : `${base}/.well-known/x402`;
  const manifest = await fetchJsonUrl(manifestUrl);
  if (!manifest || !Array.isArray(manifest.endpoints)) {
    throw new Error(`Invalid /.well-known/x402 manifest at ${manifestUrl}`);
  }
  return { manifestUrl, manifest };
}

export function buildX402PaymentHeader({ wallet, manifest, route, nowSec = Math.floor(Date.now() / 1000) }) {
  if (!wallet || wallet.chain !== 'evm' || !wallet.privateKeyHex) {
    throw new Error('x402 payment signing requires an EVM wallet');
  }
  const ep = manifest.endpoints.find((e) => e.route === route);
  if (!ep) {
    throw new Error(`Route '${route}' not found in x402 manifest (${manifest.endpoints.map((e) => e.route).join(', ')})`);
  }
  const nonce = '0x' + crypto.randomBytes(32).toString('hex');
  const authorization = {
    from: wallet.address,
    to: manifest.payTo,
    value: String(ep.maxAmountRequired),
    validAfter: String(nowSec - 60),
    validBefore: String(nowSec + 300),
    nonce,
  };
  const preimage = JSON.stringify({
    x402Version: manifest.x402Version || 1,
    network: manifest.network,
    asset: manifest.asset,
    route: ep.route,
    authorization,
  });
  const msgHash = keccak256(preimage);
  const { r, s, yParity } = signSecp256k1(msgHash, wallet.privateKeyHex);
  const v = 27 + yParity;
  const signature =
    '0x' +
    r.toString(16).padStart(64, '0') +
    s.toString(16).padStart(64, '0') +
    v.toString(16).padStart(2, '0');

  const payload = {
    x402Version: manifest.x402Version || 1,
    scheme: 'exact',
    network: manifest.network,
    asset: manifest.asset,
    payload: { signature, authorization },
  };
  const headerValue = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
  return { endpoint: ep, payload, headerName: 'X-PAYMENT', headerValue };
}
