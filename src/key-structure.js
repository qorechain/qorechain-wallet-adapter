// The shape check the network applies to a post-quantum public key before it
// accepts it. An honest key generation never produces a key that fails it.
//
// ML-DSA-87 (pk = rho(32) || t1, t1 as 10-bit little-endian coefficients, 4 per
// 5 bytes, 8 polynomials of 256):
// - every polynomial needs at least 64 coefficients in [64, 959], and at least
//   64 in [64, 447] or [576, 959];
// - the structure probe signature (z = 0, h = 0) must not verify for the probe
//   message.
import { mldsa, shake256 } from '@qorechain/pqc';

const POLY = 256;
const POLY_BYTES = 320;
const MIN = 64;
const PROBE_MESSAGE = new TextEncoder().encode('qorechain pqc key structure probe v2');

function t1Coeffs(t1, p) {
  const out = new Uint16Array(POLY);
  const b = t1.subarray(p * POLY_BYTES, (p + 1) * POLY_BYTES);
  for (let i = 0; i < POLY / 4; i++) {
    const o = i * 5;
    out[4 * i] = b[o] | ((b[o + 1] & 0x03) << 8);
    out[4 * i + 1] = (b[o + 1] >> 2) | ((b[o + 2] & 0x0f) << 6);
    out[4 * i + 2] = (b[o + 2] >> 4) | ((b[o + 3] & 0x3f) << 4);
    out[4 * i + 3] = (b[o + 3] >> 6) | (b[o + 4] << 2);
  }
  return out;
}

function bandWeak(t1, k) {
  for (let p = 0; p < k; p++) {
    let middle = 0;
    let band = 0;
    for (const c of t1Coeffs(t1, p)) {
      if (c >= 64 && c <= 959) middle++;
      if ((c >= 64 && c <= 447) || (c >= 576 && c <= 959)) band++;
    }
    if (middle < MIN || band < MIN) return true;
  }
  return false;
}

/** The 4627-byte structure probe signature (z = 0, h = 0) of `message` for `publicKey`. */
export function structureProbeSignatureMlDsa87(publicKey, message) {
  const tr = shake256(publicKey, 64);
  const pre = new Uint8Array(64 + 2 + message.length);
  pre.set(tr, 0);
  pre.set(message, 66);
  const mu = shake256(pre, 64);
  const w = new Uint8Array(64 + 1024);
  w.set(mu, 0);
  const sig = new Uint8Array(4627);
  sig.set(shake256(w, 64), 0);
  for (let o = 64; o < 64 + 7 * 640; o += 5) sig.set([0x00, 0x00, 0x08, 0x00, 0x80], o);
  return sig;
}

/**
 * True when a 2592-byte ML-DSA-87 public key fails the network's shape rule.
 * Keys of another length are not judged here (false).
 */
export function isWeakMlDsa87PublicKey(publicKey) {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 2592) return false;
  if (bandWeak(publicKey.subarray(32), 8)) return true;
  return mldsa.verify(publicKey, PROBE_MESSAGE, structureProbeSignatureMlDsa87(publicKey, PROBE_MESSAGE));
}

export const WEAK_KEY_MESSAGE =
  "the key's public vector is not the shape an honest key generation produces";
