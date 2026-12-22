// @qorechain/wallet-adapter: registering an account's ML-DSA-87 key.
//
// MsgRegisterPQCKeyV2 carries a proof of possession (field 6): the key being
// registered signs
//
//   "qorechain-pqc-pop-v1|<chain id>|<algorithm id>|<qor1 account>|<lower-case hex public key>"
//
// with deterministic ML-DSA-87 and an empty context. The proof names the chain
// and the account, so it is valid for nothing else.
//
// Networks from v3.2.3 verify the proof when it is present. A network with the
// protocol feature "pqc-possession-required" refuses a registration without it,
// and refuses the older MsgRegisterPQCKey, which has no field for it. The builder
// below therefore always attaches it; both public networks accept it.

import { mldsa } from '@qorechain/pqc';
import { ALGORITHM_ML_DSA_87 } from './framing.js';
import { canonicalAccount } from './authenticator.js';
import { isWeakMlDsa87PublicKey, WEAK_KEY_MESSAGE } from './key-structure.js';
import {
  toExactBytes, SECP256K1_COMPRESSED_PUBKEY_LENGTH,
  ML_DSA_87_PUBLIC_KEY_LENGTH, ML_DSA_87_SIGNATURE_LENGTH,
} from './bytes.js';

export const MSG_REGISTER_PQC_KEY_V2_TYPE_URL = '/qorechain.pqc.v1.MsgRegisterPQCKeyV2';
export const PQC_PROOF_OF_POSSESSION_DOMAIN = 'qorechain-pqc-pop-v1';

const utf8 = (s) => new TextEncoder().encode(s);
const hexLower = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

function requireChainId(chainId) {
  if (typeof chainId !== 'string' || chainId === '') {
    throw new Error('chainId is required: the proof of possession is bound to the network');
  }
}

/** The bytes the key being registered signs. */
export function pqcProofOfPossessionSignBytes({ chainId, account, publicKey, algorithmId = ALGORITHM_ML_DSA_87 }) {
  requireChainId(chainId);
  const pub = toExactBytes(publicKey, ML_DSA_87_PUBLIC_KEY_LENGTH, 'publicKey');
  return utf8(`${PQC_PROOF_OF_POSSESSION_DOMAIN}|${chainId}|${algorithmId}|${canonicalAccount(account)}|${hexLower(pub)}`);
}

/** Sign the proof with the keypair being registered. Returns the 4627-byte signature. */
export function signPqcProofOfPossession({ chainId, account, pqc }) {
  if (!pqc?.secretKey) throw new Error('signPqcProofOfPossession: pqc.secretKey is required');
  return mldsa.sign(pqc.secretKey, pqcProofOfPossessionSignBytes({ chainId, account, publicKey: pqc.publicKey }));
}

function varint(n) {
  const b = [];
  while (n > 0x7f) { b.push((n & 0x7f) | 0x80); n >>>= 7; }
  b.push(n);
  return b;
}

function encodeFields(fields) {
  const parts = [];
  for (const [no, v] of fields) {
    if (typeof v === 'number') {
      parts.push(Uint8Array.from([no << 3, ...varint(v)]));
    } else if (v && v.length) {
      parts.push(Uint8Array.from([(no << 3) | 2, ...varint(v.length)]), v);
    }
  }
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

/**
 * The MsgRegisterPQCKeyV2 that registers `pqc` on `sender`, with its proof of
 * possession. `value` is the encoded message, ready for signClassicalEth or for
 * any classical SIGN_MODE_DIRECT signer: the first registration of an account
 * is the one message that needs no post-quantum signature.
 *
 * Pass `pqc` (a keypair) and the proof is signed here. If the secret key lives
 * elsewhere, pass `pqc: { publicKey }` and `proofOfPossession`, that key's
 * signature over pqcProofOfPossessionSignBytes; it is verified before use.
 *
 * `ecdsaPubkey` is optional: the account's own 33-byte compressed key.
 *
 * Allow at least 600,000 gas, and send it in a transaction of its own.
 */
export function registerPqcKeyMsg({ chainId, sender, pqc, ecdsaPubkey, keyType = 'hybrid', proofOfPossession }) {
  requireChainId(chainId);
  if (keyType === 'classical_only') {
    throw new Error('keyType "classical_only" registers no post-quantum key; the account could not sign afterwards');
  }
  const account = canonicalAccount(sender);
  const publicKey = toExactBytes(pqc?.publicKey, ML_DSA_87_PUBLIC_KEY_LENGTH, 'pqc.publicKey');
  if (publicKey.subarray(32).every((b) => b === 0)) {
    throw new Error('pqc.publicKey is degenerate: anyone could forge its signatures');
  }
  if (isWeakMlDsa87PublicKey(publicKey)) throw new Error(`pqc.publicKey: ${WEAK_KEY_MESSAGE}`);
  if (proofOfPossession === undefined && !pqc.secretKey) {
    throw new Error('registerPqcKeyMsg: pass pqc.secretKey, or proofOfPossession signed by the key being registered');
  }
  const proof = proofOfPossession === undefined
    ? signPqcProofOfPossession({ chainId, account, pqc })
    : toExactBytes(proofOfPossession, ML_DSA_87_SIGNATURE_LENGTH, 'proofOfPossession');
  if (!mldsa.verify(publicKey, pqcProofOfPossessionSignBytes({ chainId, account, publicKey }), proof)) {
    throw new Error('the proof of possession does not verify for this chain, account and key');
  }
  return {
    typeUrl: MSG_REGISTER_PQC_KEY_V2_TYPE_URL,
    value: encodeFields([
      [1, utf8(account)],
      [2, publicKey],
      [3, ALGORITHM_ML_DSA_87],
      [4, ecdsaPubkey === undefined ? undefined : toExactBytes(ecdsaPubkey, SECP256K1_COMPRESSED_PUBKEY_LENGTH, 'ecdsaPubkey')],
      [5, utf8(keyType)],
      [6, proof],
    ]),
  };
}
