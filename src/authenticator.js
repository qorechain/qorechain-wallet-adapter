// @qorechain/wallet-adapter — v3.1.85 authenticator lanes (EVM + Native/Cosmos)
// and same-algorithm PQC key rotation.
//
// v3.1.84 introduced the SVM authenticator lane (see phantom.js). v3.1.85 adds
// two more lanes so a linked external key (Phantom ed25519 / a secp256k1 key)
// can spend from the ONE unified PQC-required account under least-privilege,
// spend-limited, revocable terms — via a relayer, WITHOUT the external key ever
// producing an ML-DSA co-signature:
//
//   • EVM lane    — MsgExecuteEVM:    EVM call/transfer from the account's 0x addr.
//   • Native lane — MsgExecuteCosmos: bank send from the account (Cosmos).
//
// The relayer submits + pays fees (its own hybrid-PQC signature satisfies the
// ante on the envelope); the authenticator's signature over the domain-separated,
// replay-bound sign-bytes IS the authorization. The digests below are rebuilt
// BYTE-FOR-BYTE from the chain (x/abstractaccount/types/{evm,cosmos}_sign.go) — a
// mismatch is rejected on-chain (codespace abstractaccount, code 11 replay / 10
// permission / 5 spending-limit / 6 session-expired).
//
// What the linked key signs depends on the network (resolveAuthorizationForm):
//   • 'digest': the 32-byte digest itself.
//   • 'readable': a text that names the action, the chain, the account and the
//     details, and ends with the digest (authorizationText). A network asks it of
//     a 20-byte address key (MetaMask) once `aa-eth-sign-typed` is enabled, and of
//     an ed25519 key (Phantom) once `aa-ed25519-sign-readable` is enabled. It then
//     refuses the bare digest.
// A 33-byte secp256k1 key always signs the digest (cosmos secp256k1, sha256).

import { isWeakMlDsa87PublicKey, WEAK_KEY_MESSAGE } from './key-structure.js';
import { lookupProtocolFeature } from './signbytes.js';
import {
  toExactBytes, ML_DSA_87_PUBLIC_KEY_LENGTH, ML_DSA_87_SIGNATURE_LENGTH,
} from './bytes.js';
import { mldsa, shake256 } from '@qorechain/pqc';
import { EnglishMnemonic, Keccak256 } from '@cosmjs/crypto';
import { fromBech32 } from '@cosmjs/encoding';
import { qoreAddresses } from './wallet.js';
import { requirePossessionProof } from './authenticator-link.js';

// ---- byte helpers (match the chain's binary.BigEndian + length-prefix framing) ----

const enc = new TextEncoder();

function be64(n) {
  const b = new Uint8Array(8);
  let v = BigInt(n);
  for (let i = 7; i >= 0; i--) { b[i] = Number(v & 0xffn); v >>= 8n; }
  return b;
}

function concat(parts) {
  let len = 0; for (const p of parts) len += p.length;
  const out = new Uint8Array(len); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

// length-prefixed field: BE64(len) ‖ bytes
function lp(bytes) { return concat([be64(bytes.length), bytes]); }

function toBytes(x) {
  if (x instanceof Uint8Array) return x;
  if (typeof x === 'string') return enc.encode(x);
  return new Uint8Array(x);
}

async function sha256(bytes) {
  if (typeof globalThis.crypto?.subtle?.digest === 'function') {
    return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));
  }
  const { createHash } = await import('crypto');
  return new Uint8Array(createHash('sha256').update(bytes).digest());
}

function toHexLower(bytes) {
  let s = ''; for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

// ---- sign-bytes (the digest an authenticator signs) ----

/**
 * evmAuthSignBytes rebuilds the 32-byte digest the chain re-derives for a
 * MsgExecuteEVM (types.EVMAuthSignBytes):
 *   sha256( "qorechain-evm-auth-v1"
 *           ‖ LP(chainId) ‖ LP(account) ‖ LP(pubkey)
 *           ‖ LP(to) ‖ LP(value) ‖ LP(data) ‖ BE64(nonce) )
 * `to` is the 0x-hex recipient string, `value` is the decimal wei (aqor) string,
 * `data` is the raw calldata (Uint8Array). `pubkey` is the authenticator's raw
 * public key (32 bytes for ed25519). Returns Uint8Array(32) — what the wallet signs.
 *
 * NONCE: the linked key's authenticator sequence — a counter the chain keeps for
 * each (account, pubkey), starting at 0 and incremented by each successful
 * MsgExecuteEVM. It is NOT the account's EVM nonce (the chain has checked the
 * per-key counter since v3.2.0). There is no query for it yet, so track it per
 * linked key; a mismatch is refused with abstractaccount code 11.
 *
 * From chain v3.2.3 the chain verifies evmAuthSignBytesV2 instead.
 */
export async function evmAuthSignBytes({ chainId, account, pubkey, to = '', value = '0', data = new Uint8Array(0), nonce }) {
  const body = concat([
    enc.encode('qorechain-evm-auth-v1'),
    lp(toBytes(chainId)), lp(toBytes(account)), lp(toBytes(pubkey)),
    lp(toBytes(to)), lp(toBytes(value)), lp(toBytes(data)),
    be64(nonce),
  ]);
  return sha256(body);
}

/**
 * evmAuthSignBytesV2 is the v2 digest of a MsgExecuteEVM (chain v3.2.3,
 * abstractaccount-hardening):
 *   sha256( "qorechain-evm-auth-v2"
 *           ‖ LP(chainId) ‖ LP(account) ‖ LP(pubkey)
 *           ‖ LP(to) ‖ LP(value) ‖ LP(data) ‖ BE64(nonce) ‖ BE64(gasLimit) )
 * v1 left the gas limit to whoever relayed the message. The chain verifies
 * exactly one form per block: v1 below the v3.2.3 upgrade, v2 from it — pick with
 * resolveEvmAuthDigestVersion. gasLimit must be non-zero.
 */
export async function evmAuthSignBytesV2({ chainId, account, pubkey, to = '', value = '0', data = new Uint8Array(0), nonce, gasLimit }) {
  if (gasLimit === undefined || BigInt(gasLimit) <= 0n) {
    throw new Error('gasLimit must be set (non-zero): the v2 digest binds it and the chain refuses 0');
  }
  const body = concat([
    enc.encode('qorechain-evm-auth-v2'),
    lp(toBytes(chainId)), lp(toBytes(account)), lp(toBytes(pubkey)),
    lp(toBytes(to)), lp(toBytes(value)), lp(toBytes(data)),
    be64(nonce), be64(gasLimit),
  ]);
  return sha256(body);
}

/** The protocol feature switch under which the chain verifies the v2 MsgExecuteEVM digest. */
export const AA_HARDENING_FEATURE = 'abstractaccount-hardening';

/**
 * resolveEvmAuthDigestVersion returns the MsgExecuteEVM digest the network
 * verifies now. It reads the `abstractaccount-hardening` protocol feature
 * switch first ('v2' on, 'v1' listed and off) and asks whether the v3.2.3
 * upgrade is applied only when the node has no answer for the switch (HTTP
 * 404/501, an empty list, not listed). Throws when the node cannot be asked:
 * never guess, the other form is refused.
 */
export async function resolveEvmAuthDigestVersion({ rest, fetch: fetchImpl = globalThis.fetch }) {
  const state = await lookupProtocolFeature({ rest, name: AA_HARDENING_FEATURE, fetch: fetchImpl });
  if (state !== 'not-served') return state === 'enabled' ? 'v2' : 'v1';
  const url = `${String(rest).replace(/\/+$/, '')}/cosmos/upgrade/v1beta1/applied_plan/v3.2.3`;
  const res = await fetchImpl(url);
  if (!res.ok) throw new Error(`applied_plan query failed: HTTP ${res.status} from ${url}`);
  const body = await res.json();
  // Mainnet answers {"height":"0"} for a plan it has not applied: parse the number.
  const height = BigInt(body?.height || 0);
  return height > 0n ? 'v2' : 'v1';
}

async function evmDigest({ digestVersion = 'v1', ...input }) {
  if (digestVersion === 'v2') return evmAuthSignBytesV2(input);
  if (digestVersion !== 'v1') throw new Error(`digestVersion must be 'v1' or 'v2', got ${JSON.stringify(digestVersion)}`);
  return evmAuthSignBytes(input);
}

/**
 * cosmosAuthSignBytes rebuilds the 32-byte digest the chain re-derives for a
 * MsgExecuteCosmos (types.CosmosAuthSignBytes):
 *   sha256( "qorechain-cosmos-auth-v1"
 *           ‖ LP(chainId) ‖ LP(account) ‖ LP(pubkey)
 *           ‖ LP(to) ‖ LP(amount) ‖ BE64(nonce) )
 * `to` is the bech32 recipient, `amount` is the CANONICAL sdk.Coins string
 * (sorted, e.g. "100uqor"). Returns Uint8Array(32).
 *
 * NONCE: the per-authenticator sequence for (account, pubkey) — a store counter
 * distinct from the account's own sequence, incremented on each successful
 * Native-lane spend. (Query it from the chain / track it client-side.)
 */
export async function cosmosAuthSignBytes({ chainId, account, pubkey, to, amount, nonce }) {
  const body = concat([
    enc.encode('qorechain-cosmos-auth-v1'),
    lp(toBytes(chainId)), lp(toBytes(account)), lp(toBytes(pubkey)),
    lp(toBytes(to)), lp(toBytes(amount)),
    be64(nonce),
  ]);
  return sha256(body);
}

/**
 * rotationSignBytes returns the domain-separated STRING both the old and the new
 * key sign for a MsgRotatePQCKey (types.RotationSignBytes):
 *   "qorechain-pqc-rotate-v1|<chainId>|<algorithmId>|<account>|<oldHex>|<newHex>"
 * oldHex/newHex are lowercase hex of the public keys. Sign `utf8(this string)`.
 */
export function rotationSignBytes(chainId, algorithmId, account, oldPub, newPub) {
  return `qorechain-pqc-rotate-v1|${chainId}|${algorithmId}|${account}|${toHexLower(oldPub)}|${toHexLower(newPub)}`;
}

// ---- message composers (shapes for cosmjs registry / *.fromPartial) ----

/** parse a single-coin amount string like "100uqor" → [{denom,amount}]. */
function parseCoins(amount) {
  const m = /^([0-9]+)([a-zA-Z][a-zA-Z0-9/:._-]*)$/.exec(String(amount).trim());
  if (!m) throw new Error(`invalid amount "${amount}" (expected e.g. "100uqor")`);
  return [{ denom: m[2], amount: m[1] }];
}

/** MsgExecuteEVM — the relayer broadcasts this (it is the message `relayer`/fee payer). */
export function executeEvmMsg({ relayer, account, scheme, pubkey, signature, to = '', value = '0', data = new Uint8Array(0), gasLimit, nonce }) {
  return {
    typeUrl: '/qorechain.abstractaccount.v1.MsgExecuteEVM',
    value: {
      relayer, account, scheme,
      pubkey: toBytes(pubkey), signature: toBytes(signature),
      to, value, data: toBytes(data),
      gasLimit: BigInt(gasLimit), nonce: BigInt(nonce),
    },
  };
}

/** MsgExecuteCosmos — the relayer broadcasts this. `amount` is "100uqor"-style. */
export function executeCosmosMsg({ relayer, account, scheme, pubkey, signature, to, amount, nonce }) {
  return {
    typeUrl: '/qorechain.abstractaccount.v1.MsgExecuteCosmos',
    value: {
      relayer, account, scheme,
      pubkey: toBytes(pubkey), signature: toBytes(signature),
      to, amount: parseCoins(amount), nonce: BigInt(nonce),
    },
  };
}

/** MsgRevokeAuthenticator — owner-signed; instantly disables a linked key. */
export function revokeAuthenticatorMsg({ owner, account = owner, scheme, pubkey }) {
  return {
    typeUrl: '/qorechain.abstractaccount.v1.MsgRevokeAuthenticator',
    value: { owner, accountAddress: account, scheme, pubkey: toBytes(pubkey) },
  };
}

/** MsgRotatePQCKey — sender-signed (hybrid, with the OLD key); dual-signed payload. */
export function rotatePqcKeyMsg({ sender, oldPublicKey, newPublicKey, oldSignature, newSignature }) {
  const msg = {
    typeUrl: '/qorechain.pqc.v1.MsgRotatePQCKey',
    value: {
      sender,
      // Strict: a hex string here used to be UTF-8-encoded by toBytes, sending the
      // hex characters as ASCII — the same silent class of bug.
      oldPublicKey: toExactBytes(oldPublicKey, ML_DSA_87_PUBLIC_KEY_LENGTH, 'oldPublicKey'),
      newPublicKey: toExactBytes(newPublicKey, ML_DSA_87_PUBLIC_KEY_LENGTH, 'newPublicKey'),
      oldSignature: toExactBytes(oldSignature, ML_DSA_87_SIGNATURE_LENGTH, 'oldSignature'),
      newSignature: toExactBytes(newSignature, ML_DSA_87_SIGNATURE_LENGTH, 'newSignature'),
    },
  };
  if (isWeakMlDsa87PublicKey(msg.value.newPublicKey)) throw new Error(`newPublicKey: ${WEAK_KEY_MESSAGE}`);
  return msg;
}

// ---- readable authorization ----

/** The first line of every readable authorization. */
export const AUTHORIZATION_TEXT_HEADER = 'QoreChain authorization v1';
/** The switch under which a 20-byte address key signs the readable authorization. */
export const AA_ETH_SIGN_READABLE_FEATURE = 'aa-eth-sign-typed';
/** The switch under which an ed25519 key signs the readable authorization. */
export const AA_ED25519_SIGN_READABLE_FEATURE = 'aa-ed25519-sign-readable';

/** Wei as "<QOR> QOR (<wei> wei)", e.g. "1.5 QOR (1500000000000000000 wei)". */
export function formatWeiAsQor(value) {
  const wei = BigInt(value === '' || value === undefined || value === null ? 0 : value);
  if (wei < 0n) throw new Error('value must not be negative');
  const one = 10n ** 18n;
  const frac = (wei % one).toString().padStart(18, '0').replace(/0+$/, '');
  return `${wei / one}${frac ? `.${frac}` : ''} QOR (${wei} wei)`;
}

/** The action and detail lines shown for a MsgExecuteCosmos. `amount` is the canonical coins string. */
export function cosmosAuthorizationView({ to, amount, nonce }) {
  return { action: 'send', details: [['to', to], ['amount', amount], ['nonce', BigInt(nonce).toString()]] };
}

/** The action and detail lines shown for a MsgExecuteEVM. `to` is the message's string, '' for a deploy. */
export function evmAuthorizationView({ to = '', value = '0', data = new Uint8Array(0), gasLimit, nonce }) {
  const bytes = toBytes(data);
  return {
    action: to === '' ? 'evm deploy' : 'evm call',
    details: [
      ['to', to === '' ? 'none (contract creation)' : to],
      ['value', formatWeiAsQor(value)],
      ['data', bytes.length === 0 ? 'none' : `${bytes.length} bytes, starts 0x${toHexLower(bytes.slice(0, 4))}`],
      ['gas limit', BigInt(gasLimit).toString()],
      ['nonce', BigInt(nonce).toString()],
    ],
  };
}

/**
 * The readable authorization, byte for byte as the chain rebuilds it: lines
 * joined by one "\n", no trailing newline, the 32-byte digest last. `account` is
 * the account the key is linked to.
 */
export function authorizationText({ view, chainId, account, digest }) {
  if (!(digest instanceof Uint8Array) || digest.length !== 32) throw new Error('digest must be 32 bytes');
  return [
    AUTHORIZATION_TEXT_HEADER,
    `action: ${view.action}`,
    `chain: ${chainId}`,
    `account: ${account}`,
    ...view.details.map(([name, value]) => `${name}: ${value}`),
    `digest: 0x${toHexLower(digest)}`,
  ].join('\n');
}

/** The detail lines joined by "\n" (the EIP-712 `details` field); '' when there are none. */
export function authorizationDetailsText(view) {
  return view.details.map(([name, value]) => `${name}: ${value}`).join('\n');
}

// ---- EIP-712 form of the readable authorization ----
//
// A 20-byte address key (MetaMask) may sign the same fields as EIP-712 typed
// data with eth_signTypedData_v4 instead of the personal_sign text:
//
//   domain:  EIP712Domain(string name,string version), name "QoreChain", version "1"
//            (no chainId: the chain id is a field of the message, so the
//            wallet signs it whatever EVM network it is on)
//   primary: QoreChainAuthorization(string action,string chain,string account,string details,bytes32 digest)
//
// The network accepts it under the same switch as the readable text
// (aa-eth-sign-typed).

export const AUTHORIZATION_TYPED_DOMAIN_NAME = 'QoreChain';
export const AUTHORIZATION_TYPED_DOMAIN_VERSION = '1';
export const AUTHORIZATION_TYPED_PRIMARY_TYPE = 'QoreChainAuthorization';
const AUTHORIZATION_TYPED_DOMAIN_TYPE = 'EIP712Domain(string name,string version)';
const AUTHORIZATION_TYPED_STRUCT_TYPE =
  'QoreChainAuthorization(string action,string chain,string account,string details,bytes32 digest)';

function requireDigest32(digest) {
  if (!(digest instanceof Uint8Array) || digest.length !== 32) throw new Error('digest must be 32 bytes');
}

/**
 * The eth_signTypedData_v4 payload for the readable authorization: pass
 * JSON.stringify(result) as the second parameter. `account` is the account the
 * key is linked to; `digest` the 32-byte authorization digest.
 */
export function authorizationTypedData({ view, chainId, account, digest }) {
  requireDigest32(digest);
  return {
    types: {
      EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }],
      [AUTHORIZATION_TYPED_PRIMARY_TYPE]: [
        { name: 'action', type: 'string' },
        { name: 'chain', type: 'string' },
        { name: 'account', type: 'string' },
        { name: 'details', type: 'string' },
        { name: 'digest', type: 'bytes32' },
      ],
    },
    primaryType: AUTHORIZATION_TYPED_PRIMARY_TYPE,
    domain: { name: AUTHORIZATION_TYPED_DOMAIN_NAME, version: AUTHORIZATION_TYPED_DOMAIN_VERSION },
    message: {
      action: view.action,
      chain: chainId,
      account,
      details: authorizationDetailsText(view),
      digest: `0x${toHexLower(digest)}`,
    },
  };
}

/**
 * The 32-byte EIP-712 hash keccak256(0x19 0x01 ‖ domainSeparator ‖
 * hashStruct(message)) that eth_signTypedData_v4 signs for
 * authorizationTypedData, as the chain computes it.
 */
export function authorizationTypedDataHash({ view, chainId, account, digest }) {
  requireDigest32(digest);
  const keccak = (...parts) => {
    const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) { all.set(p, o); o += p.length; }
    return new Keccak256(all).digest();
  };
  const kstr = (str) => keccak(enc.encode(str));
  const domain = keccak(kstr(AUTHORIZATION_TYPED_DOMAIN_TYPE), kstr(AUTHORIZATION_TYPED_DOMAIN_NAME), kstr(AUTHORIZATION_TYPED_DOMAIN_VERSION));
  const struct = keccak(
    kstr(AUTHORIZATION_TYPED_STRUCT_TYPE),
    kstr(view.action), kstr(chainId), kstr(account), kstr(authorizationDetailsText(view)),
    digest,
  );
  return keccak(new Uint8Array([0x19, 0x01]), domain, struct);
}

/**
 * resolveAuthorizationForm returns what the network asks a linked key to sign:
 * 'readable' when its switch is enabled, 'digest' when it is off or the network
 * does not list it. `scheme` and `pubkey` are the linked key's. Throws when the
 * node cannot be asked: never guess, the other form is refused.
 */
export async function resolveAuthorizationForm({ rest, scheme, pubkey, fetch: fetchImpl = globalThis.fetch }) {
  let name;
  if (scheme === 'ed25519') name = AA_ED25519_SIGN_READABLE_FEATURE;
  else if (scheme === 'secp256k1' && pubkey?.length === 20) name = AA_ETH_SIGN_READABLE_FEATURE;
  else if (scheme === 'secp256k1' && pubkey?.length === 33) return 'digest';
  else throw new Error(`unknown linked key: scheme ${JSON.stringify(scheme)}, ${pubkey?.length} bytes`);
  return (await lookupProtocolFeature({ rest, name, fetch: fetchImpl })) === 'enabled' ? 'readable' : 'digest';
}

// The form the linked key signs: the one asked for, else the network's.
async function pickAuthorizationForm({ form, rest, fetchImpl, fallback, scheme, pubkey }) {
  let f = form;
  if (f === undefined) {
    if (rest) f = await resolveAuthorizationForm({ rest, scheme, pubkey, fetch: fetchImpl });
    else if (fallback) f = fallback;
    else throw new Error("pass `rest` (the network's REST URL) or authorizationForm 'readable' | 'digest': networks differ in what a linked key must sign");
  }
  if (f !== 'digest' && f !== 'readable') throw new Error(`authorizationForm must be 'readable' or 'digest', got ${JSON.stringify(f)}`);
  return f;
}

// The bytes the linked key signs, in the form asked for or the network's.
async function authorizationBytes({ fn, allowBlindSigning, form, rest, fetchImpl, fallback, scheme, pubkey, view, chainId, account, digest }) {
  const f = await pickAuthorizationForm({ form, rest, fetchImpl, fallback, scheme, pubkey });
  if (f === 'digest') {
    requireBlindSigningOptIn(fn, allowBlindSigning);
    return digest;
  }
  return enc.encode(authorizationText({ view, chainId, account, digest }));
}

// An explicit digestVersion wins; with `rest` the network decides; else v1.
async function pickDigestVersion({ digestVersion, rest, fetchImpl }) {
  if (digestVersion !== undefined) return digestVersion;
  return rest ? resolveEvmAuthDigestVersion({ rest, fetch: fetchImpl }) : 'v1';
}

// The coins string as the chain prints it ("0100uqor" -> "100uqor").
function canonicalAmount(amount) {
  const [c] = parseCoins(amount);
  return `${BigInt(c.amount)}${c.denom}`;
}

// ---- blind signing: an explicit opt-in ----
//
// When the network verifies the bare 32-byte digest, the wallet (Phantom
// signMessage, MetaMask personal_sign) can show only hex: the user cannot read
// the recipient, the amount or the calldata. The four builders below then sign
// only when the caller sets `allowBlindSigning: true`, which says that the
// caller has shown the user the decoded action itself (to, value, data or
// amount, nonce). The readable authorization needs no opt-in: the wallet shows
// the action as text.

function requireBlindSigningOptIn(fn, allowBlindSigning) {
  if (allowBlindSigning === undefined || allowBlindSigning === false) {
    throw new Error(
      `${fn}: the wallet would sign a 32-byte digest it cannot show the user; ` +
        'show the decoded action yourself and pass allowBlindSigning: true to proceed',
    );
  }
  if (allowBlindSigning !== true) throw new Error(`${fn}: allowBlindSigning must be a boolean`);
}

// ---- Phantom (ed25519) envelope builders for the EVM + Native lanes ----

function walletPubkey(wallet) {
  return wallet.publicKey?.toBytes ? wallet.publicKey.toBytes() : new Uint8Array(wallet.publicKey);
}

/**
 * buildPhantomExecuteEvm signs the EVM auth digest with a Phantom-style ed25519
 * wallet and returns a MsgExecuteEVM ready for the relayer to broadcast. The
 * relayer address is the fee payer (a DIFFERENT account than `account`).
 */
export async function buildPhantomExecuteEvm({ wallet, relayer, chainId, account, to = '', value = '0', data = new Uint8Array(0), gasLimit = 100000, nonce, digestVersion, authorizationForm, rest, allowBlindSigning, fetch: fetchImpl = globalThis.fetch }) {
  const pubkey = walletPubkey(wallet);
  const version = await pickDigestVersion({ digestVersion, rest, fetchImpl });
  const digest = await evmDigest({ digestVersion: version, chainId, account, pubkey, to, value, data, nonce, gasLimit });
  const bytes = await authorizationBytes({
    fn: 'buildPhantomExecuteEvm', allowBlindSigning, form: authorizationForm, rest, fetchImpl, fallback: 'digest', scheme: 'ed25519', pubkey, chainId, account, digest,
    view: evmAuthorizationView({ to, value, data, gasLimit, nonce }),
  });
  const { signature } = await wallet.signMessage(bytes);
  return executeEvmMsg({ relayer, account, scheme: 'ed25519', pubkey, signature, to, value, data, gasLimit, nonce });
}

/**
 * buildPhantomExecuteCosmos signs the Native auth digest with a Phantom-style
 * ed25519 wallet and returns a MsgExecuteCosmos ready for the relayer. `amount`
 * is a single-coin string like "100uqor".
 */
export async function buildPhantomExecuteCosmos({ wallet, relayer, chainId, account, to, amount, nonce, authorizationForm, rest, allowBlindSigning, fetch: fetchImpl = globalThis.fetch }) {
  const pubkey = walletPubkey(wallet);
  const coins = canonicalAmount(amount);
  const digest = await cosmosAuthSignBytes({ chainId, account, pubkey, to, amount: coins, nonce });
  const bytes = await authorizationBytes({
    fn: 'buildPhantomExecuteCosmos', allowBlindSigning, form: authorizationForm, rest, fetchImpl, fallback: 'digest', scheme: 'ed25519', pubkey, chainId, account, digest,
    view: cosmosAuthorizationView({ to, amount: coins, nonce }),
  });
  const { signature } = await wallet.signMessage(bytes);
  return executeCosmosMsg({ relayer, account, scheme: 'ed25519', pubkey, signature, to, amount: coins, nonce });
}

// ---- MetaMask (EIP-191 personal_sign / secp256k1) envelope builders ----
//
// A browser EVM wallet exposes only its 20-byte address + `personal_sign`, never
// the raw public key, so the account is linked by its ETH ADDRESS (scheme
// "secp256k1", 20-byte pubkey). The chain verifies with EIP-191 + ecrecover
// (v3.1.85). The builders need `rest`, to ask the network which form it verifies,
// or an explicit authorizationForm.

function hexToBytes(hex) {
  hex = String(hex).replace(/^0x/, '');
  const o = new Uint8Array(hex.length / 2);
  for (let i = 0; i < o.length; i++) o[i] = parseInt(hex.substr(i * 2, 2), 16);
  return o;
}
function bytesToHex0x(b) { let s = '0x'; for (const x of b) s += x.toString(16).padStart(2, '0'); return s; }

// personal_sign of `bytes` via an EIP-1193 provider (e.g. MetaMask).
async function ethPersonalSign(provider, address, bytes) {
  const sigHex = await provider.request({ method: 'personal_sign', params: [bytesToHex0x(bytes), address] });
  return hexToBytes(sigHex); // 65 bytes r‖s‖v (v = 27/28)
}

/**
 * registerEthAuthenticatorMsg builds the owner-signed MsgRegisterAuthenticator
 * that links a MetaMask / EVM key (by its 0x address) to the owner's account.
 * `ethAddress` is the 0x-hex 20-byte address.
 *
 * From chain v3.2.8 `possessionProof` is required: the address's personal_sign
 * of the link message (metaMaskPossessionProof). A key with a value permission
 * also needs a spending rule on the account: use linkAuthenticatorMsgs.
 */
export function registerEthAuthenticatorMsg({ owner, account = owner, ethAddress, permissions = ['evm'], expiryUnix, label = 'metamask', possessionProof }) {
  const proof = requirePossessionProof('registerEthAuthenticatorMsg', possessionProof);
  return {
    typeUrl: '/qorechain.abstractaccount.v1.MsgRegisterAuthenticator',
    value: {
      owner, accountAddress: account, scheme: 'secp256k1',
      pubkey: hexToBytes(ethAddress), permissions, expiryUnix: BigInt(expiryUnix), label,
      possessionProof: proof,
    },
  };
}

// eth_signTypedData_v4 of the authorization's typed data via an EIP-1193 provider.
async function ethSignTypedData(provider, address, typedData) {
  const sigHex = await provider.request({ method: 'eth_signTypedData_v4', params: [address, JSON.stringify(typedData)] });
  return hexToBytes(sigHex); // 65 bytes r‖s‖v
}

// Sign the authorization with a MetaMask-style provider. readableFormat
// 'text' (default) signs the readable text with personal_sign; 'eip712' signs
// the same fields as EIP-712 typed data (eth_signTypedData_v4). The network
// accepts EIP-712 only where it asks for the readable form, so 'eip712' with
// the digest form throws instead of signing.
async function metaMaskSignAuthorization({ fn, provider, address, readableFormat = 'text', form, rest, fetchImpl, allowBlindSigning, pubkey, view, chainId, account, digest }) {
  if (readableFormat !== 'text' && readableFormat !== 'eip712') {
    throw new Error(`${fn}: readableFormat must be 'text' or 'eip712', got ${JSON.stringify(readableFormat)}`);
  }
  if (readableFormat === 'eip712') {
    const f = await pickAuthorizationForm({ form, rest, fetchImpl, scheme: 'secp256k1', pubkey });
    if (f !== 'readable') {
      throw new Error(`${fn}: readableFormat 'eip712' needs the readable authorization form, but the form is 'digest' (the network verifies only the bare digest); nothing was signed`);
    }
    return ethSignTypedData(provider, address, authorizationTypedData({ view, chainId, account, digest }));
  }
  const bytes = await authorizationBytes({ fn, allowBlindSigning, form, rest, fetchImpl, scheme: 'secp256k1', pubkey, view, chainId, account, digest });
  return ethPersonalSign(provider, address, bytes);
}

/**
 * buildMetaMaskExecuteEvm: MetaMask (EIP-191 or EIP-712) → MsgExecuteEVM ready
 * for the relayer. `readableFormat`: 'text' (personal_sign, default) or
 * 'eip712' (eth_signTypedData_v4), used where the readable form applies.
 */
export async function buildMetaMaskExecuteEvm({ provider, address, relayer, chainId, account, to = '', value = '0', data = new Uint8Array(0), gasLimit = 100000, nonce, digestVersion, authorizationForm, readableFormat, rest, allowBlindSigning, fetch: fetchImpl = globalThis.fetch }) {
  const pubkey = hexToBytes(address); // 20-byte eth address = the authenticator pubkey
  const version = await pickDigestVersion({ digestVersion, rest, fetchImpl });
  const digest = await evmDigest({ digestVersion: version, chainId, account, pubkey, to, value, data, nonce, gasLimit });
  const signature = await metaMaskSignAuthorization({
    fn: 'buildMetaMaskExecuteEvm', provider, address, readableFormat, form: authorizationForm, rest, fetchImpl, allowBlindSigning, pubkey, chainId, account, digest,
    view: evmAuthorizationView({ to, value, data, gasLimit, nonce }),
  });
  return executeEvmMsg({ relayer, account, scheme: 'secp256k1', pubkey, signature, to, value, data, gasLimit, nonce });
}

/**
 * buildMetaMaskExecuteCosmos: MetaMask (EIP-191 or EIP-712) → MsgExecuteCosmos
 * ready for the relayer. `readableFormat` as for buildMetaMaskExecuteEvm.
 */
export async function buildMetaMaskExecuteCosmos({ provider, address, relayer, chainId, account, to, amount, nonce, authorizationForm, readableFormat, rest, allowBlindSigning, fetch: fetchImpl = globalThis.fetch }) {
  const pubkey = hexToBytes(address);
  const coins = canonicalAmount(amount);
  const digest = await cosmosAuthSignBytes({ chainId, account, pubkey, to, amount: coins, nonce });
  const signature = await metaMaskSignAuthorization({
    fn: 'buildMetaMaskExecuteCosmos', provider, address, readableFormat, form: authorizationForm, rest, fetchImpl, allowBlindSigning, pubkey, chainId, account, digest,
    view: cosmosAuthorizationView({ to, amount: coins, nonce }),
  });
  return executeCosmosMsg({ relayer, account, scheme: 'secp256k1', pubkey, signature, to, amount: coins, nonce });
}

// ---- key rotation (legacy → canonical migration) ----

const CANONICAL = 'adapter'; // shake256("qorechain:pqc:v1|addr|mnemonic")  (SDK/wallet-adapter)
const LEGACY = 'bridge';     // shake256(mnemonic)                          (chain-bridge/faucet-api)

/**
 * Resolve an account to the lower-case `qor1` form the canonical derivation
 * hashes: a bech32 address in either case, or a `0x` EVM address.
 */
export function canonicalAccount(account) {
  if (typeof account !== 'string') throw new Error('account must be a string');
  if (/^0x/i.test(account)) return qoreAddresses({ hex: account }).cosmos;
  const { prefix, data } = fromBech32(account);
  if (prefix !== 'qor' || data.length !== 20) {
    throw new Error('account must be a 20-byte qor1 address or a 0x address');
  }
  return qoreAddresses({ cosmos: account.toLowerCase() }).cosmos;
}

/**
 * The one form of a BIP-39 phrase the canonical derivation hashes: NFKD, lower
 * case, single spaces, no surrounding whitespace, checked against the English
 * wordlist and checksum. Throws "invalid mnemonic" without echoing the phrase.
 */
export function canonicalMnemonic(mnemonic) {
  if (typeof mnemonic !== 'string') throw new Error('invalid mnemonic');
  const phrase = mnemonic.normalize('NFKD').trim().split(/\s+/).join(' ').toLowerCase();
  try {
    new EnglishMnemonic(phrase); // validates the words and the checksum
  } catch {
    throw new Error('invalid mnemonic');
  }
  return phrase;
}

function derivePqcByScheme(scheme, account, mnemonic) {
  if (scheme === LEGACY || scheme === 'mnemonic-only') {
    return mldsa.keygen(shake256(enc.encode(mnemonic), 32));
  }
  if (scheme === CANONICAL || scheme === '' || scheme === undefined) {
    const cosmos = canonicalAccount(account);
    const phrase = canonicalMnemonic(mnemonic);
    return mldsa.keygen(shake256(enc.encode(`qorechain:pqc:v1|${cosmos}|${phrase}`), 32));
  }
  throw new Error(`unknown derivation "${scheme}" (use adapter|bridge)`);
}

/**
 * rotatePqcKeyMsgFromMnemonic builds a MsgRotatePQCKey that rotates an account's
 * ML-DSA-87 key (SAME algorithm) from one derivation to another — the canonical
 * use is migrating a LEGACY chain-bridge key (`shake256(mnemonic)`) to the
 * canonical address-bound key (`shake256("qorechain:pqc:v1|addr|mnemonic")`), so
 * a wallet whose key was registered by a backend can move to the standard
 * derivation. Both keys dual-sign the domain-separated rotation bytes.
 *
 * The returned message must be broadcast BY the account, cosigned (hybrid) with
 * the OLD key (it is still the registered key until the rotation lands) — i.e.
 * sign the envelope with a QoreChainSigner whose `pqc` is the OLD keypair.
 *
 * @returns {{ msg: object, oldKeypair: {publicKey,secretKey}, newKeypair: {publicKey,secretKey} }}
 */
export function rotatePqcKeyMsgFromMnemonic({ account, mnemonic, chainId, algorithmId = 1, oldDerivation = LEGACY, newDerivation = CANONICAL }) {
  // The legacy shake256(mnemonic) derivation is not bound to the account: it is
  // deprecated for NEW keys (as in the chain CLI). It stays valid as the OLD key.
  if (newDerivation === LEGACY || newDerivation === 'mnemonic-only') {
    throw new Error(
      `the legacy (bridge) derivation is deprecated for new keys: rotate to the address-bound derivation ("${CANONICAL}"). ` +
        'A legacy key can still be the OLD key of a rotation.',
    );
  }
  const oldKp = derivePqcByScheme(oldDerivation, account, mnemonic);
  const newKp = derivePqcByScheme(newDerivation, account, mnemonic);
  if (toHexLower(oldKp.publicKey) === toHexLower(newKp.publicKey)) {
    throw new Error('old and new derivations produce the same key — rotation would be a no-op');
  }
  const sb = enc.encode(rotationSignBytes(chainId, algorithmId, account, oldKp.publicKey, newKp.publicKey));
  const msg = rotatePqcKeyMsg({
    sender: account,
    oldPublicKey: oldKp.publicKey, newPublicKey: newKp.publicKey,
    oldSignature: mldsa.sign(oldKp.secretKey, sb),
    newSignature: mldsa.sign(newKp.secretKey, sb),
  });
  return { msg, oldKeypair: oldKp, newKeypair: newKp };
}

/** derivePqcLegacy exposes the LEGACY (chain-bridge) derivation for a mnemonic. */
export function derivePqcLegacy(mnemonic) {
  return mldsa.keygen(shake256(enc.encode(mnemonic), 32));
}

// ---- execution results (chain v3.2.8) ----
//
// From chain v3.2.8 an authorised MsgExecuteEVM / MsgExecuteCosmos that then
// fails (spending rule, call policy, a reverted call) returns success=false in a
// transaction whose code is 0, and emits abstractaccount_execution_failed with
// the reason. The nonce is consumed: the same signature cannot be relayed again.

const EXEC_EVM = '/qorechain.abstractaccount.v1.MsgExecuteEVM';
const EXEC_COSMOS = '/qorechain.abstractaccount.v1.MsgExecuteCosmos';

function readProto(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes || []);
  const out = {};
  let i = 0;
  const varint = () => {
    let shift = 0n, v = 0n;
    for (;;) {
      if (i >= buf.length) throw new Error('truncated response');
      const b = buf[i++];
      v |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) return v;
      shift += 7n;
    }
  };
  while (i < buf.length) {
    const key = Number(varint());
    const field = key >>> 3;
    const wire = key & 7;
    if (wire === 0) out[field] = varint();
    else if (wire === 2) {
      const len = Number(varint());
      if (i + len > buf.length) throw new Error('truncated response');
      out[field] = buf.slice(i, i + len);
      i += len;
    } else if (wire === 1) i += 8;
    else if (wire === 5) i += 4;
    else throw new Error(`unexpected wire type ${wire}`);
  }
  return out;
}

function eventAttrs(ev) {
  const o = {};
  for (const a of ev?.attributes ?? []) o[a.key] = a.value;
  return o;
}

/**
 * The outcome of every MsgExecuteEVM / MsgExecuteCosmos in a delivered
 * transaction (a cosmjs DeliverTxResponse or anything with `msgResponses` and
 * `events`). Returns one entry per execute response, in order:
 * `{ typeUrl, success, ret?, gasUsed?, vmError?, reason? }`; `reason` comes
 * from the abstractaccount_execution_failed events, in order.
 */
export function authenticatorExecutionResults(result) {
  const failures = (result?.events ?? [])
    .filter((e) => e?.type === 'abstractaccount_execution_failed')
    .map(eventAttrs);
  const out = [];
  let f = 0;
  for (const r of result?.msgResponses ?? []) {
    const t = String(r?.typeUrl ?? '');
    if (t !== EXEC_EVM + 'Response' && t !== EXEC_COSMOS + 'Response') continue;
    const p = readProto(r.value);
    const entry = { typeUrl: t, success: (p[1] ?? 0n) !== 0n };
    if (t === EXEC_EVM + 'Response') {
      entry.ret = p[2] ?? new Uint8Array(0);
      entry.gasUsed = p[3] ?? 0n;
      entry.vmError = p[4] ? new TextDecoder().decode(p[4]) : '';
    }
    if (!entry.success) {
      const ev = failures[f++];
      if (ev) entry.reason = ev.reason ?? '';
    }
    out.push(entry);
  }
  return out;
}

/**
 * Throws when the transaction failed or any authenticator execution in it
 * returned success=false (from chain v3.2.8 that happens in a code 0
 * transaction). Returns the results otherwise.
 */
export function assertAuthenticatorExecutionsSucceeded(result) {
  if (result && Number(result.code ?? 0) !== 0) {
    throw new Error(`transaction failed with code ${result.code}: ${result.rawLog ?? ''}`);
  }
  const results = authenticatorExecutionResults(result);
  const bad = results.find((r) => !r.success);
  if (bad) {
    const why = bad.reason || bad.vmError || 'no reason given';
    throw new Error(`authenticator execution failed (${bad.typeUrl.replace('Response', '')}): ${why}; the nonce is consumed, sign a new request`);
  }
  return results;
}
