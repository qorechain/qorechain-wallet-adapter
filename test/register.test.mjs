import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mldsa } from '@qorechain/pqc';
import {
  walletFromMnemonic, registerPqcKeyMsg, signPqcProofOfPossession,
  pqcProofOfPossessionSignBytes, signClassicalEth, MSG_REGISTER_PQC_KEY_V2_TYPE_URL,
} from '../src/index.js';

// Public BIP-39 test phrase.
const PHRASE = `${'abandon '.repeat(11)}about`;
const key = await walletFromMnemonic(PHRASE);
const sender = key.cosmos;
const pqc = key.pqc;

/** Minimal decoder for the message's own fields. */
function decode(bytes) {
  const out = {};
  let i = 0;
  const varint = () => { let n = 0; let s = 0; let b; do { b = bytes[i++]; n |= (b & 0x7f) << s; s += 7; } while (b & 0x80); return n; };
  while (i < bytes.length) {
    const tag = varint();
    if ((tag & 7) === 0) { out[tag >> 3] = varint(); } else { const n = varint(); out[tag >> 3] = bytes.slice(i, i + n); i += n; }
  }
  return out;
}
const text = (b) => new TextDecoder().decode(b);

/** The chain's rule for a registration, with and without the mandatory proof. */
function chainAccepts(msg, { chainId, required }) {
  if (msg.typeUrl !== MSG_REGISTER_PQC_KEY_V2_TYPE_URL) return !required;
  const f = decode(msg.value);
  if (!f[6]) return !required;
  const hex = Buffer.from(f[2]).toString('hex');
  const bytes = new TextEncoder().encode(`qorechain-pqc-pop-v1|${chainId}|${f[3]}|${text(f[1])}|${hex}`);
  return mldsa.verify(f[2], bytes, f[6]);
}

test('a registration is accepted whether or not the network requires the proof', () => {
  for (const chainId of ['qorechain-diana', 'qorechain-vladi']) {
    const msg = registerPqcKeyMsg({ chainId, sender, pqc, ecdsaPubkey: key.pubkey });
    assert.ok(chainAccepts(msg, { chainId, required: true }));
    assert.ok(chainAccepts(msg, { chainId, required: false }));
  }
});

test('a registration stripped of its proof is refused only where the proof is required', () => {
  const chainId = 'qorechain-diana';
  const full = registerPqcKeyMsg({ chainId, sender, pqc });
  const bare = { ...full, value: full.value.subarray(0, full.value.length - 4627 - 3) };
  assert.equal(decode(bare.value)[6], undefined);
  assert.equal(chainAccepts(bare, { chainId, required: true }), false);
  assert.equal(chainAccepts(bare, { chainId, required: false }), true);
});

test('a proof does not carry over to another chain', () => {
  const msg = registerPqcKeyMsg({ chainId: 'qorechain-diana', sender, pqc });
  assert.equal(chainAccepts(msg, { chainId: 'qorechain-vladi', required: true }), false);
});

// The same bytes @qorechain/sdk 0.15.0 produces for these inputs.
test('the encoded message: known answers', () => {
  const sha = (chainId) => createHash('sha256')
    .update(registerPqcKeyMsg({ chainId, sender, pqc, ecdsaPubkey: key.pubkey }).value).digest('hex');
  assert.equal(sha('qorechain-diana'), '82d31f73f78c818528880443e8826663bcc72b66a221735c77066579f29095f2');
  assert.equal(sha('qorechain-vladi'), 'fc6a2fa50d78030cf3edd89a37d8969521be3deb252515ebb542a88ade2ab168');
});

test('fields, and the sender in its canonical form', () => {
  const a = registerPqcKeyMsg({ chainId: 'qorechain-diana', sender, pqc, ecdsaPubkey: key.pubkey });
  const f = decode(a.value);
  assert.equal(text(f[1]), sender);
  assert.deepEqual(Buffer.from(f[2]), Buffer.from(pqc.publicKey));
  assert.equal(f[3], 1);
  assert.equal('0x' + Buffer.from(f[4]).toString('hex'), key.pubkey);
  assert.equal(text(f[5]), 'hybrid');
  for (const s of [key.evm, sender.toUpperCase()]) {
    assert.deepEqual(registerPqcKeyMsg({ chainId: 'qorechain-diana', sender: s, pqc, ecdsaPubkey: key.pubkey }).value, a.value);
  }
});

test('a key held elsewhere: external proof is accepted when it verifies, refused otherwise', () => {
  const chainId = 'qorechain-diana';
  const pub = { publicKey: pqc.publicKey };
  const proof = mldsa.sign(pqc.secretKey, pqcProofOfPossessionSignBytes({ chainId, account: sender, publicKey: pqc.publicKey }));
  assert.deepEqual(registerPqcKeyMsg({ chainId, sender, pqc: pub, proofOfPossession: proof }).value,
    registerPqcKeyMsg({ chainId, sender, pqc }).value);
  const other = signPqcProofOfPossession({ chainId: 'qorechain-vladi', account: sender, pqc });
  assert.throws(() => registerPqcKeyMsg({ chainId, sender, pqc: pub, proofOfPossession: other }), /does not verify/);
  assert.throws(() => registerPqcKeyMsg({ chainId, sender, pqc: pub }), /secretKey, or proofOfPossession/);
});

test('refuses what the chain refuses before a fee is spent', () => {
  const chainId = 'qorechain-diana';
  assert.throws(() => registerPqcKeyMsg({ sender, pqc }), /chainId is required/);
  assert.throws(() => registerPqcKeyMsg({ chainId, sender, pqc, keyType: 'classical_only' }), /classical_only/);
  const weak = new Uint8Array(2592).fill(1, 0, 32);
  assert.throws(() => registerPqcKeyMsg({ chainId, sender, pqc: { ...pqc, publicKey: weak } }), /degenerate/);
  assert.throws(() => registerPqcKeyMsg({ chainId, sender, pqc: { ...pqc, publicKey: new Uint8Array(10) } }), /2592 bytes/);
});

test('the message goes straight into signClassicalEth', async () => {
  const chainId = 'qorechain-diana';
  const msg = registerPqcKeyMsg({ chainId, sender, pqc, ecdsaPubkey: key.pubkey });
  const tx = await signClassicalEth({ key, chainId, accountNumber: 1, sequence: 0, messages: [msg],
    fee: { amount: [{ denom: 'uqor', amount: '60000' }], gasLimit: 600000n } });
  assert.ok(Buffer.from(tx).includes(Buffer.from(msg.value)));
});
