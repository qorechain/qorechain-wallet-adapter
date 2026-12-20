// EIP-712 (eth_signTypedData_v4) form of the readable authorization: the
// typed data a MetaMask-linked key signs instead of the personal_sign text.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Secp256k1, Keccak256 } from '@cosmjs/crypto';
import {
  authorizationTypedData, authorizationTypedDataHash, authorizationDetailsText,
  AUTHORIZATION_TYPED_DOMAIN_NAME, AUTHORIZATION_TYPED_DOMAIN_VERSION, AUTHORIZATION_TYPED_PRIMARY_TYPE,
  cosmosAuthorizationView, evmAuthorizationView, cosmosAuthSignBytes, evmAuthSignBytesV2,
  buildMetaMaskExecuteCosmos, buildMetaMaskExecuteEvm,
} from '../src/index.js';

// The chain's own vectors (x/abstractaccount readable_sign.go), shared with
// readable-auth.test.mjs.
const vectors = JSON.parse(fs.readFileSync(new URL('./vectors/readable-authorization.json', import.meta.url)));
const unhex = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));
const hex0x = (b) => '0x' + Buffer.from(b).toString('hex');
const keccak = (b) => new Keccak256(b).digest();
const enc = new TextEncoder();
const viewOf = (v) => ({
  action: v.action,
  details: v.details === '' ? [] : v.details.split('\n').map((l) => { const i = l.indexOf(': '); return [l.slice(0, i), l.slice(i + 2)]; }),
});
const features = (list) => async () => ({ ok: true, status: 200, json: async () => ({ features: list }) });
const on = (name, enabled = true) => ({ name, enabled });

// A generic EIP-712 encoder for structs of string / bytes32 fields, written
// from the specification (no shared code with the adapter): what a wallet does
// with the JSON it is handed.
function hashTypedData(td) {
  const typeString = (name) => `${name}(${td.types[name].map((f) => `${f.type} ${f.name}`).join(',')})`;
  const encodeValue = (type, value) => {
    if (type === 'string') return keccak(enc.encode(value));
    if (type === 'bytes32') { const b = unhex(value); assert.equal(b.length, 32); return b; }
    throw new Error(`unsupported type ${type}`);
  };
  const hashStruct = (name, data) => keccak(Buffer.concat([
    keccak(enc.encode(typeString(name))),
    ...td.types[name].map((f) => encodeValue(f.type, data[f.name])),
  ]));
  return keccak(Buffer.concat([Buffer.from([0x19, 0x01]), hashStruct('EIP712Domain', td.domain), hashStruct(td.primaryType, td.message)]));
}

test('authorizationTypedDataHash reproduces every chain vector', () => {
  assert.equal(vectors.length, 10);
  for (const v of vectors) {
    const args = { view: viewOf(v), chainId: v.chain, account: v.account, digest: unhex(v.digest) };
    assert.equal(hex0x(authorizationTypedDataHash(args)), v.typed_data_hash, `${v.chain} ${v.name}`);
    // The JSON handed to the wallet hashes to the same value.
    const td = authorizationTypedData(args);
    assert.equal(hex0x(hashTypedData(td)), v.typed_data_hash, `${v.chain} ${v.name} (typed data JSON)`);
    assert.equal(td.message.details, v.details);
    assert.equal(authorizationDetailsText(args.view), v.details);
  }
});

test('authorizationTypedData: the eth_signTypedData_v4 payload', () => {
  const v = vectors[0];
  const td = authorizationTypedData({ view: viewOf(v), chainId: v.chain, account: v.account, digest: unhex(v.digest) });
  assert.deepEqual(td, {
    types: {
      EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }],
      QoreChainAuthorization: [
        { name: 'action', type: 'string' }, { name: 'chain', type: 'string' }, { name: 'account', type: 'string' },
        { name: 'details', type: 'string' }, { name: 'digest', type: 'bytes32' },
      ],
    },
    primaryType: 'QoreChainAuthorization',
    domain: { name: 'QoreChain', version: '1' },
    message: { action: 'send', chain: v.chain, account: v.account, details: v.details, digest: v.digest },
  });
  assert.equal(AUTHORIZATION_TYPED_DOMAIN_NAME, 'QoreChain');
  assert.equal(AUTHORIZATION_TYPED_DOMAIN_VERSION, '1');
  assert.equal(AUTHORIZATION_TYPED_PRIMARY_TYPE, 'QoreChainAuthorization');
  assert.ok(!('chainId' in td.domain), 'no chainId in the domain: the chain id is a message field');
  JSON.stringify(td); // serialisable as is (no bigint, no bytes)
  assert.throws(() => authorizationTypedData({ view: viewOf(v), chainId: v.chain, account: v.account, digest: new Uint8Array(31) }), /32 bytes/);
});

// A MetaMask stand-in holding a real key: signs eth_signTypedData_v4 by
// hashing the JSON it receives, as a wallet does.
async function typedDataWallet(seen) {
  const priv = unhex('4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318');
  const { pubkey } = await Secp256k1.makeKeypair(priv);
  const address = hex0x(keccak(pubkey.slice(1)).slice(12));
  const provider = {
    request: async ({ method, params }) => {
      seen.push({ method, params });
      if (method !== 'eth_signTypedData_v4') throw new Error(`unexpected ${method}`);
      assert.equal(params[0], address);
      const sig = await Secp256k1.createSignature(hashTypedData(JSON.parse(params[1])), priv);
      return hex0x(Buffer.concat([sig.r(32), sig.s(32), Buffer.from([27 + sig.recovery])]));
    },
  };
  return { provider, address };
}

async function recoverAddress(hash, sig65) {
  const { ExtendedSecp256k1Signature } = await import('@cosmjs/crypto');
  const s = new ExtendedSecp256k1Signature(sig65.slice(0, 32), sig65.slice(32, 64), sig65[64] - 27);
  const pub = Secp256k1.uncompressPubkey(await Secp256k1.recoverPubkey(s, hash));
  return hex0x(keccak(pub.slice(1)).slice(12));
}

const base = { relayer: 'qor1relayer', chainId: 'qorechain-diana', account: 'qor1account' };

test("MetaMask send with readableFormat 'eip712': signs the typed data the chain rebuilds", async () => {
  const seen = [];
  const { provider, address } = await typedDataWallet(seen);
  const msg = await buildMetaMaskExecuteCosmos({
    ...base, provider, address, to: 'qor1to', amount: '0100uqor', nonce: 3,
    readableFormat: 'eip712', rest: 'http://n', fetch: features([on('aa-eth-sign-typed')]),
  });
  assert.equal(seen.length, 1);
  assert.equal(seen[0].method, 'eth_signTypedData_v4');
  const digest = await cosmosAuthSignBytes({ chainId: base.chainId, account: base.account, pubkey: unhex(address), to: 'qor1to', amount: '100uqor', nonce: 3 });
  const view = cosmosAuthorizationView({ to: 'qor1to', amount: '100uqor', nonce: 3 });
  assert.deepEqual(JSON.parse(seen[0].params[1]), authorizationTypedData({ view, chainId: base.chainId, account: base.account, digest }));
  const hash = authorizationTypedDataHash({ view, chainId: base.chainId, account: base.account, digest });
  assert.equal(msg.value.signature.length, 65);
  assert.equal(await recoverAddress(hash, msg.value.signature), address);
  assert.equal(msg.typeUrl, '/qorechain.abstractaccount.v1.MsgExecuteCosmos');
  assert.equal(msg.value.scheme, 'secp256k1');
  assert.deepEqual(msg.value.pubkey, unhex(address));
});

test("MetaMask EVM with readableFormat 'eip712' and an explicit form", async () => {
  const seen = [];
  const { provider, address } = await typedDataWallet(seen);
  const to = '0x00000000000000000000000000000000000000aa';
  const msg = await buildMetaMaskExecuteEvm({
    ...base, provider, address, to, value: '5', data: unhex('a9059cbb0102'), gasLimit: 60000, nonce: 1,
    digestVersion: 'v2', authorizationForm: 'readable', readableFormat: 'eip712',
  });
  const digest = await evmAuthSignBytesV2({ chainId: base.chainId, account: base.account, pubkey: unhex(address), to, value: '5', data: unhex('a9059cbb0102'), nonce: 1, gasLimit: 60000 });
  const view = evmAuthorizationView({ to, value: '5', data: unhex('a9059cbb0102'), gasLimit: 60000, nonce: 1 });
  const hash = authorizationTypedDataHash({ view, chainId: base.chainId, account: base.account, digest });
  assert.equal(seen[0].method, 'eth_signTypedData_v4');
  assert.equal(await recoverAddress(hash, msg.value.signature), address);
});

test("readableFormat 'eip712' never falls back to the bare digest, and bad values are refused", async () => {
  const seen = [];
  const { provider, address } = await typedDataWallet(seen);
  const args = { ...base, provider, address, to: 'qor1to', amount: '1uqor', nonce: 0 };
  // The network verifies only the digest: EIP-712 would be refused, so nothing is signed.
  await assert.rejects(
    buildMetaMaskExecuteCosmos({ ...args, readableFormat: 'eip712', rest: 'http://n', fetch: features([]), allowBlindSigning: true }),
    /eip712.*digest/i,
  );
  await assert.rejects(buildMetaMaskExecuteCosmos({ ...args, readableFormat: 'eip712', authorizationForm: 'digest', allowBlindSigning: true }), /eip712.*digest/i);
  await assert.rejects(buildMetaMaskExecuteCosmos({ ...args, readableFormat: 'typed', authorizationForm: 'readable' }), /readableFormat/);
  assert.equal(seen.length, 0);
});

test("readableFormat 'text' (the default) still uses personal_sign", async () => {
  const seen = [];
  const provider = { request: async ({ method, params }) => { seen.push({ method, params }); return '0x' + '22'.repeat(65); } };
  const args = { ...base, provider, address: '0x' + '11'.repeat(20), to: 'qor1to', amount: '1uqor', nonce: 0, authorizationForm: 'readable' };
  await buildMetaMaskExecuteCosmos(args);
  await buildMetaMaskExecuteCosmos({ ...args, readableFormat: 'text' });
  assert.deepEqual(seen.map((s) => s.method), ['personal_sign', 'personal_sign']);
});
