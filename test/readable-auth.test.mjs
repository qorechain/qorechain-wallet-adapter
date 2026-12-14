import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  authorizationText, cosmosAuthorizationView, evmAuthorizationView, formatWeiAsQor, resolveAuthorizationForm,
  cosmosAuthSignBytes, evmAuthSignBytesV2, buildMetaMaskExecuteCosmos, buildMetaMaskExecuteEvm,
  buildPhantomExecuteCosmos, buildPhantomExecuteEvm,
} from '../src/index.js';

const vectors = JSON.parse(fs.readFileSync(new URL('./vectors/readable-authorization.json', import.meta.url)));
const unhex = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));
const ADDRESS = '0x' + '11'.repeat(20);
const base = { relayer: 'qor1relayer', chainId: 'qorechain-diana', account: 'qor1account' };
const features = (list, calls = []) => async (url) => {
  calls.push(url);
  return { ok: true, status: 200, json: async () => ({ features: list }) };
};
const on = (name, enabled = true) => ({ name, enabled });
const mm = (seen) => ({ request: async ({ method, params }) => { seen.push({ method, bytes: unhex(params[0]) }); return '0x' + '22'.repeat(65); } });
const utf8 = (b) => new TextDecoder().decode(b);

test('authorizationText reproduces every chain vector', () => {
  assert.equal(vectors.length, 10);
  for (const v of vectors) {
    const details = v.details === '' ? [] : v.details.split('\n').map((l) => { const i = l.indexOf(': '); return [l.slice(0, i), l.slice(i + 2)]; });
    const text = authorizationText({ view: { action: v.action, details }, chainId: v.chain, account: v.account, digest: unhex(v.digest) });
    assert.equal(Buffer.from(text).toString('hex'), v.text_hex.replace(/^0x/, ''), `${v.chain} ${v.name}`);
  }
});

test('the views produce the vectors\' detail lines', () => {
  const lines = (view) => view.details.map(([a, b]) => `${a}: ${b}`).join('\n');
  const by = (name) => vectors.find((v) => v.name === name);
  assert.equal(lines(cosmosAuthorizationView({ to: 'qor1recipient', amount: '1500000uqor', nonce: 4 })), by('cosmos send').details);
  const to = '0x00000000000000000000000000000000000000aa';
  const call = evmAuthorizationView({ to, value: '1500000000000000000', data: unhex('a9059cbb0102'), gasLimit: 50000, nonce: 2 });
  assert.equal(call.action, 'evm call'); assert.equal(lines(call), by('evm call').details);
  assert.equal(lines(evmAuthorizationView({ to, value: '', gasLimit: 21000, nonce: 0 })), by('evm call, no value or data').details);
  assert.equal(evmAuthorizationView({ gasLimit: 1, nonce: 0 }).action, 'evm deploy');
  assert.equal(evmAuthorizationView({ gasLimit: 1, nonce: 0 }).details[0][1], 'none (contract creation)');
  assert.equal(evmAuthorizationView({ to, data: unhex('ab'), gasLimit: 1, nonce: 0 }).details[2][1], '1 bytes, starts 0xab');
});

test('formatWeiAsQor', () => {
  assert.equal(formatWeiAsQor('0'), '0 QOR (0 wei)');
  assert.equal(formatWeiAsQor('1'), '0.000000000000000001 QOR (1 wei)');
  assert.equal(formatWeiAsQor('1500000000000000000'), '1.5 QOR (1500000000000000000 wei)');
  assert.equal(formatWeiAsQor('10000000000000000000'), '10 QOR (10000000000000000000 wei)');
  assert.throws(() => formatWeiAsQor('-1'), /negative/);
});

test('resolveAuthorizationForm asks for the switch of the key in hand', async () => {
  const eth = { rest: 'http://n', scheme: 'secp256k1', pubkey: new Uint8Array(20) };
  const ed = { rest: 'http://n', scheme: 'ed25519', pubkey: new Uint8Array(32) };
  const diana = features([on('aa-eth-sign-typed'), on('aa-ed25519-sign-readable', false)]);
  assert.equal(await resolveAuthorizationForm({ ...eth, fetch: diana }), 'readable');
  assert.equal(await resolveAuthorizationForm({ ...ed, fetch: diana }), 'digest');
  assert.equal(await resolveAuthorizationForm({ ...eth, fetch: features([]) }), 'digest');
  assert.equal(await resolveAuthorizationForm({ ...eth, pubkey: new Uint8Array(33), fetch: async () => { throw new Error('asked'); } }), 'digest');
  await assert.rejects(resolveAuthorizationForm({ ...eth, fetch: async () => ({ ok: false, status: 503 }) }), /503/);
  await assert.rejects(resolveAuthorizationForm({ ...eth, pubkey: new Uint8Array(5), fetch: diana }), /unknown linked key/);
});

test('MetaMask send: signs the text where the network asks for it, the digest elsewhere', async () => {
  const digest = await cosmosAuthSignBytes({ chainId: base.chainId, account: base.account, pubkey: unhex(ADDRESS), to: 'qor1to', amount: '100uqor', nonce: 3 });
  const args = { ...base, address: ADDRESS, to: 'qor1to', amount: '0100uqor', nonce: 3, rest: 'http://n' };
  const a = [], b = [];
  const msg = await buildMetaMaskExecuteCosmos({ ...args, provider: mm(a), fetch: features([on('aa-eth-sign-typed')]) });
  assert.equal(a[0].method, 'personal_sign');
  assert.equal(utf8(a[0].bytes), authorizationText({ view: cosmosAuthorizationView({ to: 'qor1to', amount: '100uqor', nonce: 3 }), chainId: base.chainId, account: base.account, digest }));
  assert.deepEqual(msg.value.amount, [{ denom: 'uqor', amount: '100' }]);
  await assert.rejects(buildMetaMaskExecuteCosmos({ ...args, provider: mm(b), fetch: features([]) }), /allowBlindSigning/);
  await buildMetaMaskExecuteCosmos({ ...args, provider: mm(b), fetch: features([]), allowBlindSigning: true });
  assert.deepEqual(b[0].bytes, digest);
});

test('MetaMask EVM: `rest` picks the digest version and the form', async () => {
  const seen = [], to = '0x00000000000000000000000000000000000000aa';
  await buildMetaMaskExecuteEvm({ ...base, address: ADDRESS, provider: mm(seen), to, value: '5', gasLimit: 60000, nonce: 1, rest: 'http://n', fetch: features([on('aa-eth-sign-typed'), on('abstractaccount-hardening')]) });
  const digest = await evmAuthSignBytesV2({ chainId: base.chainId, account: base.account, pubkey: unhex(ADDRESS), to, value: '5', nonce: 1, gasLimit: 60000 });
  assert.equal(utf8(seen[0].bytes), authorizationText({ view: evmAuthorizationView({ to, value: '5', gasLimit: 60000, nonce: 1 }), chainId: base.chainId, account: base.account, digest }));
});

test('MetaMask builders never guess the form', async () => {
  const seen = [], args = { ...base, address: ADDRESS, provider: mm(seen), nonce: 0 };
  await assert.rejects(buildMetaMaskExecuteCosmos({ ...args, to: 'qor1to', amount: '1uqor' }), /authorizationForm/);
  await assert.rejects(buildMetaMaskExecuteEvm({ ...args, authorizationForm: 'typed' }), /authorizationForm/);
  await assert.rejects(buildMetaMaskExecuteCosmos({ ...args, to: 'qor1to', amount: '1uqor', rest: 'http://n', fetch: async () => { throw new Error('down'); } }), /cannot reach/);
  assert.equal(seen.length, 0);
});

test('Phantom: the digest by default, the text where the network asks for it', async () => {
  const seen = [];
  const wallet = { publicKey: new Uint8Array(32).fill(7), signMessage: async (m) => { seen.push(m); return { signature: new Uint8Array(64) }; } };
  const c = { ...base, wallet, to: 'qor1to', amount: '1uqor', nonce: 0 };
  await assert.rejects(buildPhantomExecuteCosmos(c), /allowBlindSigning/);
  await buildPhantomExecuteCosmos({ ...c, allowBlindSigning: true });
  assert.equal(seen[0].length, 32);
  await buildPhantomExecuteCosmos({ ...c, rest: 'http://n', fetch: features([on('aa-ed25519-sign-readable')]) });
  assert.match(utf8(seen[1]), /^QoreChain authorization v1\naction: send\n/);
  await buildPhantomExecuteEvm({ ...base, wallet, nonce: 0, allowBlindSigning: true });
  assert.equal(seen[2].length, 32);
});
