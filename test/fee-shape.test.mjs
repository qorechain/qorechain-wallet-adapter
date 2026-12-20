// Fee shapes: every sign path takes a cosmjs StdFee ({ amount, gas: "300000" })
// or a protobuf Fee ({ amount, gasLimit: 300000n }) and signs the same gas
// limit; a fee with no usable gas limit throws instead of signing gas 0.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TxRaw, AuthInfo } from 'cosmjs-types/cosmos/tx/v1beta1/tx.js';
import { mldsa } from '@qorechain/pqc';

import { QoreChainSigner, signClassicalEth, signHybridEth, walletFromMnemonic, normalizeFee } from '../src/index.js';

const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const AMOUNT = [{ denom: 'uqor', amount: '30000' }];
const MSGS = [{ typeUrl: '/cosmos.bank.v1beta1.MsgSend', value: new Uint8Array([1, 2, 3]) }];
const feeOf = (bytes) => AuthInfo.decode(TxRaw.decode(bytes).authInfoBytes).fee;

test('normalizeFee accepts gas and gasLimit as string, number or bigint', () => {
  for (const g of ['300000', 300000, 300000n]) {
    assert.deepEqual(normalizeFee({ amount: AMOUNT, gas: g }), { amount: AMOUNT, gasLimit: 300000n, payer: '', granter: '' });
    assert.deepEqual(normalizeFee({ amount: AMOUNT, gasLimit: g }).gasLimit, 300000n);
  }
  assert.deepEqual(normalizeFee({ amount: AMOUNT, gas: '300000', gasLimit: 300000n }).gasLimit, 300000n, 'both, equal');
  const withPayer = normalizeFee({ amount: AMOUNT, gas: '1', payer: 'qor1p', granter: 'qor1g' });
  assert.equal(withPayer.payer, 'qor1p');
  assert.equal(withPayer.granter, 'qor1g');
  assert.deepEqual(normalizeFee({ gas: '5' }).amount, [], 'amount defaults to none');
});

test('normalizeFee throws when no positive integer gas limit is given', () => {
  const bad = [
    undefined, null, 'auto', {}, { amount: AMOUNT },
    { amount: AMOUNT, gas: '0' }, { amount: AMOUNT, gasLimit: 0n }, { amount: AMOUNT, gas: 0 },
    { amount: AMOUNT, gas: '-1' }, { amount: AMOUNT, gas: '1.5' }, { amount: AMOUNT, gas: 1.5 },
    { amount: AMOUNT, gas: 'abc' }, { amount: AMOUNT, gas: '' }, { amount: AMOUNT, gas: NaN },
    { amount: AMOUNT, gas: 2 ** 60 }, { amount: AMOUNT, gas: 2n ** 64n },
    { amount: AMOUNT, gas: '300000', gasLimit: 200000n },
    { amount: 'x', gas: '1' },
  ];
  for (const f of bad) assert.throws(() => normalizeFee(f), /fee/, JSON.stringify(f, (_, v) => (typeof v === 'bigint' ? `${v}n` : v)));
});

test('normalizeFee allows a zero gas limit only when building bytes to simulate', () => {
  assert.equal(normalizeFee({ amount: [], gas: '0' }, { forSimulation: true }).gasLimit, 0n);
  assert.equal(normalizeFee({ amount: [], gasLimit: 0n }, { forSimulation: true }).gasLimit, 0n);
  assert.throws(() => normalizeFee({ amount: [] }, { forSimulation: true }), /fee/);
});

test('signHybridEth / signClassicalEth sign the same gas limit for gas and gasLimit', async () => {
  const key = await walletFromMnemonic(MNEMONIC);
  const base = { key, chainId: 'qorechain-diana', accountNumber: 7, sequence: 1, messages: MSGS, signBytesVersion: 'v2' };
  for (const sign of [signHybridEth, signClassicalEth]) {
    const a = await sign({ ...base, fee: { amount: AMOUNT, gas: '300000' } });
    const b = await sign({ ...base, fee: { amount: AMOUNT, gasLimit: 300000n } });
    assert.equal(feeOf(a).gasLimit, 300000n, sign.name);
    assert.deepEqual(Buffer.from(a), Buffer.from(b), `${sign.name}: identical bytes`);
    await assert.rejects(sign({ ...base, fee: { amount: AMOUNT } }), /fee/, sign.name);
    await assert.rejects(sign({ ...base, fee: { amount: AMOUNT, gas: '0' } }), /fee/, sign.name);
    const sim = await sign({ ...base, fee: { amount: [], gas: '0' }, forSimulation: true });
    assert.equal(feeOf(sim).gasLimit, 0n, `${sign.name}: zero gas when simulating`);
  }
});

test('QoreChainSigner#signHybrid takes a cosmjs StdFee', async () => {
  const signer = new QoreChainSigner({
    wallet: { async signDirect() { return { signature: { signature: Buffer.alloc(64, 1).toString('base64') } }; } },
    chainId: 'qorechain-diana',
    address: 'qor1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0jqwzwvfk',
    pubkeySecp256k1: new Uint8Array(33).fill(2),
    accountNumber: 7,
    pqc: mldsa.keygen(new Uint8Array(32).fill(4)),
    signBytesVersion: 'v2',
  });
  const tx = await signer.signHybrid({ messages: MSGS, fee: { amount: AMOUNT, gas: '250000' }, sequence: 3 });
  assert.equal(feeOf(tx).gasLimit, 250000n);
  await assert.rejects(signer.signHybrid({ messages: MSGS, fee: { amount: AMOUNT }, sequence: 3 }), /fee/);
});
