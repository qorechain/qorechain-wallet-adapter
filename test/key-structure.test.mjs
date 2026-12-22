import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { isWeakMlDsa87PublicKey, structureProbeSignatureMlDsa87, registerPqcKeyMsg, rotatePqcKeyMsg } from '../src/index.js';

const { vectors, probeMessage } = JSON.parse(readFileSync(new URL('./fixtures/key-structure-v2-vectors.json', import.meta.url)));
const mldsa87 = vectors.filter((v) => v.Algorithm === 'ML-DSA-87');

test('ML-DSA-87 shape rule: every vector gets the network verdict', () => {
  assert.ok(mldsa87.length > 20);
  for (const v of mldsa87) {
    const pub = Uint8Array.from(Buffer.from(v.PublicKey, 'hex'));
    assert.equal(isWeakMlDsa87PublicKey(pub), v.WeakV2, v.Name);
    const sig = structureProbeSignatureMlDsa87(pub, new TextEncoder().encode(probeMessage));
    assert.equal(createHash('sha256').update(sig).digest('hex'), v.ProbeSignatureSha256, v.Name);
  }
});

test('other lengths are not judged', () => {
  assert.equal(isWeakMlDsa87PublicKey(new Uint8Array(100)), false);
});

test('registration and rotation refuse a key of the wrong shape', () => {
  const weak = Uint8Array.from(Buffer.from(mldsa87.find((v) => v.Name === 'mldsa87 all 512').PublicKey, 'hex'));
  assert.throws(() => registerPqcKeyMsg({ chainId: 'qorechain-diana', sender: 'qor1ylw3a85m6ztyw0qmgfze549q3h79wtmmrcy0uv', pqc: { publicKey: weak, secretKey: new Uint8Array(4896) } }), /not the shape an honest key generation produces/);
  const ok = Uint8Array.from(Buffer.from(mldsa87.find((v) => v.Name === 'mldsa87 honest 0').PublicKey, 'hex'));
  assert.throws(() => rotatePqcKeyMsg({ sender: 'qor1x', oldPublicKey: ok, newPublicKey: weak, oldSignature: new Uint8Array(4627), newSignature: new Uint8Array(4627) }), /not the shape/);
  assert.doesNotThrow(() => rotatePqcKeyMsg({ sender: 'qor1x', oldPublicKey: weak, newPublicKey: ok, oldSignature: new Uint8Array(4627), newSignature: new Uint8Array(4627) }));
});
