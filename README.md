# @qorechain/wallet-adapter

Add **QoreChain** to any Cosmos wallet — Keplr, Leap, Cosmostation — and send its
**PQC-required** transactions, with **no wallet-side changes**.

QoreChain's ante chain rejects any Cosmos tx that lacks a FIPS-204 **ML-DSA-87**
hybrid signature (in a tx-body extension option) alongside the account's classical
secp256k1 signature. Stock wallets can't produce ML-DSA signatures — so this
adapter does. The design is what makes it drop-in:

> The wallet only ever produces a **standard `SIGN_MODE_DIRECT` signature** over
> the final transaction body. The adapter bakes the ML-DSA-87 extension **into
> that body before the wallet signs it**. So `wallet.signDirect(...)` works
> exactly as it does for any Cosmos chain — it has no idea PQC is involved.

The ML-DSA part uses [`@qorechain/pqc`](https://github.com/qorechain/qorechain-pqc) — a standard FIPS-204
implementation, the same standard the chain itself was migrated to, so the
signatures are byte-compatible and verify in the chain's ante. (Before that migration this was
impossible: the chain ran a non-standard Dilithium variant no JS lib could match.)

## Why it works — the protocol

Mirrors the chain's own `qorechaind tx pqc cosign`:

```
B0   = TxBody{messages, memo, timeoutHeight}              // no extension
v    = resolveSignBytesVersion({ chainId, rest })          // 'v1' | 'v2', per network
sigP = ML-DSA-87.sign( hybridSignBytes(v, chainId, B0, authInfoBytes) )  // adapter does this
body = TxBody{ ...B0, extensionOptions:[ PQCHybridSignature{1, sigP} ] }
sigC = wallet.signDirect( SignDoc{ body, authInfo, chainId, accountNumber } )
tx   = TxRaw{ body, authInfo, [sigC] }
```

The extension type URL is `/qorechain.pqc.v1.PQCHybridSignature` and algorithm
`1` = ML-DSA-87. The sign-bytes form `v` is chosen per network — see below.

## Hybrid sign-bytes: v1 and v2 (chain v3.2.0, testnet v3.1.98)

The ML-DSA key signs one of two byte forms (B0 = body without the PQC extension,
A = AuthInfo bytes):

```
v1 (legacy): BE32(len B0) ‖ B0 ‖ BE32(len A) ‖ A
v2:          "qorechain-pqc-hybrid-v2" ‖ BE64(len chainId) ‖ chainId ‖ BE32(len B0) ‖ B0 ‖ BE32(len A) ‖ A
```

v2 adds a domain tag (a signature the key made in any other context can never be
valid transaction sign-bytes) and binds the chain-id. **A network accepts exactly
one form at any height.** The networks that existed before v2
(`qorechain-vladi` mainnet, `qorechain-diana` testnet) verified v1 until the
upgrade plan that carries the switch was applied on them, and v2 from then on.
**Both verify v2 today:** mainnet since the `v3.2.0` upgrade, the testnet since
`v3.1.98`, and both now run v3.3.0. Any other chain verifies v2 from its first
block. The default `'auto'` therefore resolves v2 on every network; pinning
`'v1'` against them gets every hybrid transaction refused.

**The switch ships under two plan names.** The release is `v3.2.0`, but the
testnet took the same handler under the earlier name `v3.1.98` and keeps
that record forever, so the chain registers both (`SIGN_BYTES_V2_UPGRADES =
['v3.2.0', 'v3.1.98']`). A client must ask for **every** name and sign v2 if the
numeric height of **any** of them is > 0. Asking for one name only resolves v1 on
a network that upgraded under the other, and every hybrid transaction is then
refused with `pqc` code 21.

`signBytesVersion` (on `QoreChainSigner`, per `signHybrid` call, and on
`signHybridEth`) takes:

- `'auto'` (default) — a non-legacy chain signs v2 with no network call. On
  `qorechain-vladi` / `qorechain-diana` the adapter first reads the protocol
  switch `pqc-sign-bytes-v2` (`GET {rest}/qorechain/pqc/v1/protocol_features`)
  and signs v2 when it is enabled (as it is on both networks) or v1 when it is
  listed and off. Only when the node does not list the switch does it ask
  `GET {rest}/cosmos/upgrade/v1beta1/applied_plan/{name}` for every name in
  `SIGN_BYTES_V2_UPGRADES` (`v3.2.0`, then `v3.1.98`) and sign v2 iff the
  returned height of any of them is > 0 (compared numerically: a network that has
  not taken a plan answers `{"height":"0"}` or `{}`). The names are asked in
  order and the first positive height wins.
  The answer is cached per (rest, chain-id) for 60 s. **Pass `rest` (the LCD URL)**;
  without it, or if a query fails, signing throws instead of guessing.
- `'v1'` / `'v2'` — used as given, no network call.

**Upgrading to 0.2.1.** 0.2.0 asked for `v3.1.98` alone, which resolves v1 on a
mainnet that upgraded as `v3.2.0` and gets every hybrid transaction refused with
`pqc` code 21. Mainnet has upgraded, so 0.2.0 cannot sign there; use 0.2.1 or
later. Nothing else in the resolver changed and no call site needs touching.

**Upgrading to 0.2.0.** `rest` is optional in the TypeScript types, so a caller that forgets it compiles cleanly and only fails at runtime on `qorechain-vladi` / `qorechain-diana`. Cover your wiring with a runtime test, not just a type check. In unit tests, pass `signBytesVersion: "v1"` or `"v2"` explicitly (or inject `fetch`): `"auto"` asks the network, so a test that omits it silently depends on a live node.

Signed results are the usual `TxRaw` `Uint8Array`, with `.signBytesVersion`
(`'v1' | 'v2'`) set to the form actually used.

### Retry once on a sign-bytes refusal (caller side)

The adapter only signs; you broadcast. A network can upgrade while a wallet is
open, so when the version was `'auto'`, handle a refusal with `pqc` code 21
("hybrid PQC signature verification failed") by re-resolving once:

```js
import { QoreChainSigner, isHybridSignBytesRejection } from '@qorechain/wallet-adapter';

const signer = new QoreChainSigner({ wallet, chainId, address, pubkeySecp256k1,
  accountNumber, pqc, rest: lcdUrl /* signBytesVersion: 'auto' is the default */ });

let txBytes = await signer.signHybrid({ messages, fee, sequence });
try {
  await client.broadcastTx(txBytes);            // cosmjs throws BroadcastTxError / returns {code, rawLog}
} catch (err) {
  if (!isHybridSignBytesRejection(err)) throw err;   // only codespace "pqc" code 21
  await signer.refreshSignBytesVersion();            // bypasses the cache
  txBytes = await signer.signHybrid({ messages, fee, sequence });
  await client.broadcastTx(txBytes);            // broadcast ONCE more; surface any error
}
```

If you check a returned result instead of catching, pass it to
`isHybridSignBytesRejection(result)` the same way (`{ code, rawLog }` works).
Do not retry when you passed an explicit `'v1'`/`'v2'`, and do not treat code 21
from another codespace as this case.

**Verified end-to-end:** an adapter-built tx (ML-DSA-87 via `@noble/post-quantum`
+ classical via a cosmjs signer standing in for Keplr) **committed with code 0**
against a live 7-validator QoreChain — the PQC ante accepted it.

## Sending a QoreChain transaction from a dApp: use QoreX

A page cannot build a QoreChain transaction. Every transaction from an account
with a registered post-quantum key carries **two** signatures — secp256k1 and
ML-DSA-87 — and only the wallet holds the ML-DSA key. `signDirect` does not help
either: it signs a `SignDoc` the page built, and QoreChain refuses one whose body
lacks the hybrid extension, which a page cannot produce.

So send **messages** and let QoreX build, sign and broadcast. It shows the user
the decoded messages and the fee, registers the account's PQC key if this is its
first transaction, and resolves with the result.

Requires QoreX extension ≥ 0.3.5 or app ≥ 1.1.5. Feature-detect rather than
version-check — `capabilities` says what the installed build can actually do.

```js
import {
  hasQorexSignAndBroadcast, qorexSignAndBroadcast, isQorexRejection,
} from '@qorechain/wallet-adapter';
import { MsgSend } from 'cosmjs-types/cosmos/bank/v1beta1/tx.js';

if (!hasQorexSignAndBroadcast()) {
  // Absent or too old — the remedy is installing or updating QoreX.
  throw new Error('Install or update QoreX to transact on QoreChain');
}

try {
  const { txHash, code, height } = await qorexSignAndBroadcast({
    chainId: 'qorechain-vladi',          // must equal the wallet's active network
    messages: [{
      typeUrl: '/cosmos.bank.v1beta1.MsgSend',
      value: MsgSend.encode(MsgSend.fromPartial({ fromAddress, toAddress, amount })).finish(),
    }],
    memo: '',                            // optional, ≤ 256 bytes
    gasLimit: 300_000,                   // optional; 100k–5M, wallet default 400k
  });
  if (code !== 0) throw new Error(`rejected by the chain with code ${code}`);
} catch (err) {
  if (isQorexRejection(err)) return;     // the user declined; not a failure
  throw err;
}
```

For CosmWasm and cross-VM messages, simulate and pass the result times at
least 1.3 as `gasLimit`. From chain v3.2.8 the first call of a contract code in
a block pays a load cost (a cw20 transfer is about 533k gas the first time,
about 84k after), so the 400k default runs out of gas.

Things worth knowing before you build a flow on it:

- **`value` is protobuf bytes**, not a decoded message: `Uint8Array`, `number[]`
  or a base64 string. The wallet signs them exactly as given and does not
  re-encode, so encode with the same types you would use to broadcast yourself.
  Passing a plain object throws here, with the fix in the message, rather than
  producing a transaction that means nothing.
- **A dApp cannot switch the network.** `chainId` must equal the wallet's active
  one — `qorechain-vladi`, or `qorechain-diana` when the user has switched to
  testnet themselves. Ask the user to switch; you cannot.
- **PQC key management is refused** (`MsgRegisterPQCKey`, `…V2`,
  `MsgMigratePQCKey`, `MsgRotatePQCKey`, the ML-KEM key messages
  `MsgRegisterKEMKey` and `MsgRemoveKEMKey`, `MsgRegisterPQCMultisig`, and
  `authz.MsgExec` wrapping any of them). The
  wallet owns the account's key. Registration happens on its own, on the
  account's first transaction.
- **Account authority is refused** (`MsgRegisterAuthenticator`,
  `MsgRevokeAuthenticator`, `MsgUpdateSpendingRules`, `MsgCreateAbstractAccount`,
  `MsgOpenEVMWindow`, `MsgCloseEVMWindow`, `MsgAuthorizeEVMDelegation`,
  `MsgClearEVMDelegation`, and `authz.MsgExec` wrapping any of them). These
  change who may spend from the account, so the user manages them from QoreX.
- **1–32 messages per call.** `connectQorex({ chainId })` on its own prompts the
  connection without sending anything; `qorexSignAndBroadcast` calls it for you.
- `code` is the chain's delivery code — `0` means it landed. A user declining
  throws, and `isQorexRejection(err)` tells that apart from a real failure.

`validateQorexRequest` is exported if you want to check a request before
assembling a UI around it; `qorexSignAndBroadcast` runs it for you.

## Withdrawn in 0.3.0: `derivePqcKeyFromWallet`

`derivePqcKeyFromWallet` now throws. A dApp should not hold the account's ML-DSA
key at all — send messages to QoreX and let the wallet build, sign and broadcast
(`qorexSignAndBroadcast`, above).

If an account already registered a key with it, rotate that key with
`rotateFromLegacyWalletKey` (below), onto a key derived from a recovery code or
managed by QoreX. Security details will be published separately.

## PQC recovery codes

The account's ML-DSA-87 key needs a secret the classical key says nothing about,
or the post-quantum half of the hybrid signature protects nothing. A recovery
code is that secret: random, held by the user, and deliberately unlike a seed
phrase so nobody imports it into a wallet by mistake.

```js
import { generatePqcRecoveryCode, pqcKeyFromRecoveryCode, isValidRecoveryCode } from '@qorechain/wallet-adapter';

const code = await generatePqcRecoveryCode();
// QRC1-GZF4-W91N-3A4B-…   — show ONCE, have the user write it down,
//                           never store it next to the seed phrase.

const { publicKey, secretKey } = await pqcKeyFromRecoveryCode(code, account.address);
```

- **256 bits of entropy.** ML-DSA-87 is NIST category 5; Grover halves a key's
  search space, so 128 bits would undercut the key it protects.
- **Crockford base32**, case-insensitive, with no I, L, O or U. The letters people
  confuse are read as what they meant (O → 0, I/L → 1), and dashes, spaces and the
  `QRC1-` prefix are optional when typing it back.
- **A 24-bit checksum.** A mistyped character is refused with a message, rather
  than silently deriving a key that matches nothing. Use `isValidRecoveryCode` to
  validate as the user types.
- **Bound to the account address**, so one code cannot stand in for another
  account. An upper-case address is the same account.
- **Already hold 32 random bytes?** `pqcRecoveryCodeFromSecret(secret32)` shows
  them as a code, and `pqcKeyFromSecret(secret32, address)` derives the same key
  as `pqcKeyFromRecoveryCode` would from that code.

### Rotating off a key minted from a wallet signature

```js
import { rotateFromLegacyWalletKey } from '@qorechain/wallet-adapter';

const msg = await rotateFromLegacyWalletKey({
  wallet: window.keplr, chainId, address,
  registeredPublicKey,   // what /qorechain/pqc/v1/account/{address} reports — check `found`, not the HTTP status
  newKeypair: await pqcKeyFromRecoveryCode(code, address),
});
// broadcast msg from the account (MsgRotatePQCKey)
```

It refuses unless the key it re-derives is exactly the one registered, so it can
move an account off a weak key but never mint one, and it never returns the old
secret key.

From chain v3.2.8 rotating, migrating or re-registering the PQC key closes the
account's EVM window and its EIP-7702 consent: open the window again after the
rotation lands.

## Usage (Keplr)

```js
import { QoreChainSigner, qoreChainInfo } from '@qorechain/wallet-adapter';

// 1. Register the chain with the wallet (one click for the user).
await window.keplr.experimentalSuggestChain(qoreChainInfo({ rpc, rest }));
await window.keplr.enable('qorechain-diana');
const signer = window.keplr.getOfflineSigner('qorechain-diana');
const [account] = await signer.getAccounts();

// 2. Obtain the account's ML-DSA-87 key. `derivePqcKeyFromWallet` used to do
//    this from a wallet signature and was WITHDRAWN in 0.3.0 — see the warning
//    below. A dApp should not hold this key at all: send messages through QoreX
//    (`qorexSignAndBroadcast`) and let the wallet sign.
const pqc = /* a keypair this code legitimately holds — not derived from a signature */;
// (first time only) register the PQC public key on-chain: registerPqcKeyMsg({
// chainId, sender: account.address, pqc }) builds MsgRegisterPQCKeyV2 with its
// proof of possession. See "Registering the ML-DSA-87 key" below.

// 3. Sign + broadcast a PQC-required tx. The wallet signs an ordinary SignDoc.
const adapter = new QoreChainSigner({
  wallet: window.keplr, chainId: 'qorechain-diana', address: account.address,
  pubkeySecp256k1: account.pubkey, accountNumber, pqc,
  rest, // LCD URL: lets the adapter pick the sign-bytes form this network verifies
});
const txBytes = await adapter.signHybrid({ messages, fee, sequence });
await fetch(`${rpc}`, { method:'POST', body: JSON.stringify({
  jsonrpc:'2.0', id:1, method:'broadcast_tx_sync', params:{ tx: toBase64(txBytes) } }) });
```

## Registering the ML-DSA-87 key

An account registers its key once, in a transaction of its own that needs only
the classical signature. `registerPqcKeyMsg` builds `MsgRegisterPQCKeyV2` and
signs its **proof of possession** with the key being registered:

```js
import { registerPqcKeyMsg } from '@qorechain/wallet-adapter';

const msg = registerPqcKeyMsg({ chainId, sender: address, pqc }); // { typeUrl, value: encoded bytes }
```

The proof is the key's signature over
`qorechain-pqc-pop-v1|<chain id>|<algorithm id>|<qor1 account>|<hex public key>`.
It is valid for that chain, account and key only.

**Send the proof on every network.** A network that lists the feature
`pqc-possession-required` as enabled (`GET /qorechain/pqc/v1/protocol_features`)
refuses a registration without it, and refuses the older `MsgRegisterPQCKey`,
which has no field for it. The testnet already does. The mainnet verifies the
proof when it is present.

When the secret key is held elsewhere (a vault or a signing device), sign
`pqcProofOfPossessionSignBytes({ chainId, account, publicKey })` there and pass
`pqc: { publicKey }` with `proofOfPossession`.

## Wallet support

| Wallet | How | Status |
|---|---|---|
| **Keplr** | `experimentalSuggestChain` + `signDirect` | ✅ supported |
| **Leap / Cosmostation** | same `signDirect` interface | ✅ supported (any wallet exposing `signDirect`) |
| **MetaMask** | uses QoreChain's **EVM** path (chainId 9800) — structurally PQC-exempt | ✅ works natively, no adapter needed |
| **Phantom** | register the Phantom key as an authenticator on a QoreChain account | ✅ authorises spending under a permission set + SpendingRule, and is revocable. The old signature-derived recipe is withdrawn — see "Derive from a seed" |

## API

Wallet generation & unified addresses:
- `generateQoreWallet(strength?)` / `walletFromMnemonic(mnemonic)` / `walletFromSeed(seed32, { recoveryCode } | { pqcSecret } | { legacySeedDerivation: true })` — a unified wallet `{ mnemonic, privateKey, pubkey, cosmos, evm, svm, pqc }`.
- `addressesFrom20(bytes20)` / `qoreAddresses({cosmos|evm|hex})` — the three encodings of a known account.

eth-native Cosmos signing (chain ≥ v3.1.83):
- `signClassicalEth({ key, chainId, accountNumber, sequence, messages, fee, memo?, timeoutHeight?, forSimulation? })` → `TxRaw` bytes (classical, e.g. PQC key registration).
- `fee` (here and in `signHybridEth` / `QoreChainSigner#signHybrid`) is a cosmjs `StdFee` (`{ amount, gas: "300000" }`) or a protobuf `Fee` (`{ amount, gasLimit: 300000n }`); gas may be a string, number or bigint. A fee with no positive gas limit throws (0 only with `forSimulation: true`, for bytes that are only simulated). `normalizeFee(fee, { forSimulation? })` gives the protobuf fields.
- `signHybridEth({ ..., signBytesVersion?, rest? })` → `TxRaw` bytes (eth_secp256k1 + ML-DSA-87 hybrid); throws on a legacy network with neither an explicit version nor `rest`.
- `ETHSECP256K1_PUBKEY_TYPE` — the eth pubkey type URL.

Keplr / any-signDirect adapter + PQC framing:
- `new QoreChainSigner({ wallet, chainId, address, pubkeySecp256k1, accountNumber, pqc, rest?, signBytesVersion? = 'auto', fetch? })`.
- `QoreChainSigner#signHybrid({ messages, fee, sequence, memo?, timeoutHeight?, signBytesVersion? })` → `TxRaw` bytes with `.signBytesVersion`.
- `QoreChainSigner#refreshSignBytesVersion()` → re-resolves, bypassing the cache.
- `derivePqcKeyFromWallet(...)` — **WITHDRAWN in 0.3.0, always throws.** See the warning below.
- `deriveLegacyWalletSignatureKey(wallet, chainId, address)` — recomputes a key minted by that withdrawn derivation, **only** to prove ownership while rotating away from it.
- `hybridSignBytesV1(b0, auth)`, `hybridSignBytesV2(chainId, b0, auth)`, `hybridSignBytes(version, chainId, b0, auth)` — the two sign-bytes forms and a dispatcher (version required; the old implicit `frame()` is removed).
- `signBytesVersionFor(chainId, v2AppliedHeight)`, `resolveSignBytesVersion({ chainId, rest?, signBytesVersion?, fetch?, ttlMs?, forceRefresh? })`, `clearSignBytesCache()`, `isHybridSignBytesRejection(errOrResult)`.
- Constants `HYBRID_SIGN_BYTES_V2_DOMAIN`, `SIGN_BYTES_V2_UPGRADES` (`["v3.2.0", "v3.1.98"]` — every plan name that switches a network to v2), `SIGN_BYTES_V2_UPGRADE` (`"v3.2.0"`, the primary name = `SIGN_BYTES_V2_UPGRADES[0]`), `LEGACY_SIGN_BYTES_CHAINS`.
- `encodePqcHybridSignature(algId, sig)` — proto encoder for the extension.
- `qoreChainInfo({ chainId?, rpc, rest })` — Keplr chain descriptor; `qoreEvmChainParams(...)` / `addQoreEvmToWallet(provider, opts)` — MetaMask (EIP-3085) EVM descriptor.

EVM authorisation window (chain ≥ v3.2.0 — **required before any EVM send**; see the section below):
- `openEvmWindowMsg({ sender, blocks, maxTxs, maxValue, nativeOnly | allowedTargets | unscoped })` / `closeEvmWindowMsg({ sender })` → Any-encoded `{ typeUrl, value }` for `signHybrid`; `decodeEvmWindowMsg(msg)`, `validateEvmWindowBounds(bounds)`.
- `fetchEvmWindow({ rest, address, fetch? })` / `parseEvmWindow(body)` → the typed status, every number a BigInt.
- `isEvmWindowRejection(errOrResult)` → `'no-window' | 'exhausted' | 'invalid' | 'no-pqc-key' | null`; `EVM_WINDOW_REMEDIES`, `EVM_WINDOW_REJECTION_KINDS`, `MAX_EVM_WINDOW_BLOCKS`, `MAX_EVM_WINDOW_TXS`.
- Nothing here opens a window automatically. **Open the window, then read the nonce, then sign the EVM transaction** — opening advances the nonce.

## License

Apache-2.0

## Unified wallet generation (all 3 addresses)

Every account is one 20-byte identity rendered as three encodings that share a
single on-chain balance. Generate an eth-native wallet and get all three at once,
plus the ML-DSA-87 (Dilithium-5) key for the PQC-hybrid Cosmos ante:

```js
import { generateQoreWallet, walletFromMnemonic } from "@qorechain/wallet-adapter";

const w = await generateQoreWallet();          // random 24-word mnemonic
// const w = await walletFromMnemonic(existing); // or recover
w.cosmos // qor1…            (bech32)
w.evm    // 0x… (EIP-55)     (hex — EVM-native, spendable via eth_sendRawTransaction)
w.svm    // <base58>         (base58 of the 20 bytes + 12 zero-byte pad)
w.privateKey // 0x… (32B)
w.pqc    // { publicKey, secretKey }  ML-DSA-87
```

The key is **eth-native** (address = `keccak256(pubkey)[12:]`), so it is spendable
on the EVM lane; `cosmos` and `svm` are just other encodings of the same 20 bytes,
under which the chain reads one `x/bank` balance. The account can sign EVM txs
(EIP-155) **and** PQC-hybrid Cosmos txs (the chain's Cosmos ante handles
`eth_secp256k1` and the hybrid decorator keys off the address).

`addressesFrom20(bytes20)` / `qoreAddresses({cosmos|evm|hex})` derive the three
encodings from a known account (for explorers / backends).

### Derive from a seed (non-mnemonic flows)

`walletFromSeed(seed32, opts)` builds the same unified wallet from any 32 bytes. **The
seed becomes the secp256k1 private key**, so it must come from something secret
and stay secret: a CSPRNG, or a KDF over material only the user holds.

Since 0.5.0 the ML-DSA-87 key needs a second secret that the seed says nothing
about, so the classical key alone cannot produce the PQC half of the signature.
Pass exactly one of:

```js
import { walletFromSeed, generatePqcRecoveryCode } from '@qorechain/wallet-adapter';

const recoveryCode = await generatePqcRecoveryCode(); // show once, store apart from the seed
const w = await walletFromSeed(seed32, { recoveryCode });

// or 32 independent random bytes (the same key as the code that encodes them):
const w2 = await walletFromSeed(seed32, { pqcSecret });

// or, only to recover the PQC key of an account created before 0.5.0 so you can
// rotate it (MsgRotatePQCKey) to a key from a recovery code; never for new accounts:
const old = await walletFromSeed(seed32, { legacySeedDerivation: true });
```

With no option, or more than one, it throws. `pqcSecret` must not be the seed
itself. The one-argument form of earlier versions is gone on purpose: it derived
the PQC key from the seed alone.

> **Do not derive the seed from a wallet signature.** Versions of this README up
> to 0.1.7 showed a Phantom "connect → three addresses" recipe built on
> `shake256(signature)` over a fixed message. That recipe is unsound and has
> been withdrawn. Signature schemes like ed25519 are deterministic (RFC 8032)
> and the message was public, so the signature is a *constant* that any website
> can ask the same wallet to reproduce — and whoever obtains it reconstructs the
> account's entire key material, classical and ML-DSA-87, with nothing to
> revoke. Changing the message does not fix it: any message an attacker can also
> request yields the same key.
>
> If you followed that recipe, treat every account derived from it as
> compromised and move the funds.

To let an external wallet (Phantom, MetaMask, …) authorise spending on a
QoreChain account, register its key as an **authenticator** instead:
`MsgRegisterAuthenticator`, with an explicit permission set and a `SpendingRule`.
The external key then signs authorisations for an account it never owned, and it
can be revoked. See the authenticator execution lanes (`MsgExecuteEVM` /
`MsgExecuteCosmos`, chain ≥ v3.1.85).

## eth-native Cosmos signing (requires chain ≥ v3.1.83)

The unified account **signs on the Cosmos lane too**, with the `eth_secp256k1`
scheme (secp256k1 over `keccak256(signBytes)`, pubkey
`/cosmos.evm.crypto.v1.ethsecp256k1.PubKey`). `signClassicalEth` builds a
classical-only tx (for the one-time, bootstrap-exempt PQC key registration);
`signHybridEth` adds the ML-DSA-87 hybrid signature the ante requires for
everything else. Both return broadcast-ready `TxRaw` bytes.

```js
import { walletFromMnemonic, registerPqcKeyMsg, signClassicalEth, signHybridEth } from "@qorechain/wallet-adapter";

const key = await walletFromMnemonic(mnemonic); // has { privateKey, pubkey, pqc }
const fee = { amount: [{ denom: "uqor", amount: "30000" }], gasLimit: 300000n };

// 1) one-time: register the account's ML-DSA-87 key (classical, PQC-exempt)
const regTx = await signClassicalEth({ key, chainId, accountNumber, sequence,
  messages: [registerPqcKeyMsg({ chainId, sender: key.cosmos, pqc: key.pqc, ecdsaPubkey: key.pubkey })],
  fee: { amount: [{ denom: "uqor", amount: "60000" }], gasLimit: 600000n } });

// 2) thereafter: hybrid eth_secp256k1 + ML-DSA-87 (e.g. a bank MsgSend)
const sendTx = await signHybridEth({ key, chainId, accountNumber, sequence,
  messages: [{ typeUrl: "/cosmos.bank.v1beta1.MsgSend", value: msgSendBytes }], fee,
  rest: lcdUrl /* picks v1/v2 for this network; or signBytesVersion: 'v1' | 'v2' */ });
```

> **Requires QoreChain ≥ v3.1.83** — that release registers the `eth_secp256k1`
> pubkey on the node's interface registry so eth-native Cosmos txs decode. Both
> `qorechain-diana` (testnet) and `qorechain-vladi` (mainnet) run it.
> `@qorechain/chain-bridge` wraps this server-side (`keyType: 'eth_secp256k1'`,
> auto-registers the PQC key on first send). **Proven live** on QoreChain: register
> (code 0) + hybrid send (code 0) + an EVM transfer from the same key, one balance.

## Authenticator lanes + key rotation (v3.1.85)

Let a linked external key (Phantom ed25519 / a secp256k1 key) **spend from the
one unified PQC-required account** under least-privilege, spend-limited terms —
via a relayer, with no ML-DSA co-signature from the external key. Owner links the
key once (`registerAuthenticatorMsg`, hybrid-signed); thereafter the external key
authorizes actions on three lanes:

- **SVM** — `buildPhantomSvmEnvelope` / `buildPhantomTransfer` (post to `sendTransaction`).
  Pass `rest` (the network's LCD URL) and `chainId`: the builder reads the
  network's protocol features and signs the chain-bound form (`authSignBytesV3`)
  when `svm-relayed-chain-bound` is enabled, the earlier form (`authSignBytes`)
  otherwise. It throws when the feature list cannot be read; pass
  `svmAuthVersion: 'v2' | 'v3'` to choose without a request.
- **EVM** — `buildPhantomExecuteEvm` → `MsgExecuteEVM` (relayer broadcasts).
- **Native** — `buildPhantomExecuteCosmos` → `MsgExecuteCosmos` (relayer broadcasts).

### Linking a key from chain v3.2.8

Two things are new and required:

1. **Possession proof.** The key being linked signs a plain-text link message
   (`authenticatorLinkMessage({ chainId, account, scheme, pubkey })`) that names
   the chain, the account, the scheme and the key. `phantomPossessionProof` asks
   Phantom (`signMessage`), `metaMaskPossessionProof` asks MetaMask
   (`personal_sign`). Pass the result as `possessionProof` to
   `registerAuthenticatorMsg` / `registerEthAuthenticatorMsg`; both throw without
   it. Your registry must encode field 8 (`possession_proof`) of
   `MsgRegisterAuthenticator`.
2. **Spending rule.** A key with `send`, `evm`, `deploy`, `svm` or `all` needs the
   account's first enabled spending rule to bound every denom (`perTxLimit` or
   `dailyLimit`, or `allowedDenoms` each with a `denomLimits` amount). Keys linked
   earlier without one are refused when they act.
   `linkAuthenticatorMsgs({ registerMsg, rules })` returns
   `[MsgUpdateSpendingRules, MsgRegisterAuthenticator]` for ONE owner-signed
   transaction and refuses a value permission without a bounding rule.
   `MsgUpdateSpendingRules` replaces the account's rules wholesale: pass every
   rule to keep.

```js
const proof = await phantomPossessionProof({ wallet: phantom, chainId, account: qor1 });
const registerMsg = registerAuthenticatorMsg({
  owner: qor1, phantomPubkey, permissions: ['svm'], expiryUnix, possessionProof: proof,
});
const messages = linkAuthenticatorMsgs({
  registerMsg, rules: [{ id: 'phantom', enabled: true, perTxLimit: 5_000_000n, dailyLimit: 20_000_000n }],
});
// sign and broadcast `messages` in one hybrid-signed transaction from qor1
```

**Failed executions.** From chain v3.2.8 a `MsgExecuteEVM` / `MsgExecuteCosmos`
that is authorised but then fails (spending rule, call policy, a reverted call)
returns `success=false` inside a transaction with code 0, and the nonce is
consumed. Check every relayed result with
`assertAuthenticatorExecutionsSucceeded(deliverTxResponse)` (or read
`authenticatorExecutionResults`) instead of trusting the transaction code.

```js
import { buildPhantomExecuteEvm, buildPhantomExecuteCosmos } from "@qorechain/wallet-adapter";

// nonce = the linked key's authenticator sequence: a counter the chain keeps in
// its state per (account, linked key), 0 for a newly linked key and +1 after each
// execution the chain accepts. It is NOT the account's EVM nonce
// (eth_getTransactionCount). No query exposes it yet (one is planned); code 11
// (abstractaccount) means the value sent is not the chain's.
const evmMsg = await buildPhantomExecuteEvm({
  wallet: phantom, relayer: relayerAddr, chainId, account: qor1,
  to: "0x…", value: "100000000000000000" /* wei */, nonce,
  allowBlindSigning: true /* see "Blind signing" below */ });

const sendMsg = await buildPhantomExecuteCosmos({
  wallet: phantom, relayer: relayerAddr, chainId, account: qor1,
  to: "qor1…", amount: "250uqor", nonce: authSeq /* per-authenticator sequence */,
  allowBlindSigning: true });
// → hand each msg to your relayer; it broadcasts with its own hybrid-PQC signature.
```

**Blind signing (from 0.6.3).** When the network verifies the bare 32-byte digest,
these builders and `buildMetaMaskExecuteEvm` / `buildMetaMaskExecuteCosmos` ask the
wallet to sign something Phantom and MetaMask can show only as hex: the user cannot
see the recipient, amount or calldata. In that case the builders refuse unless the
caller passes `allowBlindSigning: true`. Pass it only after your own screen has
shown the user the decoded action (recipient, value or amount, calldata, nonce) the
digest is built from. Where the network verifies the readable authorization (below),
the wallet shows the action as text and no opt-in is needed.

Errors (codespace `abstractaccount`): `5` spending-limit, `6` session-key expired
(render "re-link"), `10` permission-denied, `11` replay. Fetch the live scope
taxonomy over REST: `GET /qorechain/abstractaccount/v1/permission_schema`.

**Key rotation** (`MsgRotatePQCKey`) — migrate a legacy chain-bridge key
(`shake256(mnemonic)`) to the canonical address-bound key of the SAME algorithm:

```js
import { rotatePqcKeyMsgFromMnemonic } from "@qorechain/wallet-adapter";
const { msg, oldKeypair } = rotatePqcKeyMsgFromMnemonic({ account: qor1, mnemonic, chainId });
// broadcast `msg` from the account, cosigned (hybrid) with `oldKeypair` (still the
// registered key until the rotation lands) — e.g. a QoreChainSigner whose pqc=oldKeypair.
```

For a **MetaMask / EVM** key use `registerEthAuthenticatorMsg` (link by 0x address) + `buildMetaMaskExecuteEvm` / `buildMetaMaskExecuteCosmos`. The key signs with `personal_sign` (EIP-191) and the chain recovers the address, so no raw public key is needed. Pass `rest`:

```js
const msg = await buildMetaMaskExecuteCosmos({
  provider: window.ethereum, address: "0x…", relayer: relayerAddr, chainId, account: qor1,
  to: "qor1…", amount: "250uqor", nonce: authSeq,
  rest: "https://api-testnet.qore.host" });
```

Networks differ in what the linked key signs. Where `aa-eth-sign-typed` is enabled
(the testnet today), it is a text the user can read in the wallet, and the bare
digest is refused:

```
QoreChain authorization v1
action: send
chain: qorechain-diana
account: qor1...
to: qor1...
amount: 250uqor
nonce: 0
digest: 0x...
```

Elsewhere it is the 32-byte digest. With `rest` the builder asks the network, signs
the form it verifies, and for `buildMetaMaskExecuteEvm` also picks `digestVersion`
when you do not set it. To decide yourself, pass `authorizationForm: "readable"` or
`"digest"` (`resolveAuthorizationForm` gives the network's answer). With neither,
the MetaMask builders throw. The Phantom builders take the same options and sign
the digest when neither is given. `authorizationText` returns the text, to show it
before the wallet opens.

#### EIP-712 instead of the text (MetaMask)

Where the readable form applies, a MetaMask key may sign the same fields as
EIP-712 typed data (`eth_signTypedData_v4`), which the wallet shows as a list of
named fields. Pass `readableFormat: "eip712"` (default `"text"`, personal_sign):

```js
const msg = await buildMetaMaskExecuteCosmos({
  provider: window.ethereum, address: "0x…", relayer: relayerAddr, chainId, account: qor1,
  to: "qor1…", amount: "250uqor", nonce: authSeq,
  rest: "https://api-testnet.qore.host", readableFormat: "eip712" });
```

The typed data: domain `{ name: "QoreChain", version: "1" }` (no `chainId`: the
chain id is a field of the message, so it signs on any EVM network the wallet is
on), primary type
`QoreChainAuthorization(string action,string chain,string account,string details,bytes32 digest)`,
where `details` is the detail lines joined by `"\n"`. `authorizationTypedData`
returns the payload and `authorizationTypedDataHash` the 32-byte hash the wallet
signs, both as the chain rebuilds them. Where the network verifies only the bare
digest, `readableFormat: "eip712"` throws and nothing is signed.

> **Requires QoreChain ≥ v3.1.85.** Auth sign-bytes (`evmAuthSignBytes`,
> `cosmosAuthSignBytes`) are rebuilt byte-for-byte from the chain and guarded by
> tests. A linked key given as a 33-byte secp256k1 public key (not a 0x address)
> always signs the digest, with a cosmos-style secp256k1 signer and not
> `personal_sign`.

## EVM authorisation window (chain ≥ v3.2.0) — REQUIRED before any EVM send

From v3.2.0 the EVM lane is no longer PQC-exempt. An EVM transaction is admitted
only from an account that **(a)** has a registered post-quantum key and **(b)**
has an **open, unexhausted authorisation window**. Live on `qorechain-diana`
since height 5,920,000; mainnet gets it at its upgrade height.

Why a window at all: MetaMask signs secp256k1 over an Ethereum transaction, cannot
attach a second signature, and does not implement `eth_signTransaction` — so an
ML-DSA-87 signature can never travel *with* an EVM transaction. It travels
*ahead* of it instead. The account opens a bounded window with a Cosmos-lane
message (which does carry the hybrid PQC signature), and the EVM lane then admits
only what that window covers. Inside a window, MetaMask and every other EVM tool
work unmodified. The nearest familiar shape is an ERC-20 approval.

**This package never opens a window for you.** It ships the building blocks —
composers, status query, refusal classifier — and a wallet is expected to show an
explicit authorisation step. Auto-opening on a failed send would hand back exactly
the property the window exists to create.

### 1. The refusal, as it actually arrives

```js
import { isEvmWindowRejection, EVM_WINDOW_REMEDIES } from "@qorechain/wallet-adapter";

try {
  await provider.request({ method: "eth_sendRawTransaction", params: [signed] });
} catch (err) {
  const kind = isEvmWindowRejection(err); // 'no-window' | 'exhausted' | 'invalid' | 'no-pqc-key' | null
  if (kind) showAuthorisationStep(kind, EVM_WINDOW_REMEDIES[kind]);
  else throw err;
}
```

A plain transfer from an unauthorised account comes back as:

```
account qor1… has no open EVM authorisation window; open one with
MsgOpenEVMWindow, signed on the Cosmos lane with the account's post-quantum key
```

The classifier reads **both** sources, because they do not both exist everywhere:
codespace `pqc` codes **26** (no window), **27** (exhausted), **28** (invalid), and
the chain's own **text** — over EVM JSON-RPC there is no codespace at all, the
refusal is just a nested broadcast error carrying that string, so the text is
matched first (including through `cause` / `data` / `details` / `shortMessage`).

`no-pqc-key` is a **separate kind on purpose.** The chain raises
"account qor1… has no registered post-quantum key" under the *same* code 26, and
opening a window cannot fix it — the remedy is `MsgRegisterPQCKeyV2` first. Only
the text tells those two states apart.

### 2. The explicit authorisation step — three limits, and what each one means

Show the user all three. They are not a formality; a stolen classical key is worth
exactly what an open window admits.

| Limit | Range | What it means to the user |
|---|---|---|
| `blocks` | 1 … **17280** | How long the authorisation lasts. An authorisation that never expires is a permanent downgrade to classical security. |
| `maxTxs` | 1 … **1000** | How many EVM transactions it admits. The bound a person can actually reason about: "I am about to make three sends." |
| `maxValue` | > 0, **uqor** | The total it admits — transferred value **plus the maximum fee** of each admitted transaction. |

Every field is **required**. The chain refuses a missing one rather than
defaulting it, and so does this package: a default here is a security parameter
chosen by whoever forgot it.

Start **conservative** — a window covering this one job, not the day:

```js
import { openEvmWindowMsg, fetchEvmWindow } from "@qorechain/wallet-adapter";

const msg = openEvmWindowMsg({
  sender: qor1,          // the bech32 form of the SAME unified account
  blocks: 300,           // ~5 min on diana (1.03 s), ~15 min on mainnet (3.1 s)
  maxTxs: 3,             // this job, not the session
  maxValue: "250000",    // 0.25 QOR in uqor — value + fee headroom, see the trap below
  nativeOnly: true,      // or allowedTargets: ["0x..."]; one of the two is required
});

// Ordinary Cosmos-lane message: it goes through the hybrid-signing path unchanged.
const txBytes = await signer.signHybrid({ messages: [msg], fee, sequence });
await broadcast(txBytes);
```

`closeEvmWindowMsg({ sender })` revokes it immediately (same block) — offer it as
"end authorisation" once the job is done, rather than letting it idle to expiry.

### 3. Reuse a live window; open a new one only when it is gone

Opening **replaces** any existing window and costs a transaction *and* a nonce, so
poll the status first. The query answers `200` with `found:false` when there is no
window, so it is safe to call on every screen:

```js
const w = await fetchEvmWindow({ rest, address: qor1 });
// { found, live, openedHeight, expiryHeight, maxTxs, usedTxs,
//   maxValue, usedValue, remainingBlocks, remainingTxs, remainingValue }

const needed = value + gasLimit * gasFeeCap;            // BigInt, uqor
const reusable = w.live && w.remainingTxs > 0n && w.remainingValue >= needed;
if (!reusable) await openAWindow();                     // explicit step, §2
```

Every numeric field is a **BigInt**, never a float. `maxValue`, `usedValue` and
`remainingValue` are `cosmos.Int` uqor amounts that routinely exceed 2^53, where
`Number` silently drops the low digits. `remainingBlocks` / `remainingTxs` /
`remainingValue` say *which* bound is closest to running out, which is what a
refused user needs to be told.

### The three traps

**1. Opening the window advances the EVM nonce.** QoreChain unifies the identity,
so the Cosmos sequence **is** the EVM nonce, and `MsgOpenEVMWindow` is an ordinary
Cosmos transaction from the same account. Measured on diana: nonce **2** before,
**3** after. So the order is, without exception:

> **open the window → then read the nonce → then sign the EVM transaction.**

Reading the nonce or signing first gives `nonce too low`, and the failure looks
nothing like a window problem, so it is easy to chase for an hour.

**2. `maxValue` bounds value *plus* the maximum fee** (gas limit × gas fee cap),
not just the amount sent. It has to: the holder of the classical key sets the gas
price, so a value-only bound would leave the account drainable through fees inside
an open window. Measured on diana, a **1,000 uqor** transfer with a 21,000 gas
limit at 112.5 gwei consumed **3,363 uqor** of the window — over three times the
amount sent. wei → uqor rounds **up**, so a stream of sub-uqor transfers cannot
drain a window that never appears to move. Size `maxValue` from
`value + gasLimit * gasFeeCap`, per transaction, and add headroom.

**3. Do not print "about 24 hours" for 17280 blocks.** The chain constant is
commented that way for 5 s blocks, but **no QoreChain network runs at 5 s**: diana
is at ~1.03 s (17280 blocks ≈ **5 hours**) and mainnet at ~3.1 s (≈ **15 hours**).
Say "up to 17280 blocks", or compute the duration from the network's own recent
block time.

### API

- `openEvmWindowMsg({ sender, blocks, maxTxs, maxValue, ...scope })` → `{ typeUrl, value }`,
  Any-encoded and byte-identical to the chain's own encoder — pass it straight to
  `QoreChainSigner#signHybrid` or `signHybridEth` in `messages`. Validates the
  bounds client-side first (`blocks` 1…17280, `maxTxs` 1…1000, `maxValue` > 0, all
  required, no floats), failing with a message that names the bound it broke.
  From 0.6.2 a scope is required: `nativeOnly: true` or a non-empty
  `allowedTargets`. A window that the classical key may use for any EVM call is
  built only with an explicit `unscoped: true` (and refused together with a scope).
- `closeEvmWindowMsg({ sender })` → `{ typeUrl, value }`. Effective in the same block.
- Optional scope (chain v3.2.8 adds the last three): `nativeOnly`, `allowedTargets`
  (0x recipients), `validators` (0x contracts whose signature check counts, such
  as an ERC-4337 entry point), `stakingValidators` (`qorvaloper...` the account
  may delegate or redelegate to through the window) and `ibcReceivers`
  (`"<source channel>/<receiver>"` for ICS-20). At most 16 entries each, checked
  by `validateEvmWindowScope`. From v3.2.8 the standard precompile methods are
  refused through a window unless a list admits them, and undelegating, voting
  and changing the withdraw address always need a post-quantum signed Cosmos
  transaction.
- `decodeEvmWindowMsg(msg)`: the inverse, for confirmation screens (includes the scope).
- `validateEvmWindowBounds({ blocks, maxTxs, maxValue })` — the same check on its
  own, for validating an authorisation form before building anything.
- `fetchEvmWindow({ rest, address, fetch? })` → the typed status above (BigInts).
- `parseEvmWindow(body)` — same parser, your own transport.
- `isEvmWindowRejection(errOrResult)` → `'no-window' | 'exhausted' | 'invalid' |
  'no-pqc-key' | null`. Codes 26/27/28 from any codespace other than `pqc` do not match.
- `EVM_WINDOW_REJECTION_KINDS`, `EVM_WINDOW_REMEDIES` (kind → what to tell the user),
  `MAX_EVM_WINDOW_BLOCKS` (`17280n`), `MAX_EVM_WINDOW_TXS` (`1000n`),
  `MSG_OPEN_EVM_WINDOW_TYPE_URL`, `MSG_CLOSE_EVM_WINDOW_TYPE_URL`, `EVM_WINDOW_QUERY_PATH`.

### Other v3.2.0 chain changes, for the record

Neither has a composer in this package, but both change behaviour for callers that
build these messages elsewhere:

- **`MsgSubmitBatch` is accepted only from the rollup's
  `SequencerConfig.SequencerAddress`**, falling back to `Creator` when no sequencer
  is set; anyone else gets `ErrUnauthorized` "%s may not settle batches for rollup
  %s". Batches must extend the chain by index and cannot overwrite an existing one.
  `MsgPauseRollup`, `MsgResumeRollup` and `MsgStopRollup` now require the creator.
- **x/ai's per-sender rate limit is enforced from v3.2.0** (it was declared but never
  applied before). The window is **30 blocks**, not a minute, despite the field being
  named `max_tx_per_minute` — ~31 s on diana, ~93 s on mainnet. A network born on this
  binary starts at the genesis default 10; an upgraded one sits at 600, because the
  upgrade handler raises it. **Read it** via `qorechain.ai.v1.Query/Config`; never
  assume either value.
