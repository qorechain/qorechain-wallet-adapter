# Changelog

## [0.6.4] - 2026-12-22

### Fixed

- `signHybridEth`, `signClassicalEth` and `QoreChainSigner#signHybrid` read
  the gas limit only from `fee.gasLimit`, so a cosmjs `StdFee`
  (`{ amount, gas: "300000" }`) was signed with gas limit 0 and the node
  refused it ("out of gas"). They now take `gas` or `gasLimit` (decimal
  string, safe integer or bigint), and throw when neither gives a positive
  integer, or when both are set and differ. Nothing is signed in that case.

### Added

- `normalizeFee(fee, { forSimulation? })`: the protobuf `Fee` fields for a
  cosmjs `StdFee` or a protobuf `Fee`.
- `forSimulation` on the three sign paths: allows a zero gas limit, for bytes
  that are only simulated.
- EIP-712 form of the readable authorization for MetaMask-linked keys:
  `authorizationTypedData` (the `eth_signTypedData_v4` payload),
  `authorizationTypedDataHash`, `authorizationDetailsText` and the constants
  `AUTHORIZATION_TYPED_DOMAIN_NAME`, `AUTHORIZATION_TYPED_DOMAIN_VERSION`,
  `AUTHORIZATION_TYPED_PRIMARY_TYPE`. Tested against the chain's vectors.
- `buildMetaMaskExecuteEvm` / `buildMetaMaskExecuteCosmos` take
  `readableFormat: 'text' | 'eip712'` (default `'text'`, personal_sign).
  `'eip712'` signs with `eth_signTypedData_v4` where the network asks for the
  readable form, and throws (nothing signed) where it verifies only the digest.

### Behaviour changes

- A fee with no usable gas limit now throws instead of being signed with gas
  limit 0. Such a transaction was always refused by the node, so only callers
  that built bytes on purpose with gas 0 (for simulation) need to pass
  `forSimulation: true`.
- Public keys with an invalid structure are refused: `registerPqcKeyMsg` and
  `rotatePqcKeyMsg` throw for an ML-DSA-87 public key whose public vector is not
  the shape an honest key generation produces, as the network does. New helpers
  `isWeakMlDsa87PublicKey` and `structureProbeSignatureMlDsa87`. Keys from a
  normal key generation always pass.

## [0.6.3] - 2026-12-15

### Added

- Readable authorizations for linked keys: `authorizationText`,
  `cosmosAuthorizationView`, `evmAuthorizationView`, `resolveAuthorizationForm`.
  The wallet shows the action, the account, the recipient and the amount.
- The execute builders take `rest` (ask the network which form it verifies) or
  `authorizationForm: 'readable' | 'digest'`. With `rest` and no `digestVersion`,
  the EVM builders also read the digest version from the network.

### Changed

- `validateQorexRequest` refuses an authz `MsgGrant` whose `GenericAuthorization`
  grants `MsgGrant` or `MsgExec`, directly or inside `MsgExec` at any depth: the
  grantee could re-grant or wrap any message for the account, refused ones
  included.
- `openEvmWindowMsg` requires a scope: `nativeOnly: true` or a non-empty
  `allowedTargets`. A window the classical key may use for any EVM call is built
  only with an explicit `unscoped: true` (refused together with a scope). Callers
  that opened windows without a scope must now choose one.
- `buildPhantomExecuteEvm`, `buildPhantomExecuteCosmos`, `buildMetaMaskExecuteEvm`
  and `buildMetaMaskExecuteCosmos`, when the network verifies the bare 32-byte
  digest (which the wallet can show only as hex), refuse unless the caller passes
  `allowBlindSigning: true` after showing the user the decoded action itself.
  The readable authorization needs no opt-in.
- `buildMetaMaskExecuteEvm` and `buildMetaMaskExecuteCosmos` need `rest` or
  `authorizationForm` and throw without them: the testnet verifies the readable
  form and refuses the bare digest, other networks verify the digest.
- `buildPhantomExecuteCosmos` and `buildMetaMaskExecuteCosmos` drop leading zeros
  from `amount`, as the chain does.

## [0.6.2] - 2026-12-11

### Added

- `registerPqcKeyMsg` builds `MsgRegisterPQCKeyV2` with its proof of possession,
  and `signPqcProofOfPossession` / `pqcProofOfPossessionSignBytes` for a key held
  elsewhere. The testnet refuses a registration without the proof, and the older
  `MsgRegisterPQCKey`.

### Changed

- The README examples register the key through `registerPqcKeyMsg`.

## [0.6.1] - 2026-11-19

### Changed

- The hybrid sign-bytes form and the `MsgExecuteEVM` digest version are read
  from the network's protocol feature switches first (`pqc-sign-bytes-v2`,
  `abstractaccount-hardening`), with the applied upgrade plan as the fallback
  only when the switch list is not served. A network error stops with a clear
  error instead of falling back silently.

### Fixed

- `walletFromSeed` refuses a recovery code that encodes the seed itself: the
  PQC key would otherwise follow from the classical key.
- The canonical PQC derivation used by `rotatePqcKeyMsgFromMnemonic` resolves
  the account to its lower-case `qor1` form (a `0x` address is accepted) and
  reads the phrase in one form (NFKD, lower case, single spaces), checked against
  the English wordlist. A mistyped phrase is refused (`invalid mnemonic`).

## [0.6.0] - 2026-11-12

Support for chain v3.2.8 (the testnet `qorechain-diana` runs it from 12 November
2026).

### Added

- `authSignBytesV3`: the chain-bound SVM authorisation digest (domain
  `qorechain-svm-auth-v3`, chain id length-framed) that a network verifies once
  it enables the protocol feature `svm-relayed-chain-bound`.
- `resolveSvmAuthVersion({ rest })` reads the network's protocol features and
  returns `'v3'` or `'v2'`; it throws when the list cannot be read.

- Chain v3.2.8 key linking: `authenticatorLinkMessage`, `phantomPossessionProof`,
  `metaMaskPossessionProof`, `spendingRuleBoundsEveryDenom`,
  `updateSpendingRulesMsg` and `linkAuthenticatorMsgs` (the spending rule and the
  link in one transaction).
- `authenticatorExecutionResults` / `assertAuthenticatorExecutionsSucceeded`: read
  `success=false` from `MsgExecuteEVM` / `MsgExecuteCosmos` inside a code 0
  transaction (chain v3.2.8).
- `openEvmWindowMsg` takes the window scope: `nativeOnly`, `allowedTargets`, and
  from chain v3.2.8 `validators`, `stakingValidators`, `ibcReceivers`;
  `decodeEvmWindowMsg` returns them; `validateEvmWindowScope` checks them.

- The QoreX request check also refuses an authz `MsgGrant` whose
  `GenericAuthorization` names a message it refuses (directly and inside
  `MsgExec`), as QoreX does, and a `MsgGrant` it cannot decode.

### Changed (breaking)

- `registerAuthenticatorMsg` / `registerEthAuthenticatorMsg` require
  `possessionProof` (chain v3.2.8 refuses a link without it).
- `decodeEvmWindowMsg` returns the scope fields (empty lists and
  `nativeOnly: false` when absent).
- `buildPhantomSvmEnvelope` / `buildPhantomTransfer` now choose the form to
  sign: pass `rest` and `chainId`, or `svmAuthVersion: 'v2' | 'v3'`. Without
  either they throw instead of signing a form the network may refuse.

## [0.5.0] - 2026-11-11

### Changed (breaking)

- `walletFromSeed(seed, opts)` now needs a second, independent secret for the
  account's PQC key: `{ recoveryCode }` (a QRC1 recovery code) or
  `{ pqcSecret }` (32 random bytes). `{ legacySeedDerivation: true }` keeps the
  previous derivation, only to recover the PQC key of an account created before
  0.5.0 so you can rotate it (`MsgRotatePQCKey`) to a key from a recovery code;
  never use it for new accounts. A PQC secret equal to the seed is refused.
  Mnemonic wallets are unchanged.
- `validateQorexRequest` / `qorexSignAndBroadcast` refuse, directly and inside
  authz `MsgExec`, the same messages QoreX keeps to its own screens:
  `MsgRegisterKEMKey`, `MsgRemoveKEMKey`, `MsgRegisterPQCMultisig`,
  `MsgRegisterAuthenticator`, `MsgRevokeAuthenticator`, `MsgUpdateSpendingRules`,
  `MsgCreateAbstractAccount`, `MsgOpenEVMWindow`, `MsgCloseEVMWindow`,
  `MsgAuthorizeEVMDelegation` and `MsgClearEVMDelegation`.

### Added

- `pqcKeyFromSecret` and `pqcRecoveryCodeFromSecret`.

Security details will be published separately.

### Migrating from 0.4

```js
// before
const w = await walletFromSeed(seed);
// after: keep a recovery code next to the seed
const recoveryCode = await generatePqcRecoveryCode();
const w = await walletFromSeed(seed, { recoveryCode });
```

## [0.4.0] — 2026-10-20

Client support for chain v3.2.3 (applied on mainnet at height 3,662,051).

### Added

- `evmAuthSignBytesV2`: the `MsgExecuteEVM` digest from chain v3.2.3, which also
  binds the call's gas limit (must be non-zero). `resolveEvmAuthDigestVersion`
  returns the form the network verifies (`v2` once it has applied v3.2.3), and
  `buildPhantomExecuteEvm` / `buildMetaMaskExecuteEvm` take
  `digestVersion: 'v1' | 'v2'` (default `'v1'`).

### Changed

- `qorexSignAndBroadcast` / `validateQorexRequest` now accept authz `MsgExec`,
  as QoreX does. The adapter decodes it and still refuses PQC key-management
  messages inside it at any depth; a `MsgExec` that cannot be decoded is
  refused.

### Changed

- Depends on `@qorechain/pqc ^0.2.1`. The `^0.1.1` range never resolved 0.2.x.

### Deprecated

- The legacy `shake256(mnemonic)` PQC derivation for new keys:
  `rotatePqcKeyMsgFromMnemonic` refuses it as the new key, as the chain CLI does.
  Rotating away from an existing legacy key still works.

### Fixed

- Documentation of the `MsgExecuteEVM` nonce, in the code and the README: it is
  the linked key's authenticator sequence, not the account's EVM nonce.

## [0.3.0] - 2026-10-14

### Removed

- **`derivePqcKeyFromWallet` is withdrawn and now throws.** A dApp should not hold
  the account's ML-DSA key: send messages through QoreX (`qorexSignAndBroadcast`).
  Accounts that registered a key with it should rotate it with
  `rotateFromLegacyWalletKey`. Security details will be published separately.

### Added

- **PQC recovery codes** — `generatePqcRecoveryCode`, `pqcKeyFromRecoveryCode`,
  `isValidRecoveryCode`, `normalizeRecoveryCode`. A random 256-bit secret held by
  the user, formatted `QRC1-` + Crockford base32 with a 24-bit checksum and bound
  to the account address.
- **`rotateFromLegacyWalletKey`** — builds a `MsgRotatePQCKey` to move an account
  off a key registered with the withdrawn function. It never returns the old key.
- **QoreX** — `qorexSignAndBroadcast` and helpers: a dApp sends QoreChain
  messages and QoreX builds, signs and broadcasts them, with bounds checked
  locally.
- **EVM authorisation window** (chain v3.2.0) — `openEvmWindowMsg`,
  `closeEvmWindowMsg`, `fetchEvmWindow`, `isEvmWindowRejection`.
- **`toExactBytes`** — decodes bytes, a byte array, hex or base64 to an exact
  length, or throws.

### Fixed

- Public keys and signatures are now normalised strictly before encoding:
  `QoreChainSigner` and `rotatePqcKeyMsg` refuse anything that is not the exact
  size instead of coercing it.
- Hybrid sign-bytes: both v2 upgrade plan names are recognised, per network.

### Upgrading

`derivePqcKeyFromWallet` throws. Move signing to QoreX, and rotate any key it
registered.
