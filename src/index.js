// @qorechain/wallet-adapter
//
// Add QoreChain to any Cosmos wallet (Keplr, Leap, Cosmostation, …) and sign its
// PQC-required transactions WITHOUT any wallet-side changes.
//
// QoreChain's ante chain requires every Cosmos tx to carry a FIPS-204 ML-DSA-87
// hybrid signature in a tx-body extension option, in addition to the account's
// classical secp256k1 signature. The trick that makes this wallet-compatible:
// the wallet only ever produces a *standard SIGN_MODE_DIRECT* signature over the
// final body — and the PQC extension is baked into that body BEFORE the wallet
// signs it. So `wallet.signDirect(...)` works unmodified; the adapter does the
// ML-DSA part with @qorechain/pqc (standard, interoperable since the chain was
// migrated to the FIPS standards).
//
// Protocol (mirrors the chain's `tx pqc cosign`):
//   B0   = TxBody{messages, memo, timeoutHeight}            (no extension)
//   v    = resolveSignBytesVersion({chainId, rest})         // 'v1' | 'v2', per network
//   sigP = ML-DSA-87.sign( hybridSignBytes(v, chainId, B0, authInfoBytes) )
//   body = TxBody{...B0, extensionOptions:[PQCHybridSignature{1, sigP}]}
//   sigC = wallet.signDirect( SignDoc{body, authInfo, chainId, accountNumber} )
//   tx   = TxRaw{ body, authInfo, [sigC] }
//
// v1 = BE32(len b0) ‖ b0 ‖ BE32(len auth) ‖ auth
// v2 = "qorechain-pqc-hybrid-v2" ‖ BE64(len chainId) ‖ chainId ‖ v1-layout
// A network accepts exactly one form at a time; see ./signbytes.js.

import { mldsa, shake256 } from '@qorechain/pqc';
import { encodePqcHybridSignature, HYBRID_SIG_TYPE_URL, ALGORITHM_ML_DSA_87 } from './framing.js';
import { hybridSignBytes, resolveSignBytesVersion } from './signbytes.js';
import { rotationSignBytes, rotatePqcKeyMsg } from './authenticator.js';
import { normalizeFee } from './fee.js';
export { normalizeFee };
import {
  toExactBytes, SECP256K1_COMPRESSED_PUBKEY_LENGTH, ML_DSA_87_PUBLIC_KEY_LENGTH,
} from './bytes.js';
// PQC recovery codes: a second, random secret the classical key says nothing
// about, so the post-quantum half of the hybrid signature needs something the
// classical half does not have.
export {
  generatePqcRecoveryCode, pqcKeyFromRecoveryCode, isValidRecoveryCode,
  normalizeRecoveryCode, PQC_RECOVERY_CODE_PREFIX,
  pqcKeyFromSecret, pqcRecoveryCodeFromSecret,
} from './recovery.js';
export { encodePqcHybridSignature, HYBRID_SIG_TYPE_URL, ALGORITHM_ML_DSA_87 };
export { isWeakMlDsa87PublicKey, structureProbeSignatureMlDsa87 } from './key-structure.js';
// Per-network hybrid sign-bytes (v1 legacy / v2) + resolver + rejection detector.
export {
  HYBRID_SIGN_BYTES_V2_DOMAIN, SIGN_BYTES_V2_UPGRADE, SIGN_BYTES_V2_UPGRADES, LEGACY_SIGN_BYTES_CHAINS,
  hybridSignBytesV1, hybridSignBytesV2, hybridSignBytes,
  signBytesVersionFor, resolveSignBytesVersion, clearSignBytesCache,
  isHybridSignBytesRejection, PQC_SIGN_BYTES_V2_FEATURE, lookupProtocolFeature,
} from './signbytes.js';
// Phantom / any-ed25519-wallet support: drive the one unified account from Phantom.
export {
  base58Encode, base58Decode, SYSTEM_PROGRAM_ID, systemTransferData,
  authSignBytes, authSignBytesV3, resolveSvmAuthVersion, SVM_AUTH_CHAIN_BOUND_FEATURE,
  buildPhantomSvmEnvelope, buildPhantomTransfer, registerAuthenticatorMsg,
} from './phantom.js';
// Unified wallet generation: one eth-native key → cosmos/evm/svm addresses + PQC key.
export {
  generateQoreWallet, walletFromMnemonic, walletFromSeed, addressesFrom20, qoreAddresses,
} from './wallet.js';
// eth-native (eth_secp256k1) Cosmos signing — classical (register) + hybrid (PQC).
export {
  signClassicalEth, signHybridEth, ETHSECP256K1_PUBKEY_TYPE,
} from './sign-eth.js';
// First registration of an account's ML-DSA-87 key, with its proof of possession.
export {
  registerPqcKeyMsg, signPqcProofOfPossession, pqcProofOfPossessionSignBytes,
  MSG_REGISTER_PQC_KEY_V2_TYPE_URL, PQC_PROOF_OF_POSSESSION_DOMAIN,
} from './register.js';
// v3.1.85 authenticator lanes (EVM + Native/Cosmos) + PQC key rotation.
export {
  evmAuthSignBytes, evmAuthSignBytesV2, resolveEvmAuthDigestVersion, AA_HARDENING_FEATURE, cosmosAuthSignBytes, rotationSignBytes,
  executeEvmMsg, executeCosmosMsg, revokeAuthenticatorMsg, rotatePqcKeyMsg,
  buildPhantomExecuteEvm, buildPhantomExecuteCosmos,
  AUTHORIZATION_TEXT_HEADER, AA_ETH_SIGN_READABLE_FEATURE, AA_ED25519_SIGN_READABLE_FEATURE,
  authorizationText, cosmosAuthorizationView, evmAuthorizationView, formatWeiAsQor, resolveAuthorizationForm,
  authorizationDetailsText, authorizationTypedData, authorizationTypedDataHash,
  AUTHORIZATION_TYPED_DOMAIN_NAME, AUTHORIZATION_TYPED_DOMAIN_VERSION, AUTHORIZATION_TYPED_PRIMARY_TYPE,
  registerEthAuthenticatorMsg, buildMetaMaskExecuteEvm, buildMetaMaskExecuteCosmos,
  rotatePqcKeyMsgFromMnemonic, derivePqcLegacy,
  authenticatorExecutionResults, assertAuthenticatorExecutionsSucceeded,
} from './authenticator.js';
// Chain v3.2.8 key linking: possession proof + spending rule.
export {
  AUTHENTICATOR_LINK_DOMAIN, VALUE_PERMISSIONS, authenticatorLinkMessage,
  phantomPossessionProof, metaMaskPossessionProof, requirePossessionProof,
  spendingRuleBoundsEveryDenom, movesValue, updateSpendingRulesMsg, linkAuthenticatorMsgs,
} from './authenticator-link.js';
// v3.2.0 EVM-lane authorisation window: composers + status query + classifier.
// Building blocks only — nothing here opens a window by itself.
export {
  MSG_OPEN_EVM_WINDOW_TYPE_URL, MSG_CLOSE_EVM_WINDOW_TYPE_URL,
  MAX_EVM_WINDOW_BLOCKS, MAX_EVM_WINDOW_TXS, EVM_WINDOW_QUERY_PATH,
  openEvmWindowMsg, closeEvmWindowMsg, decodeEvmWindowMsg, validateEvmWindowBounds,
  validateEvmWindowScope, MAX_EVM_WINDOW_TARGETS, MAX_IBC_RECEIVER_LEN,
  fetchEvmWindow, parseEvmWindow,
  isEvmWindowRejection, EVM_WINDOW_REJECTION_KINDS, EVM_WINDOW_REMEDIES,
} from './evm-window.js';
// QoreX: the wallet signs and broadcasts dApp-composed QoreChain messages. A
// page cannot build a QoreChain transaction itself — only the wallet holds the
// ML-DSA key the chain requires — so send messages, not a SignDoc.
export {
  QOREX_SIGN_AND_BROADCAST, QOREX_CHAIN_IDS, QOREX_REFUSED_TYPE_URLS,
  QOREX_MAX_MESSAGES, QOREX_MAX_MEMO_BYTES, QOREX_MIN_GAS_LIMIT, QOREX_MAX_GAS_LIMIT,
  getQorexNative, hasQorexSignAndBroadcast, connectQorex,
  validateQorexRequest, qorexSignAndBroadcast, isQorexRejection,
} from './qorex.js';
export {
  toExactBytes, SECP256K1_COMPRESSED_PUBKEY_LENGTH, ML_DSA_87_PUBLIC_KEY_LENGTH, ML_DSA_87_SIGNATURE_LENGTH,
} from './bytes.js';
import { TxBody, AuthInfo, TxRaw, SignerInfo, ModeInfo, Fee } from 'cosmjs-types/cosmos/tx/v1beta1/tx.js';
import { SignMode } from 'cosmjs-types/cosmos/tx/signing/v1beta1/signing.js';
import { SignDoc } from 'cosmjs-types/cosmos/tx/v1beta1/tx.js';
import { PubKey } from 'cosmjs-types/cosmos/crypto/secp256k1/keys.js';


// WITHDRAWN in 0.3.0. A dApp should not hold the account's ML-DSA key: sign
// through QoreX (qorexSignAndBroadcast). An account that registered a key with
// this function should rotate it with rotateFromLegacyWalletKey. Security details
// will be published separately.
export async function derivePqcKeyFromWallet() {
  throw new Error(
    'derivePqcKeyFromWallet was withdrawn in @qorechain/wallet-adapter 0.3.0. ' +
      'Sign through QoreX instead (qorexSignAndBroadcast), which holds the ML-DSA key itself. ' +
      'If an account already registered a key with it, rotate that key with rotateFromLegacyWalletKey.',
  );
}

// The withdrawn derivation, kept private. Its only caller is
// rotateFromLegacyWalletKey below, which never lets the secret key out.
async function legacyWalletSignatureKey(wallet, chainId, address, domain) {
  const { signature } = await wallet.signArbitrary(chainId, address, domain);
  const sigBytes =
    typeof signature === 'string' ? Uint8Array.from(Buffer.from(signature, 'base64')) : signature;
  return mldsa.keygen(shake256(sigBytes, 32));
}

function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * Rotate an account OFF a PQC key minted by the withdrawn derivePqcKeyFromWallet,
 * onto `newKeypair`. Returns a MsgRotatePQCKey ready to broadcast from the
 * account; it never returns the old secret key.
 *
 * It refuses unless the key it re-derives is exactly `registeredPublicKey` — the
 * key the chain holds for this account. So it can move an account off a weak key
 * but cannot be used to create one: for any account that never registered a key
 * this way, it produces nothing.
 *
 * The new key must come from somewhere that does not depend on the classical
 * key — QoreX, or a recovery code — or the rotation just swaps one recoverable
 * key for another.
 *
 * @param {object} p
 * @param {object} p.wallet   Keplr-like: signArbitrary(chainId, address, data)
 * @param {string} p.chainId  the network the key was minted for (the signature was
 *                            not chain-bound, so this only matters to the wallet)
 * @param {string} p.address  the account's qor1… address
 * @param {Uint8Array|string} p.registeredPublicKey  the key the chain reports for it
 * @param {{publicKey: Uint8Array, secretKey: Uint8Array}} p.newKeypair
 * @param {number} [p.algorithmId=1]  ML-DSA-87
 * @param {string} p.rotationChainId  the chain id the rotation is broadcast on
 */
export async function rotateFromLegacyWalletKey({
  wallet,
  chainId,
  address,
  registeredPublicKey,
  newKeypair,
  algorithmId = 1,
  rotationChainId = chainId,
  domain = 'qorechain:pqc:v1',
} = {}) {
  if (!registeredPublicKey) {
    throw new Error(
      'rotateFromLegacyWalletKey: registeredPublicKey is required — read it from the chain ' +
        '(/qorechain/pqc/v1/account/{address}, and check `found`, not the HTTP status)',
    );
  }
  if (!newKeypair?.publicKey || !newKeypair?.secretKey) {
    throw new Error('rotateFromLegacyWalletKey: newKeypair { publicKey, secretKey } is required');
  }
  const registered = toExactBytes(registeredPublicKey, ML_DSA_87_PUBLIC_KEY_LENGTH, 'registeredPublicKey');
  const legacy = await legacyWalletSignatureKey(wallet, chainId, address, domain);
  if (!sameBytes(legacy.publicKey, registered)) {
    throw new Error(
      "rotateFromLegacyWalletKey: this account's registered PQC key was not minted by the " +
        'withdrawn wallet-signature derivation, so there is nothing to rotate away from here',
    );
  }
  const newPub = toExactBytes(newKeypair.publicKey, ML_DSA_87_PUBLIC_KEY_LENGTH, 'newKeypair.publicKey');
  if (sameBytes(newPub, legacy.publicKey)) {
    throw new Error('rotateFromLegacyWalletKey: the new key must differ from the legacy key');
  }
  const message = new TextEncoder().encode(
    rotationSignBytes(rotationChainId, algorithmId, address, legacy.publicKey, newPub),
  );
  const msg = rotatePqcKeyMsg({
    sender: address,
    oldPublicKey: legacy.publicKey,
    newPublicKey: newPub,
    oldSignature: mldsa.sign(legacy.secretKey, message),
    newSignature: mldsa.sign(newKeypair.secretKey, message),
  });
  legacy.secretKey.fill(0); // the old secret does not outlive this call
  return msg;
}

export class QoreChainSigner {
  // wallet: a Keplr-like object exposing signDirect(chainId, signer, signDoc) and
  //         (optionally) signArbitrary(...). pqc: { publicKey, secretKey } ML-DSA-87.
  // rest:   the network's LCD URL; needed to auto-resolve the sign-bytes form on
  //         qorechain-vladi / qorechain-diana.
  // signBytesVersion: 'auto' (default) | 'v1' | 'v2'.
  // fetch:  optional fetch implementation for the resolver (defaults to globalThis.fetch).
  constructor({ wallet, chainId, address, pubkeySecp256k1, accountNumber, pqc, rest, signBytesVersion = 'auto', fetch }) {
    // Normalised here because cosmjs-types' encoder walks a STRING character by
    // character into the bytes field and produces a broken AuthInfo without
    // complaint. walletFromMnemonic().pubkey is a hex string.
    pubkeySecp256k1 = toExactBytes(pubkeySecp256k1, SECP256K1_COMPRESSED_PUBKEY_LENGTH, 'pubkeySecp256k1');
    Object.assign(this, { wallet, chainId, address, pubkeySecp256k1, accountNumber, pqc, rest, signBytesVersion });
    if (fetch) this.fetch = fetch;
  }

  _resolve(signBytesVersion, forceRefresh = false) {
    return resolveSignBytesVersion({
      chainId: this.chainId, rest: this.rest,
      signBytesVersion: signBytesVersion ?? this.signBytesVersion ?? 'auto',
      forceRefresh,
      ...(this.fetch ? { fetch: this.fetch } : {}),
    });
  }

  // Re-ask the network (bypassing the cache) which form it verifies. Call this
  // after a broadcast is refused with isHybridSignBytesRejection(err), then sign
  // again and broadcast once more. With an explicit version it returns that version.
  async refreshSignBytesVersion() {
    return this._resolve(undefined, true);
  }

  // Build + hybrid-sign + return TxRaw bytes ready to broadcast. The returned
  // Uint8Array also carries `.signBytesVersion` ('v1' | 'v2'), the form used.
  // `signBytesVersion` overrides the signer's setting for this call.
  // `fee`: a cosmjs StdFee ({ amount, gas }) or a protobuf Fee ({ amount,
  // gasLimit }); a fee with no positive gas limit throws unless `forSimulation`.
  async signHybrid({ messages, fee, memo = '', sequence, timeoutHeight = 0n, signBytesVersion, forSimulation = false }) {
    const protoFee = normalizeFee(fee, { forSimulation });
    const version = await this._resolve(signBytesVersion);

    // 1. AuthInfo: single DIRECT signer (secp256k1) + fee.
    const pubAny = {
      typeUrl: '/cosmos.crypto.secp256k1.PubKey',
      value: PubKey.encode(PubKey.fromPartial({ key: this.pubkeySecp256k1 })).finish(),
    };
    const authInfo = AuthInfo.fromPartial({
      signerInfos: [SignerInfo.fromPartial({
        publicKey: pubAny,
        modeInfo: ModeInfo.fromPartial({ single: { mode: SignMode.SIGN_MODE_DIRECT } }),
        sequence: BigInt(sequence),
      })],
      fee: Fee.fromPartial(protoFee),
    });
    const authInfoBytes = AuthInfo.encode(authInfo).finish();

    // 2. B0 = body without the PQC extension.
    const b0 = TxBody.encode(TxBody.fromPartial({ messages, memo, timeoutHeight })).finish();

    // 3. ML-DSA-87 sign the hybrid sign-bytes in the form this network verifies.
    const pqcSig = mldsa.sign(this.pqc.secretKey, hybridSignBytes(version, this.chainId, b0, authInfoBytes));

    // 4. body WITH the PQC hybrid extension.
    const bodyWithExt = TxBody.encode(TxBody.fromPartial({
      messages, memo, timeoutHeight,
      extensionOptions: [{ typeUrl: HYBRID_SIG_TYPE_URL, value: encodePqcHybridSignature(ALGORITHM_ML_DSA_87, pqcSig) }],
    })).finish();

    // 5. Classical secp256k1 signature from the wallet over the final SignDoc.
    const signDoc = SignDoc.fromPartial({
      bodyBytes: bodyWithExt, authInfoBytes, chainId: this.chainId, accountNumber: BigInt(this.accountNumber),
    });
    const { signature } = await this.wallet.signDirect(this.chainId, this.address, {
      bodyBytes: bodyWithExt, authInfoBytes, chainId: this.chainId, accountNumber: BigInt(this.accountNumber),
    });
    const classicalSig = typeof signature.signature === 'string'
      ? Uint8Array.from(Buffer.from(signature.signature, 'base64')) : signature.signature;

    // 6. Assemble TxRaw.
    const txRaw = TxRaw.encode(TxRaw.fromPartial({
      bodyBytes: bodyWithExt, authInfoBytes, signatures: [classicalSig],
    })).finish();
    txRaw.signBytesVersion = version;
    return txRaw;
  }
}

// Keplr chain-registration descriptor for QoreChain (pass to keplr.experimentalSuggestChain).
export function qoreChainInfo({ chainId = 'qorechain-diana', rpc, rest } = {}) {
  return {
    chainId, chainName: 'QoreChain', rpc, rest,
    bip44: { coinType: 118 },
    bech32Config: {
      bech32PrefixAccAddr: 'qor', bech32PrefixAccPub: 'qorpub',
      bech32PrefixValAddr: 'qorvaloper', bech32PrefixValPub: 'qorvaloperpub',
      bech32PrefixConsAddr: 'qorvalcons', bech32PrefixConsPub: 'qorvalconspub',
    },
    currencies: [{ coinDenom: 'QOR', coinMinimalDenom: 'uqor', coinDecimals: 6 }],
    feeCurrencies: [{
      coinDenom: 'QOR', coinMinimalDenom: 'uqor', coinDecimals: 6,
      // MUST be >= the chain's feemarket min_gas_price (0.1 uqor/gas). A lower
      // value (e.g. 0.001) makes wallets build txs the fee floor rejects.
      gasPriceStep: { low: 0.1, average: 0.15, high: 0.25 },
    }],
    stakeCurrency: { coinDenom: 'QOR', coinMinimalDenom: 'uqor', coinDecimals: 6 },
    features: ['cosmwasm'],
  };
}

// EIP-3085 `wallet_addEthereumChain` params for QoreChain's EVM, for MetaMask &
// any EIP-1193 wallet. IMPORTANT: the EVM native currency is the 18-decimal
// `aqor` view of QOR (1 QOR = 1e18 aqor = 1e6 uqor; the EVM lane scales the
// 6-decimal bank denom by 1e12). nativeCurrency.decimals MUST be 18 here — do
// NOT copy the 6 from the Cosmos `uqor` currency, or balances render 1e12x off.
export function qoreEvmChainParams({ evmChainId = 9800, rpcUrl, wsUrl, explorerUrl, testnet = true } = {}) {
  if (!rpcUrl) throw new Error('qoreEvmChainParams: rpcUrl is required');
  return {
    chainId: '0x' + Number(evmChainId).toString(16), // 9800 -> 0x2648, 9801 -> 0x2649
    chainName: testnet ? 'QoreChain Testnet' : 'QoreChain',
    nativeCurrency: { name: 'QORE', symbol: 'QOR', decimals: 18 },
    rpcUrls: wsUrl ? [rpcUrl, wsUrl] : [rpcUrl],
    blockExplorerUrls: explorerUrl ? [explorerUrl] : [],
  };
}

// One-call helper: prompt an EIP-1193 wallet (MetaMask) to add QoreChain's EVM.
export async function addQoreEvmToWallet(provider, opts) {
  return provider.request({ method: 'wallet_addEthereumChain', params: [qoreEvmChainParams(opts)] });
}
