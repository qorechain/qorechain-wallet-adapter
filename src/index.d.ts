export const HYBRID_SIG_TYPE_URL: string;
export const ALGORITHM_ML_DSA_87: number;

// --- Unified wallet generation (one eth-native key → qor1 / 0x / svm) ---
export interface PqcKeypair { publicKey: Uint8Array; secretKey: Uint8Array; }
export interface QoreAddresses {
  addressBytes: Uint8Array;
  cosmos: string; // qor1… (bech32)
  evm: string;    // 0x… (EIP-55)
  svm: string;    // base58
}
export interface QoreWallet extends QoreAddresses {
  mnemonic: string | null;
  privateKey: string; // 0x-hex, 32 bytes
  pubkey: string;     // 0x-hex, 33-byte compressed secp256k1
  pqc: PqcKeypair;    // ML-DSA-87 (Dilithium-5)
}
export function generateQoreWallet(strength?: number): Promise<QoreWallet>;
export function walletFromMnemonic(mnemonic: string): Promise<QoreWallet>;
/**
 * Where the seed-path wallet gets its ML-DSA-87 key. Pass exactly one: a
 * recovery code, 32 raw bytes of independent secret entropy, or the pre-0.5.0
 * derivation (only to recover an older account's key so it can be rotated with
 * MsgRotatePQCKey; never for new accounts).
 */
export type WalletFromSeedOptions =
  | { recoveryCode: string; pqcSecret?: never; legacySeedDerivation?: false }
  | { pqcSecret: Uint8Array; recoveryCode?: never; legacySeedDerivation?: false }
  | { legacySeedDerivation: true; recoveryCode?: never; pqcSecret?: never };
/** The unified wallet for a 32-byte seed; throws unless exactly one PQC option is given. */
export function walletFromSeed(seed: Uint8Array | string, opts: WalletFromSeedOptions): Promise<QoreWallet>;
export function addressesFrom20(addr20: Uint8Array): QoreAddresses;
export function qoreAddresses(opts: { cosmos?: string; evm?: string; hex?: string }): QoreAddresses;

// --- Fees ---
/** A cosmjs StdFee or a protobuf Fee. Gas may be a decimal string, a safe integer or a bigint. */
export interface FeeInput {
  amount?: Array<{ denom: string; amount: string }>;
  /** cosmjs StdFee field. */
  gas?: string | number | bigint;
  /** protobuf Fee field. When both are set they must be equal. */
  gasLimit?: string | number | bigint;
  payer?: string;
  granter?: string;
}
/**
 * The protobuf Fee fields for any FeeInput. Throws when the fee has no
 * positive integer gas limit (0 is allowed only with forSimulation).
 */
export function normalizeFee(fee: FeeInput, opts?: { forSimulation?: boolean }): { amount: Array<{ denom: string; amount: string }>; gasLimit: bigint; payer: string; granter: string };

// --- eth-native (eth_secp256k1) Cosmos signing (requires chain >= v3.1.83) ---
export const ETHSECP256K1_PUBKEY_TYPE: string;
export interface EthSignKey { privateKey: Uint8Array | string; pubkey: Uint8Array | string; pqc?: PqcKeypair; }
export interface EthSignArgs {
  key: EthSignKey;
  chainId: string;
  accountNumber: number | bigint;
  messages: Array<{ typeUrl: string; value: Uint8Array }>;
  /** A cosmjs StdFee ({ amount, gas }) or a protobuf Fee ({ amount, gasLimit }); see normalizeFee. */
  fee: FeeInput;
  sequence: number | bigint;
  memo?: string;
  timeoutHeight?: bigint;
  /** Allow a zero gas limit: bytes built only to simulate. Default false. */
  forSimulation?: boolean;
}
/** Classical-only eth_secp256k1 Cosmos tx (e.g. the bootstrap MsgRegisterPQCKeyV2). */
export function signClassicalEth(args: EthSignArgs): Promise<Uint8Array>;
/**
 * Hybrid eth_secp256k1 + ML-DSA-87 Cosmos tx (key.pqc required). Throws on a
 * legacy network when neither an explicit signBytesVersion nor `rest` is given.
 */
export function signHybridEth(args: EthSignArgs & { signBytesVersion?: SignBytesVersionOption; rest?: string; fetch?: typeof globalThis.fetch }): Promise<SignedTxBytes>;

// --- Registering an account's ML-DSA-87 key ---
export const MSG_REGISTER_PQC_KEY_V2_TYPE_URL: string;
export const PQC_PROOF_OF_POSSESSION_DOMAIN: string;
/** The bytes the key being registered signs to prove it is held. */
export function pqcProofOfPossessionSignBytes(p: { chainId: string; account: string; publicKey: Uint8Array | string; algorithmId?: number }): Uint8Array;
export function signPqcProofOfPossession(p: { chainId: string; account: string; pqc: PqcKeypair }): Uint8Array;
/** MsgRegisterPQCKeyV2 with its proof of possession; `value` is already encoded. */
export function registerPqcKeyMsg(p: {
  chainId: string; sender: string; pqc: { publicKey: Uint8Array | string; secretKey?: Uint8Array };
  ecdsaPubkey?: Uint8Array | string; keyType?: string; proofOfPossession?: Uint8Array | string;
}): { typeUrl: string; value: Uint8Array };

// --- EVM network descriptors (EIP-3085 / MetaMask) ---
export function qoreEvmChainParams(opts?: { evmChainId?: number; rpcUrl?: string; wsUrl?: string; explorerUrl?: string; testnet?: boolean }): any;
export function addQoreEvmToWallet(provider: any, opts?: any): Promise<any>;

// --- Phantom / any-ed25519-wallet support ---
export const SYSTEM_PROGRAM_ID: string;
export function base58Encode(bytes: Uint8Array): string;
export function base58Decode(str: string, size?: number): Uint8Array;
export function systemTransferData(lamports: number | bigint): Uint8Array;
export interface SvmAccountMeta { pubkey: string; isSigner: boolean; isWritable: boolean; }
export function authSignBytes(p: { programId: string; accounts: SvmAccountMeta[]; data: Uint8Array; recentBlockhashHex: string }): Promise<Uint8Array>;
export function authSignBytesV3(p: { chainId: string; programId: string; accounts: SvmAccountMeta[]; data: Uint8Array; recentBlockhashHex: string }): Promise<Uint8Array>;
/** The protocol feature that switches a network to v3 (chain-bound) SVM authorisation bytes. */
export const SVM_AUTH_CHAIN_BOUND_FEATURE: 'svm-relayed-chain-bound';
export type SvmAuthVersion = 'v2' | 'v3';
/** 'v3' when the network enables svm-relayed-chain-bound, 'v2' when it does not; throws when the feature list cannot be read. */
export function resolveSvmAuthVersion(p?: { rest?: string; svmAuthVersion?: SvmAuthVersion | 'auto'; fetch?: typeof fetch }): Promise<SvmAuthVersion>;
/** Signing options for the SVM envelope builders: `rest` is read when svmAuthVersion is 'auto' (the default); `chainId` is required for v3. */
export interface SvmAuthOptions { chainId?: string; rest?: string; svmAuthVersion?: SvmAuthVersion | 'auto'; fetch?: typeof fetch; }
export function buildPhantomSvmEnvelope(p: { wallet: any; programId?: string; accounts: SvmAccountMeta[]; data: Uint8Array; recentBlockhashHex: string } & SvmAuthOptions): Promise<any>;
export function buildPhantomTransfer(p: { wallet: any; fromSvmAddr: string; toSvmAddr: string; lamports: number | bigint; recentBlockhashHex: string } & SvmAuthOptions): Promise<any>;
/** From chain v3.2.8 `possessionProof` is required (phantomPossessionProof). */
export function registerAuthenticatorMsg(p: { owner: string; phantomPubkey: Uint8Array; permissions?: string[]; expiryUnix: number | bigint; label?: string; possessionProof: Uint8Array | number[] }): { typeUrl: string; value: any };
// --- Per-network hybrid PQC sign-bytes (v1 legacy / v2, chain v3.2.0 / testnet v3.1.98) ---
export type SignBytesVersion = 'v1' | 'v2';
export type SignBytesVersionOption = SignBytesVersion | 'auto';
export const HYBRID_SIGN_BYTES_V2_DOMAIN: 'qorechain-pqc-hybrid-v2';
/** Every upgrade plan name that switches a network to v2, most recent first. */
export const SIGN_BYTES_V2_UPGRADES: readonly ['v3.2.0', 'v3.1.98'];
/** The primary (current release) plan name. */
export const SIGN_BYTES_V2_UPGRADE: 'v3.2.0';
export const LEGACY_SIGN_BYTES_CHAINS: readonly string[];
/** v1: BE32(len b0) ‖ b0 ‖ BE32(len authInfo) ‖ authInfo. */
export function hybridSignBytesV1(b0: Uint8Array, authInfo: Uint8Array): Uint8Array;
/** v2: domain ‖ BE64(len chainId) ‖ chainId ‖ BE32(len b0) ‖ b0 ‖ BE32(len authInfo) ‖ authInfo. */
export function hybridSignBytesV2(chainId: string, b0: Uint8Array, authInfo: Uint8Array): Uint8Array;
/** Version-dispatching builder; `version` is required. */
export function hybridSignBytes(version: SignBytesVersion, chainId: string, b0: Uint8Array, authInfo: Uint8Array): Uint8Array;
/** Mirror of the chain's SignBytesVersionFor; pass the greatest applied height over SIGN_BYTES_V2_UPGRADES. The height is compared numerically ("0" → not applied). */
export function signBytesVersionFor(chainId: string, v2AppliedHeight: string | number | bigint | null | undefined): SignBytesVersion;
export function resolveSignBytesVersion(opts: {
  chainId: string;
  rest?: string;
  signBytesVersion?: SignBytesVersionOption;
  fetch?: typeof globalThis.fetch;
  ttlMs?: number;
  forceRefresh?: boolean;
}): Promise<SignBytesVersion>;
export function clearSignBytesCache(): void;
/** The protocol feature switch that moves a network to the v2 sign-bytes. */
export const PQC_SIGN_BYTES_V2_FEATURE: "pqc-sign-bytes-v2";
/**
 * Read one protocol feature switch: "enabled" / "disabled" when listed, "not-served" on HTTP 404/501,
 * an empty list or an unlisted switch. Throws when the network could not be asked.
 */
export function lookupProtocolFeature(opts: {
  rest: string;
  name: string;
  fetch?: typeof globalThis.fetch;
}): Promise<"enabled" | "disabled" | "not-served">;
/** True iff the error/result is the chain refusing the hybrid PQC signature (codespace "pqc", code 21). */
export function isHybridSignBytesRejection(errOrResult: unknown): boolean;
/** TxRaw bytes plus the sign-bytes form that was used. */
export type SignedTxBytes = Uint8Array & { signBytesVersion: SignBytesVersion };
export function encodePqcHybridSignature(algorithmId: number, sig: Uint8Array): Uint8Array;
/**
 * @deprecated WITHDRAWN in 0.3.0 — always throws. It derived the account's
 * ML-DSA-87 key from a wallet signature over a fixed public message, so any page
 * that obtained that signature, or anyone holding the classical key, rebuilt the
 * key. Sign through QoreX (`qorexSignAndBroadcast`) instead.
 */
export function derivePqcKeyFromWallet(...args: unknown[]): Promise<never>;

export function qoreChainInfo(opts?: { chainId?: string; rpc?: string; rest?: string }): any;
export class QoreChainSigner {
  constructor(opts: {
    wallet: any; chainId: string; address: string; pubkeySecp256k1: Uint8Array; accountNumber: number | bigint;
    pqc: { publicKey: Uint8Array; secretKey: Uint8Array };
    /** LCD URL; required to auto-resolve the sign-bytes form on qorechain-vladi / qorechain-diana. */
    rest?: string;
    /** Default 'auto'. */
    signBytesVersion?: SignBytesVersionOption;
    fetch?: typeof globalThis.fetch;
  });
  signHybrid(opts: { messages: any[]; fee: FeeInput; memo?: string; sequence: number | bigint; timeoutHeight?: bigint; signBytesVersion?: SignBytesVersionOption; forSimulation?: boolean }): Promise<SignedTxBytes>;
  /** Re-resolve bypassing the cache; returns the new form. */
  refreshSignBytesVersion(): Promise<SignBytesVersion>;
}

// --- v3.1.85 authenticator lanes (EVM + Native/Cosmos) + PQC key rotation (requires chain >= v3.1.85) ---
export interface PqcKeypairFull { publicKey: Uint8Array; secretKey: Uint8Array; }
/** 32-byte digest an authenticator signs to authorize a MsgExecuteEVM. */
export function evmAuthSignBytes(p: { chainId: string; account: string; pubkey: Uint8Array; to?: string; value?: string; data?: Uint8Array; nonce: number | bigint }): Promise<Uint8Array>;
/** The v2 MsgExecuteEVM digest (chain v3.2.3): binds gasLimit, which must be non-zero. */
export function evmAuthSignBytesV2(p: { chainId: string; account: string; pubkey: Uint8Array; to?: string; value?: string; data?: Uint8Array; nonce: number | bigint; gasLimit: number | bigint }): Promise<Uint8Array>;
/** 'v2' once the network has applied v3.2.3, 'v1' before. Throws when the node cannot be asked. */
/** The protocol feature switch under which the chain verifies the v2 MsgExecuteEVM digest. */
export const AA_HARDENING_FEATURE: 'abstractaccount-hardening';
/** Reads the abstractaccount-hardening switch first; falls back to the v3.2.3 plan only when the node has no answer for it. */
export function resolveEvmAuthDigestVersion(p: { rest: string; fetch?: typeof fetch }): Promise<'v1' | 'v2'>;
/** 32-byte digest an authenticator signs to authorize a MsgExecuteCosmos. */
export function cosmosAuthSignBytes(p: { chainId: string; account: string; pubkey: Uint8Array; to: string; amount: string; nonce: number | bigint }): Promise<Uint8Array>;
/** Domain-separated STRING both keys sign for a MsgRotatePQCKey (sign utf8 of it). */
export function rotationSignBytes(chainId: string, algorithmId: number, account: string, oldPub: Uint8Array, newPub: Uint8Array): string;
/** MsgExecuteEVM (relayer broadcasts + pays fees). */
export function executeEvmMsg(p: { relayer: string; account: string; scheme: string; pubkey: Uint8Array; signature: Uint8Array; to?: string; value?: string; data?: Uint8Array; gasLimit: number | bigint; nonce: number | bigint }): { typeUrl: string; value: any };
/** MsgExecuteCosmos (relayer broadcasts). `amount` is a single-coin string e.g. "100uqor". */
export function executeCosmosMsg(p: { relayer: string; account: string; scheme: string; pubkey: Uint8Array; signature: Uint8Array; to: string; amount: string; nonce: number | bigint }): { typeUrl: string; value: any };
/** MsgRevokeAuthenticator (owner-signed) — instantly disables a linked key. */
export function revokeAuthenticatorMsg(p: { owner: string; account?: string; scheme: string; pubkey: Uint8Array }): { typeUrl: string; value: any };
/** MsgRotatePQCKey (sender-signed hybrid with the OLD key). */
export function rotatePqcKeyMsg(p: { sender: string; oldPublicKey: Uint8Array; newPublicKey: Uint8Array; oldSignature: Uint8Array; newSignature: Uint8Array }): { typeUrl: string; value: any };
export const AUTHORIZATION_TEXT_HEADER: 'QoreChain authorization v1';
export const AA_ETH_SIGN_READABLE_FEATURE: 'aa-eth-sign-typed';
export const AA_ED25519_SIGN_READABLE_FEATURE: 'aa-ed25519-sign-readable';
/** What a linked key signs: the readable authorization, or the bare 32-byte digest. */
export type AuthorizationForm = 'readable' | 'digest';
export interface AuthorizationView { action: string; details: [string, string][]; }
/** How a builder learns the form: ask the network (`rest`) or set it. `rest` also picks digestVersion when that is not set. */
export interface AuthorizationFormOptions {
  authorizationForm?: AuthorizationForm;
  rest?: string;
  fetch?: typeof globalThis.fetch;
  /** Required (true) when the form is 'digest': the wallet can show only hex, so the caller must have shown the decoded action. */
  allowBlindSigning?: boolean;
}
export function formatWeiAsQor(value: string | number | bigint): string;
export function cosmosAuthorizationView(p: { to: string; amount: string; nonce: number | bigint }): AuthorizationView;
export function evmAuthorizationView(p: { to?: string; value?: string; data?: Uint8Array; gasLimit: number | bigint; nonce: number | bigint }): AuthorizationView;
/** The readable authorization text, byte for byte as the chain rebuilds it. */
export function authorizationText(p: { view: AuthorizationView; chainId: string; account: string; digest: Uint8Array }): string;
/** The detail lines joined by "\n" (the EIP-712 `details` field). */
export function authorizationDetailsText(view: AuthorizationView): string;
export const AUTHORIZATION_TYPED_DOMAIN_NAME: 'QoreChain';
export const AUTHORIZATION_TYPED_DOMAIN_VERSION: '1';
export const AUTHORIZATION_TYPED_PRIMARY_TYPE: 'QoreChainAuthorization';
/** The eth_signTypedData_v4 payload of the readable authorization (EIP-712). */
export interface AuthorizationTypedData {
  types: {
    EIP712Domain: Array<{ name: string; type: string }>;
    QoreChainAuthorization: Array<{ name: string; type: string }>;
  };
  primaryType: 'QoreChainAuthorization';
  domain: { name: 'QoreChain'; version: '1' };
  message: { action: string; chain: string; account: string; details: string; digest: string };
}
/** The EIP-712 typed data a MetaMask-linked key signs with eth_signTypedData_v4 (pass JSON.stringify of it). */
export function authorizationTypedData(p: { view: AuthorizationView; chainId: string; account: string; digest: Uint8Array }): AuthorizationTypedData;
/** The 32-byte EIP-712 hash eth_signTypedData_v4 signs for authorizationTypedData, as the chain computes it. */
export function authorizationTypedDataHash(p: { view: AuthorizationView; chainId: string; account: string; digest: Uint8Array }): Uint8Array;
/** How a MetaMask key signs the readable form: 'text' (personal_sign, default) or 'eip712' (eth_signTypedData_v4). */
export type ReadableFormat = 'text' | 'eip712';
/** The form the network verifies for this linked key. Throws when the node cannot be asked. */
export function resolveAuthorizationForm(p: { rest: string; scheme: string; pubkey: Uint8Array; fetch?: typeof globalThis.fetch }): Promise<AuthorizationForm>;
/** Phantom (ed25519) → MsgExecuteEVM ready for the relayer. */
export function buildPhantomExecuteEvm(p: { wallet: any; relayer: string; chainId: string; account: string; to?: string; value?: string; data?: Uint8Array; gasLimit?: number | bigint; nonce: number | bigint; digestVersion?: 'v1' | 'v2' } & AuthorizationFormOptions): Promise<{ typeUrl: string; value: any }>;
/** Phantom (ed25519) → MsgExecuteCosmos ready for the relayer. */
export function buildPhantomExecuteCosmos(p: { wallet: any; relayer: string; chainId: string; account: string; to: string; amount: string; nonce: number | bigint } & AuthorizationFormOptions): Promise<{ typeUrl: string; value: any }>;
/** Build a MsgRotatePQCKey to migrate a key between derivations (default legacy→canonical). Broadcast cosigned with the OLD keypair. */
export function rotatePqcKeyMsgFromMnemonic(p: { account: string; mnemonic: string; chainId: string; algorithmId?: number; oldDerivation?: 'adapter' | 'bridge'; newDerivation?: 'adapter' | 'bridge' }): { msg: { typeUrl: string; value: any }; oldKeypair: PqcKeypairFull; newKeypair: PqcKeypairFull };
/** The LEGACY (chain-bridge) ML-DSA-87 derivation `shake256(mnemonic)`. */
export function derivePqcLegacy(mnemonic: string): PqcKeypairFull;
/** Link a MetaMask / EVM key (by 0x address) as a scoped authenticator (owner-signed). */
/** From chain v3.2.8 `possessionProof` is required (metaMaskPossessionProof). */
export function registerEthAuthenticatorMsg(p: { owner: string; account?: string; ethAddress: string; permissions?: string[]; expiryUnix: number | bigint; label?: string; possessionProof: Uint8Array | number[] }): { typeUrl: string; value: any };
// --- Chain v3.2.8 key linking ---
export const AUTHENTICATOR_LINK_DOMAIN: 'QoreChain authenticator link v1';
export const VALUE_PERMISSIONS: readonly ['send', 'evm', 'deploy', 'svm', 'all'];
/** The text the key being linked signs; pubkey is the 32-byte ed25519 key, the 33-byte secp256k1 key or the 20-byte address. */
export function authenticatorLinkMessage(p: { chainId: string; account: string; scheme: string; pubkey: Uint8Array | number[] | string }): string;
export function phantomPossessionProof(p: { wallet: any; chainId: string; account: string }): Promise<Uint8Array>;
export function metaMaskPossessionProof(p: { provider: any; address: string; chainId: string; account: string }): Promise<Uint8Array>;
export function requirePossessionProof(fn: string, proof: unknown): Uint8Array;
export interface SpendingRuleInput { id?: string; enabled: boolean; perTxLimit?: number | bigint | string; dailyLimit?: number | bigint | string; allowedDenoms?: string[]; allowedEvmCalls?: string[]; denomLimits?: { denom: string; perTxLimit?: string; dailyLimit?: string }[]; }
export function spendingRuleBoundsEveryDenom(rule: SpendingRuleInput | undefined): boolean;
export function movesValue(permissions?: string[]): boolean;
/** Replaces the account's rules wholesale. */
export function updateSpendingRulesMsg(p: { owner: string; account?: string; rules: SpendingRuleInput[] }): { typeUrl: string; value: any };
/** [MsgUpdateSpendingRules?, MsgRegisterAuthenticator], to send in one owner-signed transaction. */
export function linkAuthenticatorMsgs(p: { registerMsg: { typeUrl: string; value: any }; rules?: SpendingRuleInput[] }): { typeUrl: string; value: any }[];
export interface AuthenticatorExecutionResult { typeUrl: string; success: boolean; ret?: Uint8Array; gasUsed?: bigint; vmError?: string; reason?: string; }
export function authenticatorExecutionResults(result: { msgResponses?: { typeUrl: string; value: Uint8Array }[]; events?: { type: string; attributes: { key: string; value: string }[] }[] }): AuthenticatorExecutionResult[];
/** Throws when the tx failed or any authenticator execution returned success=false (a code 0 tx from chain v3.2.8). */
export function assertAuthenticatorExecutionsSucceeded(result: any): AuthenticatorExecutionResult[];
/**
 * MetaMask → MsgExecuteEVM ready for the relayer. Needs `rest` or `authorizationForm`. `provider` is EIP-1193.
 * readableFormat 'text' (default) signs with personal_sign (EIP-191), 'eip712' with eth_signTypedData_v4;
 * 'eip712' throws when the form is 'digest'.
 */
export function buildMetaMaskExecuteEvm(p: { provider: any; address: string; relayer: string; chainId: string; account: string; to?: string; value?: string; data?: Uint8Array; gasLimit?: number | bigint; nonce: number | bigint; digestVersion?: 'v1' | 'v2'; readableFormat?: ReadableFormat } & AuthorizationFormOptions): Promise<{ typeUrl: string; value: any }>;
/** MetaMask → MsgExecuteCosmos ready for the relayer. Needs `rest` or `authorizationForm`. readableFormat as for buildMetaMaskExecuteEvm. */
export function buildMetaMaskExecuteCosmos(p: { provider: any; address: string; relayer: string; chainId: string; account: string; to: string; amount: string; nonce: number | bigint; readableFormat?: ReadableFormat } & AuthorizationFormOptions): Promise<{ typeUrl: string; value: any }>;

// --- v3.2.0 EVM-lane post-quantum authorisation window (requires chain >= v3.2.0) ---
//
// From v3.2.0 an EVM transaction is admitted only from an account that holds a
// registered post-quantum key AND an open, unexhausted window. Nothing in this
// package opens a window on its own: a wallet must show an explicit
// authorisation step carrying the three limits.
export const MSG_OPEN_EVM_WINDOW_TYPE_URL: '/qorechain.pqc.v1.MsgOpenEVMWindow';
export const MSG_CLOSE_EVM_WINDOW_TYPE_URL: '/qorechain.pqc.v1.MsgCloseEVMWindow';
/** 17280. NOT "about 24 hours": diana ~1.03 s/block (≈5 h), mainnet ~3.1 s (≈15 h). */
export const MAX_EVM_WINDOW_BLOCKS: bigint;
/** 1000. */
export const MAX_EVM_WINDOW_TXS: bigint;
export const EVM_WINDOW_QUERY_PATH: '/qorechain/pqc/v1/evm_window';

/** An Any-encoded message, the shape `QoreChainSigner.signHybrid` carries. */
export interface AnyMsg { typeUrl: string; value: Uint8Array }
export type WindowAmount = number | bigint | string;
export interface EvmWindowBounds {
  /** 1..17280, required. */
  blocks: WindowAmount;
  /** 1..1000, required. */
  maxTxs: WindowAmount;
  /** > 0, uqor. Bounds transferred value PLUS the maximum fee (gas limit x gas fee cap). Required. */
  maxValue: WindowAmount;
}
/** MsgOpenEVMWindow, Any-encoded. Validates the bounds client-side first. */
export interface EvmWindowScope { nativeOnly?: boolean; allowedTargets?: string[]; validators?: string[]; stakingValidators?: string[]; ibcReceivers?: string[]; }
export const MAX_EVM_WINDOW_TARGETS: 16;
export const MAX_IBC_RECEIVER_LEN: 256;
export function validateEvmWindowScope(s?: EvmWindowScope, fn?: string): Required<EvmWindowScope>;
/**
 * Requires a scope (`nativeOnly: true` or a non-empty `allowedTargets`), or an
 * explicit `unscoped: true` for a window the classical key may use for any EVM call.
 */
export function openEvmWindowMsg(p: EvmWindowBounds & EvmWindowScope & { sender: string; unscoped?: boolean }): AnyMsg;
/** MsgCloseEVMWindow, Any-encoded. Takes effect in the same block. */
export function closeEvmWindowMsg(p: { sender: string }): AnyMsg;
/** Inverse of the composers, for confirmation screens and tests. */
export function decodeEvmWindowMsg(msg: AnyMsg): { sender: string; blocks?: bigint; maxTxs?: bigint; maxValue?: string } & Partial<Required<EvmWindowScope>>;
/** The chain's ValidateBasic, client-side. Throws with a message naming the bound. */
export function validateEvmWindowBounds(b: EvmWindowBounds, fn?: string): { blocks: bigint; maxTxs: bigint; maxValue: string };

/** Typed window status. Every number is a BigInt — the value fields are cosmos.Int uqor and exceed 2^53. */
export interface EvmWindowStatus {
  found: boolean;
  live: boolean;
  openedHeight: bigint | null;
  expiryHeight: bigint | null;
  maxTxs: bigint | null;
  usedTxs: bigint | null;
  maxValue: bigint | null;
  usedValue: bigint | null;
  remainingBlocks: bigint | null;
  remainingTxs: bigint | null;
  remainingValue: bigint | null;
}
/** GET {rest}/qorechain/pqc/v1/evm_window/{address}. 200 + found:false when absent, so it is safe to poll. */
export function fetchEvmWindow(p: { rest: string; address: string; fetch?: typeof globalThis.fetch }): Promise<EvmWindowStatus>;
/** Parse a QueryEVMWindowResponse body with your own transport. */
export function parseEvmWindow(body: any): EvmWindowStatus;

export type EvmWindowRejectionKind = 'no-window' | 'exhausted' | 'invalid' | 'no-pqc-key';
export const EVM_WINDOW_REJECTION_KINDS: readonly EvmWindowRejectionKind[];
/** Kind → what the wallet should tell the user to do. */
export const EVM_WINDOW_REMEDIES: Readonly<Record<EvmWindowRejectionKind, string>>;
/**
 * Classify an EVM-lane refusal from codespace `pqc` codes 26/27/28 AND from the
 * chain's own text (the only thing that survives EVM JSON-RPC). Returns the kind,
 * or null when the error is something else. Text wins: code 26 covers both "no
 * window" and "no registered post-quantum key", which have different remedies.
 */
export function isEvmWindowRejection(errOrResult: unknown): EvmWindowRejectionKind | null;

// ─── QoreX (wallet-side signing for QoreChain) ──────────────────────────────

export interface QorexMessage {
  typeUrl: string;
  /** Protobuf bytes: Uint8Array, number[] or a base64 string. */
  value: Uint8Array | number[] | string;
}

export interface QorexRequest {
  /** Must equal the wallet's active network; a dApp cannot switch it. */
  chainId: 'qorechain-vladi' | 'qorechain-diana';
  messages: QorexMessage[];
  /** Optional, at most 256 bytes. */
  memo?: string;
  /** Optional; 100_000–5_000_000, wallet default 400_000. */
  gasLimit?: number;
}

export interface QorexResult {
  txHash: string;
  /** The chain's delivery code; 0 means it landed. */
  code: number;
  height?: number;
  shield?: unknown;
}

export interface QorexNativeProvider {
  capabilities?: string[];
  enable(chainId: string): Promise<void>;
  signAndBroadcast(req: QorexRequest): Promise<QorexResult>;
}

export const QOREX_SIGN_AND_BROADCAST: 'signAndBroadcast';
export const QOREX_CHAIN_IDS: readonly string[];
export const QOREX_REFUSED_TYPE_URLS: readonly string[];
export const QOREX_MAX_MESSAGES: number;
export const QOREX_MAX_MEMO_BYTES: number;
export const QOREX_MIN_GAS_LIMIT: number;
export const QOREX_MAX_GAS_LIMIT: number;

export function getQorexNative(): QorexNativeProvider | undefined;
export function hasQorexSignAndBroadcast(provider?: QorexNativeProvider): boolean;
export function connectQorex(opts: {
  chainId: string;
  provider?: QorexNativeProvider;
}): Promise<QorexNativeProvider>;
export function validateQorexRequest(req: QorexRequest): QorexRequest & { messages: Array<{ typeUrl: string; value: Uint8Array | string }> };
export function qorexSignAndBroadcast(
  req: QorexRequest & { provider?: QorexNativeProvider },
): Promise<QorexResult>;
export function isQorexRejection(err: unknown): boolean;

// ─── PQC recovery codes ─────────────────────────────────────────────────────

/** "QRC1" — the prefix that names and versions a recovery code. */
export const PQC_RECOVERY_CODE_PREFIX: 'QRC1';
/** A new QRC1-… recovery code (256 bits, Crockford base32, 24-bit checksum). Show once. */
export function generatePqcRecoveryCode(): Promise<string>;
/** The account's ML-DSA-87 keypair, derived from its recovery code and qor1… address. */
export function pqcKeyFromRecoveryCode(
  code: string,
  address: string,
): Promise<{ publicKey: Uint8Array; secretKey: Uint8Array }>;
/** The same ML-DSA-87 keypair as pqcKeyFromRecoveryCode, from the 32 raw secret bytes a code encodes. */
export function pqcKeyFromSecret(
  secret: Uint8Array,
  address: string,
): Promise<{ publicKey: Uint8Array; secretKey: Uint8Array }>;
/** Encode 32 bytes of secret entropy as a QRC1-… recovery code. */
export function pqcRecoveryCodeFromSecret(secret: Uint8Array): string;
/** True for a well-formed code whose checksum matches. */
export function isValidRecoveryCode(code: string): boolean;
/** The 56 data characters of a code as typed; throws a UI-ready message when malformed. */
export function normalizeRecoveryCode(code: string): string;

/**
 * Rotate an account off a key minted by the withdrawn derivePqcKeyFromWallet.
 * Returns a MsgRotatePQCKey; never returns the old secret. Refuses unless the
 * re-derived key is exactly `registeredPublicKey`.
 */
export function rotateFromLegacyWalletKey(p: {
  wallet: { signArbitrary(chainId: string, address: string, data: string): Promise<{ signature: string | Uint8Array }> };
  chainId: string;
  address: string;
  registeredPublicKey: Uint8Array | string;
  newKeypair: { publicKey: Uint8Array; secretKey: Uint8Array };
  algorithmId?: number;
  rotationChainId?: string;
  domain?: string;
}): Promise<{ typeUrl: '/qorechain.pqc.v1.MsgRotatePQCKey'; value: Record<string, unknown> }>;

/** Decode to exactly `length` bytes (bytes, byte array, hex or base64), or throw. */
export function toExactBytes(value: Uint8Array | number[] | string, length: number, what: string): Uint8Array;
export const SECP256K1_COMPRESSED_PUBKEY_LENGTH: 33;
export const ML_DSA_87_PUBLIC_KEY_LENGTH: 2592;
export const ML_DSA_87_SIGNATURE_LENGTH: 4627;
/** True when a 2592-byte ML-DSA-87 public key fails the network's public key shape rule (other lengths: false). */
export function isWeakMlDsa87PublicKey(publicKey: Uint8Array): boolean;
/** The 4627-byte structure probe signature (z = 0, h = 0) of `message`, as the shape rule builds it. */
export function structureProbeSignatureMlDsa87(publicKey: Uint8Array, message: Uint8Array): Uint8Array;
