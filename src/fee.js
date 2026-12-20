// @qorechain/wallet-adapter: fee normalisation for every sign path.
//
// Accepts a cosmjs StdFee ({ amount, gas: "300000" }) or a protobuf Fee
// ({ amount, gasLimit: 300000n }); gas may be a decimal string, a safe integer
// or a bigint. Returns the protobuf Fee fields. Throws when the fee has no
// positive integer gas limit: a tx signed with gas 0 runs out of gas at once.
// `forSimulation: true` also allows 0, for bytes that are only simulated.

const MAX_U64 = (1n << 64n) - 1n;

function gasValue(v, field) {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error(`fee.${field} must be an integer, got ${v}`);
    return BigInt(v);
  }
  if (typeof v === 'string' && /^\d+$/.test(v)) return BigInt(v);
  throw new Error(`fee.${field} must be a decimal string, an integer or a bigint, got ${typeof v === 'string' ? JSON.stringify(v) : String(v)}`);
}

export function normalizeFee(fee, { forSimulation = false } = {}) {
  if (fee === null || typeof fee !== 'object') {
    throw new Error(`fee must be an object with amount and gas (or gasLimit), got ${fee === null ? 'null' : typeof fee === 'string' ? JSON.stringify(fee) : typeof fee}`);
  }
  const amount = fee.amount ?? [];
  if (!Array.isArray(amount)) throw new Error('fee.amount must be an array of { denom, amount }');
  const hasGas = fee.gas !== undefined && fee.gas !== null;
  const hasGasLimit = fee.gasLimit !== undefined && fee.gasLimit !== null;
  if (!hasGas && !hasGasLimit) {
    throw new Error('fee has no gas limit: set gas (cosmjs StdFee, e.g. "300000") or gasLimit (e.g. 300000n)');
  }
  const fromGas = hasGas ? gasValue(fee.gas, 'gas') : undefined;
  const fromLimit = hasGasLimit ? gasValue(fee.gasLimit, 'gasLimit') : undefined;
  if (fromGas !== undefined && fromLimit !== undefined && fromGas !== fromLimit) {
    throw new Error(`fee.gas (${fromGas}) and fee.gasLimit (${fromLimit}) disagree; set one of them`);
  }
  const gasLimit = fromLimit ?? fromGas;
  if (gasLimit > MAX_U64) throw new Error(`fee gas limit ${gasLimit} does not fit in 64 bits`);
  if (gasLimit < 0n || (gasLimit === 0n && !forSimulation)) {
    throw new Error(`fee gas limit must be a positive integer, got ${gasLimit}`);
  }
  return { amount, gasLimit, payer: fee.payer ?? '', granter: fee.granter ?? '' };
}
