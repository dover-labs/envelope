// SPDX-License-Identifier: Apache-2.0
// EVM chain adapter for Envelope v1 (unsigned calldata builder + offline receipt verifier).
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32 } from '../../lib/canonical.mjs';
import { encodeAbiCall, evmEventTopic } from '../../lib/keccak256.mjs';

const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
export const ANCHORED_TOPIC0 = evmEventTopic('Anchored(bytes32,uint64,uint64,address)');

export function describe() {
  return {
    id: 'evm',
    category: 'chain',
    airGapCompatible: true,
    unsignedOnly: true,
    noSpendKeys: true,
    contracts: ['EnvelopeAnchor', 'EnclaveRegistry'],
    eventTopic0: { Anchored: ANCHORED_TOPIC0 },
    summary: 'Unsigned EVM anchor/enclave calldata builder and finalized receipt verifier.',
  };
}

export function prepareIntent(action, params = {}) {
  const network = String(params.network || 'eip155:1');
  const contractAddress = String(params.contractAddress || '');
  if (!EVM_ADDR_RE.test(contractAddress)) throw new Error('contractAddress must be a 20-byte 0x hex address');

  let calldata;
  let method;
  if (action === 'anchor') {
    const rootHex = normalizeHex32(params.root, 'root');
    if (rootHex === '0'.repeat(64)) throw new Error('root must be non-zero');
    const count = Number(params.count);
    if (!isNonNegativeInt(count) || count < 1) throw new Error('count must be an integer >= 1');
    method = 'anchor(bytes32,uint64)';
    calldata = encodeAbiCall(method, [
      { type: 'bytes32', value: rootHex },
      { type: 'uint64', value: BigInt(count) },
    ]);
  } else if (action === 'register_enclave') {
    const allowlistId = normalizeHex32(params.allowlistId, 'allowlistId');
    const pubkey = normalizeHex32(params.ed25519PublicKey, 'ed25519PublicKey');
    const measurementHash = normalizeHex32(params.measurementHash, 'measurementHash');
    const attestedMs = Number(params.attestedMs);
    if (!isNonNegativeInt(attestedMs) || attestedMs < 1) throw new Error('attestedMs must be a positive integer');
    method = 'registerEnclave(bytes32,bytes32,bytes32,uint64)';
    calldata = encodeAbiCall(method, [
      { type: 'bytes32', value: allowlistId },
      { type: 'bytes32', value: pubkey },
      { type: 'bytes32', value: measurementHash },
      { type: 'uint64', value: BigInt(attestedMs) },
    ]);
  } else {
    throw new Error(`Unsupported EVM Envelope action: ${action}`);
  }

  const body = {
    schema: 'dover.chain-intent/1',
    category: 'chain',
    adapter: 'evm',
    protocol: 'envelope',
    action,
    unsignedOnly: true,
    network,
    target: contractAddress.toLowerCase(),
    payload: {
      to: contractAddress.toLowerCase(),
      value: '0x0',
      method,
      data: calldata,
      expectedTopic0: action === 'anchor' ? ANCHORED_TOPIC0 : null,
    },
  };
  return { ...body, intentDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt, policy = {}) {
  if (!receipt || receipt.schema !== 'envelope.anchor/1') {
    return { ok: false, reason: 'INVALID_RECEIPT_SCHEMA' };
  }
  if (receipt.log?.type !== 'chain' || !String(receipt.log?.id || '').startsWith('eip155:')) {
    return { ok: false, reason: 'INVALID_EVM_LOG_ID' };
  }
  let rootHex;
  try {
    rootHex = normalizeHex32(receipt.anchored_root, 'anchored_root');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  if (!isNonNegativeInt(receipt.count) || receipt.count < 1) {
    return { ok: false, reason: 'INVALID_COUNT' };
  }
  const entry = receipt.entry || {};
  if (!EVM_ADDR_RE.test(String(entry.contract || ''))) {
    return { ok: false, reason: 'INVALID_CONTRACT_ADDRESS' };
  }
  if (policy.pinnedContract && entry.contract.toLowerCase() !== String(policy.pinnedContract).toLowerCase()) {
    return { ok: false, reason: 'CONTRACT_NOT_PINNED' };
  }
  if (entry.topic0 && String(entry.topic0).toLowerCase() !== ANCHORED_TOPIC0) {
    return { ok: false, reason: 'TOPIC0_MISMATCH' };
  }
  if (!isNonNegativeInt(entry.blockNumber) || !isNonNegativeInt(entry.finalizedTimestampMs) || entry.finalizedTimestampMs === 0) {
    return { ok: false, reason: 'MISSING_FINALIZED_TIME_BOUND' };
  }
  try {
    normalizeHex32(entry.txHash, 'entry.txHash');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  return {
    ok: true,
    adapter: 'evm',
    anchoredRoot: `sha256:${rootHex}`,
    count: receipt.count,
    timeBoundMs: entry.finalizedTimestampMs,
    contract: entry.contract.toLowerCase(),
  };
}
