// SPDX-License-Identifier: Apache-2.0
// Sui Move chain adapter for Envelope v1 (unsigned PTB intent + offline receipt verifier).
import { canonicalSha256Prefixed, isNonNegativeInt, normalizeHex32 } from '../../lib/canonical.mjs';

const SUI_ID_RE = /^0x[0-9a-fA-F]{1,64}$/;

export function describe() {
  return {
    id: 'sui',
    category: 'chain',
    airGapCompatible: true,
    unsignedOnly: true,
    noSpendKeys: true,
    modules: ['envelope_anchor::anchor', 'envelope_anchor::enclave'],
    summary: 'Unsigned Sui Move PTB intent builder and checkpoint receipt verifier.',
  };
}

export function prepareIntent(action, params = {}) {
  const network = String(params.network || 'sui:mainnet');
  const packageId = String(params.packageId || '');
  if (!SUI_ID_RE.test(packageId)) throw new Error('packageId must be a valid 0x Sui package ID');

  let target;
  let moveArgs;
  if (action === 'anchor') {
    const rootHex = normalizeHex32(params.root, 'root');
    const count = Number(params.count);
    if (!isNonNegativeInt(count) || count < 1) throw new Error('count must be an integer >= 1');
    target = `${packageId.toLowerCase()}::anchor::anchor`;
    moveArgs = [
      { kind: 'pure', type: 'vector<u8>', valueHex: `0x${rootHex}` },
      { kind: 'pure', type: 'u64', value: String(count) },
      { kind: 'object', objectId: '0x6', label: 'sui::clock::Clock' },
    ];
  } else if (action === 'register_enclave') {
    const allowlistObjectId = String(params.allowlistObjectId || '');
    if (!SUI_ID_RE.test(allowlistObjectId)) throw new Error('allowlistObjectId must be a valid 0x Sui object ID');
    target = `${packageId.toLowerCase()}::enclave::register`;
    moveArgs = [
      { kind: 'object', objectId: allowlistObjectId.toLowerCase() },
      { kind: 'pure', type: 'vector<u8>', label: 'nitro_attestation_cose_bytes', valueBase64: String(params.attestationBase64 || '') },
      { kind: 'object', objectId: '0x6', label: 'sui::clock::Clock' },
    ];
  } else {
    throw new Error(`Unsupported Sui Envelope action: ${action}`);
  }

  const body = {
    schema: 'dover.chain-intent/1',
    category: 'chain',
    adapter: 'sui',
    protocol: 'envelope',
    action,
    unsignedOnly: true,
    network,
    target,
    payload: {
      command: 'MoveCall',
      target,
      typeArguments: [],
      arguments: moveArgs,
    },
  };
  return { ...body, intentDigest: canonicalSha256Prefixed(body) };
}

export function verifyReceipt(receipt, policy = {}) {
  if (!receipt || receipt.schema !== 'envelope.anchor/1') {
    return { ok: false, reason: 'INVALID_RECEIPT_SCHEMA' };
  }
  if (receipt.log?.type !== 'chain' || !String(receipt.log?.id || '').startsWith('sui:')) {
    return { ok: false, reason: 'INVALID_SUI_LOG_ID' };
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
  if (!SUI_ID_RE.test(String(entry.package || ''))) {
    return { ok: false, reason: 'INVALID_PACKAGE_ID' };
  }
  if (policy.pinnedPackage && entry.package.toLowerCase() !== String(policy.pinnedPackage).toLowerCase()) {
    return { ok: false, reason: 'PACKAGE_NOT_PINNED' };
  }
  if (!entry.txDigest || !isNonNegativeInt(entry.checkpoint) || !isNonNegativeInt(entry.checkpointTimestampMs) || entry.checkpointTimestampMs === 0) {
    return { ok: false, reason: 'MISSING_CHECKPOINT_TIME_BOUND' };
  }
  return {
    ok: true,
    adapter: 'sui',
    anchoredRoot: `sha256:${rootHex}`,
    count: receipt.count,
    timeBoundMs: entry.checkpointTimestampMs,
    package: entry.package.toLowerCase(),
  };
}
