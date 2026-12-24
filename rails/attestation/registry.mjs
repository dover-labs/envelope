// SPDX-License-Identifier: Apache-2.0
// Category router for Envelope v1 hardware/TEE attestation provenance profiles.
import { normalizeHex32 } from '../lib/canonical.mjs';

const PROFILES = Object.freeze([
  { id: 'aws-nitro', schema: 'aws-nitro/1', category: 'attestation', airGapCompatible: true, summary: 'AWS Nitro COSE_Sign1 PCR0-2 attestation verifier profile.' },
  { id: 'jev-asic', schema: 'hardwired-asic/1', category: 'attestation', airGapCompatible: true, summary: 'TypeSafe Jev v1 CA-pinned X.509 Ed25519 ASIC provenance profile.' },
]);

export function listAttestationAdapters() {
  return PROFILES;
}

export function verifyAttestationEnvelope(record) {
  if (!record || record.schema !== 'envelope.attestation/1') {
    return { ok: false, reason: 'INVALID_ATTESTATION_SCHEMA' };
  }
  const type = String(record.type || '');
  const matched = PROFILES.find((p) => p.schema === type);
  if (!matched) return { ok: false, reason: `UNSUPPORTED_ATTESTATION_TYPE:${type}` };
  try {
    normalizeHex32(record.subject, 'subject');
  } catch (e) {
    return { ok: false, reason: e.message };
  }
  return { ok: true, profile: matched.id, type, subject: record.subject };
}
