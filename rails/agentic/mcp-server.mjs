#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Opt-in MCP server for Envelope v1 (stdio default, optional --http loopback, --offline & --read-only defaults).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson, envelopeDigest, normalizeHex32 } from '../lib/canonical.mjs';
import { createMcpServer, parseMcpCliFlags } from '../lib/mcp-core.mjs';
import { listAttestationAdapters, verifyAttestationEnvelope } from '../attestation/registry.mjs';
import { listChainAdapters, prepareChainIntent, verifyChainReceipt } from '../chain/registry.mjs';
import { listMeteringAdapters } from '../metering/registry.mjs';
import { writeLocalBlob } from '../storage/local-cas/adapter.mjs';
import { listStorageAdapters, prepareStoragePutIntent, verifyStorageBlob, verifyStorageReceipt } from '../storage/registry.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MANIFEST_PATH = path.resolve(HERE, '../manifest.json');

/** Envelope v1 section 3.4/3.5 Merkle inclusion verification (SHA-256 domain-separated nodes). */
export function verifyEnvelopeMerkle({ leafHex, rootHex, count, index, siblings = [] }) {
  const leaf = Buffer.from(normalizeHex32(leafHex, 'leafHex'), 'hex');
  const expectedRoot = normalizeHex32(rootHex, 'rootHex');
  if (!Number.isInteger(count) || count < 1 || !Number.isInteger(index) || index < 0 || index >= count) {
    return { ok: false, reason: 'INVALID_INDEX_OR_COUNT' };
  }
  let cur = crypto.createHash('sha256').update(Buffer.from([0x00])).update(leaf).digest();
  let idx = index;
  for (const sibHex of siblings) {
    const sib = Buffer.from(normalizeHex32(sibHex, 'sibling'), 'hex');
    const h = crypto.createHash('sha256').update(Buffer.from([0x01]));
    if ((idx & 1) === 0) h.update(cur).update(sib);
    else h.update(sib).update(cur);
    cur = h.digest();
    idx >>= 1;
  }
  const computed = cur.toString('hex');
  return { ok: computed === expectedRoot, computedRoot: `sha256:${computed}`, expectedRoot: `sha256:${expectedRoot}` };
}

export function buildEnvelopeTools() {
  return [
    {
      name: 'list_rails_capabilities',
      description: 'List opt-in Envelope rail categories and nested adapters (chain, storage, attestation, metering).',
      mutating: false,
      openWorld: false,
      handler: () => ({
        ok: true,
        protocol: 'envelope',
        categories: {
          chain: listChainAdapters(),
          storage: listStorageAdapters(),
          attestation: listAttestationAdapters(),
          metering: listMeteringAdapters(),
        },
      }),
    },
    {
      name: 'digest_canonical',
      description: 'Compute deterministic Envelope v1 domain-separated SHA-256 digest and canonical JSON.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['ns', 'version', 'kind', 'value'],
        properties: {
          ns: { type: 'string' },
          version: { type: 'integer' },
          kind: { type: 'string' },
          value: {},
        },
      },
      handler: ({ ns = 'envelope', version = 1, kind = 'record', value }) => ({
        ok: true,
        digest: envelopeDigest(ns, version, kind, value),
        canonical: canonicalJson(value),
      }),
    },
    {
      name: 'verify_merkle_proof',
      description: 'Verify an Envelope v1 Merkle inclusion proof offline.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['leafHex', 'rootHex', 'count', 'index', 'siblings'],
        properties: {
          leafHex: { type: 'string' },
          rootHex: { type: 'string' },
          count: { type: 'integer' },
          index: { type: 'integer' },
          siblings: { type: 'array', items: { type: 'string' } },
        },
      },
      handler: (args) => verifyEnvelopeMerkle(args),
    },
    {
      name: 'verify_chain_anchor_receipt',
      description: 'Verify an envelope.anchor/1 receipt offline against a nested chain adapter policy.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['receipt'],
        properties: { receipt: { type: 'object' }, policy: { type: 'object' } },
      },
      handler: ({ receipt, policy }) => verifyChainReceipt(receipt, policy || {}),
    },
    {
      name: 'prepare_chain_anchor_tx',
      description: 'Build an unsigned chain transaction intent (dover.chain-intent/1) for an external signer.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['adapter', 'action', 'params'],
        properties: {
          adapter: { type: 'string' },
          action: { type: 'string' },
          params: { type: 'object' },
        },
      },
      handler: ({ adapter, action, params }) => prepareChainIntent(adapter, action, params || {}),
    },
    {
      name: 'verify_storage_receipt',
      description: 'Verify a dover.storage-receipt/1 (and optional raw content) offline across nested storage adapters.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['receipt'],
        properties: {
          receipt: { type: 'object' },
          contentBase64: { type: 'string' },
          opts: { type: 'object' },
        },
      },
      handler: ({ receipt, contentBase64, opts }) => {
        if (typeof contentBase64 === 'string') {
          return verifyStorageBlob(Buffer.from(contentBase64, 'base64'), receipt, opts || {});
        }
        return verifyStorageReceipt(receipt, opts || {});
      },
    },
    {
      name: 'prepare_storage_put_intent',
      description: 'Prepare an unsigned content-addressed storage publication intent for a nested storage adapter.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['adapter', 'contentBase64'],
        properties: {
          adapter: { type: 'string' },
          contentBase64: { type: 'string' },
          opts: { type: 'object' },
        },
      },
      handler: ({ adapter, contentBase64, opts }) =>
        prepareStoragePutIntent(adapter, Buffer.from(contentBase64, 'base64'), opts || {}),
    },
    {
      name: 'verify_attestation_record',
      description: 'Validate an envelope.attestation/1 record structure and provenance profile offline.',
      mutating: false,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['record'],
        properties: { record: { type: 'object' } },
      },
      handler: ({ record }) => verifyAttestationEnvelope(record),
    },
    {
      name: 'store_blob_local',
      description: 'Write a content-addressed blob into a scoped local CAS directory (mutating; requires write unlock).',
      mutating: true,
      openWorld: false,
      inputSchema: {
        type: 'object',
        required: ['storeDir', 'contentBase64'],
        properties: {
          storeDir: { type: 'string' },
          contentBase64: { type: 'string' },
          mediaType: { type: 'string' },
        },
      },
      handler: ({ storeDir, contentBase64, mediaType }) =>
        writeLocalBlob(storeDir, Buffer.from(contentBase64, 'base64'), { mediaType }),
    },
  ];
}

export function createEnvelopeMcpServer(opts = {}) {
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  return createMcpServer({
    name: manifest.id,
    version: manifest.version,
    tools: buildEnvelopeTools(),
    resources: [
      {
        uri: 'dover://envelope/rails/manifest.json',
        name: 'Envelope Rails Manifest',
        description: 'Neutral capability descriptor (dover.rail/1)',
        mimeType: 'application/json',
        read: () => manifest,
      },
    ],
    offline: opts.offline ?? true,
    readOnly: opts.readOnly ?? true,
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { offline, readOnly, httpBind } = parseMcpCliFlags();
  const mcp = createEnvelopeMcpServer({ offline, readOnly });
  if (httpBind) {
    const [host, portStr] = httpBind.split(':');
    await mcp.startHttp({ host: host || '127.0.0.1', port: Number(portStr || 0) });
  } else {
    mcp.startStdio();
  }
}
