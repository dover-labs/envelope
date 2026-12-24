#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Opt-in stateless loopback HTTP/JSON API server for Envelope v1.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { envelopeDigest } from '../lib/canonical.mjs';
import { createStatelessApiServer } from '../lib/http-core.mjs';
import { listAttestationAdapters, verifyAttestationEnvelope } from '../attestation/registry.mjs';
import { listChainAdapters, prepareChainIntent, verifyChainReceipt } from '../chain/registry.mjs';
import { listMeteringAdapters } from '../metering/registry.mjs';
import { listStorageAdapters, prepareStoragePutIntent, verifyStorageBlob, verifyStorageReceipt } from '../storage/registry.mjs';
import { verifyEnvelopeMerkle } from '../agentic/mcp-server.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MANIFEST = JSON.parse(fs.readFileSync(path.resolve(HERE, '../manifest.json'), 'utf8'));
const OPENAPI = JSON.parse(fs.readFileSync(path.resolve(HERE, 'openapi.json'), 'utf8'));

export function createEnvelopeApiServer() {
  return createStatelessApiServer({
    name: MANIFEST.id,
    version: MANIFEST.version,
    manifest: MANIFEST,
    openapi: OPENAPI,
    routes: {
      'GET /v1/capabilities': () => ({
        ok: true,
        protocol: 'envelope',
        categories: {
          chain: listChainAdapters(),
          storage: listStorageAdapters(),
          attestation: listAttestationAdapters(),
          metering: listMeteringAdapters(),
        },
      }),
      'POST /v1/digest': ({ body }) => ({
        ok: true,
        digest: envelopeDigest(body.ns || 'envelope', body.version ?? 1, body.kind || 'record', body.value),
      }),
      'POST /v1/verify/merkle': ({ body }) => verifyEnvelopeMerkle(body),
      'POST /v1/verify/anchor': ({ body }) => verifyChainReceipt(body.receipt, body.policy || {}),
      'POST /v1/verify/storage': ({ body }) =>
        typeof body.contentBase64 === 'string'
          ? verifyStorageBlob(Buffer.from(body.contentBase64, 'base64'), body.receipt, body.opts || {})
          : verifyStorageReceipt(body.receipt, body.opts || {}),
      'POST /v1/verify/attestation': ({ body }) => verifyAttestationEnvelope(body.record),
      'POST /v1/prepare/anchor': ({ body }) => prepareChainIntent(body.adapter, body.action || 'anchor', body.params || {}),
      'POST /v1/prepare/storage': ({ body }) =>
        prepareStoragePutIntent(body.adapter, Buffer.from(body.contentBase64 || '', 'base64'), body.opts || {}),
    },
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.ENVELOPE_API_PORT || 0);
  const host = process.env.ENVELOPE_API_HOST || '127.0.0.1';
  const api = createEnvelopeApiServer();
  const srv = await api.listen({ host, port });
  const addr = srv.address();
  process.stdout.write(`${JSON.stringify({ ok: true, listening: `http://${addr.address}:${addr.port}` })}\n`);
}
