// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createEnvelopeMcpServer } from '../agentic/mcp-server.mjs';
import { createEnvelopeApiServer } from '../api/http-server.mjs';
import { ANCHORED_TOPIC0 } from '../chain/evm/adapter.mjs';
import { listChainAdapters, prepareChainIntent, verifyChainReceipt } from '../chain/registry.mjs';
import { sha256Prefixed } from '../lib/canonical.mjs';
import { scanRailsTree } from '../lib/opsec-scan.mjs';
import * as arweave from '../storage/arweave/adapter.mjs';
import * as ipfs from '../storage/ipfs/adapter.mjs';
import * as localCas from '../storage/local-cas/adapter.mjs';
import * as walrus from '../storage/walrus/adapter.mjs';
import { listStorageAdapters, verifyStorageBlob } from '../storage/registry.mjs';

const RAILS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('opsec scan and manifest digest pass with zero hits', () => {
  const res = scanRailsTree(RAILS_DIR);
  assert.equal(res.ok, true, JSON.stringify(res));
  assert.equal(res.hits.length, 0);
  assert.equal(res.digestOk, true);
  assert.equal(res.invariantsOk, true);
});

test('chain category hides evm, sui, bitcoin, and solana adapters and builds unsigned intents', () => {
  const adapters = listChainAdapters().map((a) => a.id).sort();
  assert.deepEqual(adapters, ['bitcoin', 'evm', 'solana', 'sui']);

  const root = `sha256:${'ab'.repeat(32)}`;
  const evmIntent = prepareChainIntent('evm', 'anchor', {
    network: 'eip155:1',
    contractAddress: `0x${'11'.repeat(20)}`,
    root,
    count: 3,
  });
  assert.equal(evmIntent.unsignedOnly, true);
  assert.equal(evmIntent.payload.data.startsWith('0x'), true);
  assert.equal(evmIntent.payload.data.length, 2 + 8 + 128);

  const evmReceipt = {
    schema: 'envelope.anchor/1',
    anchored_root: root,
    count: 3,
    log: { type: 'chain', id: 'eip155:1' },
    entry: {
      contract: `0x${'11'.repeat(20)}`,
      txHash: `0x${'cc'.repeat(32)}`,
      blockNumber: 21000000,
      topic0: ANCHORED_TOPIC0,
      finalizedTimestampMs: 1766500000000,
    },
    anchored_at: '2026-12-23T00:00:00Z',
  };
  assert.equal(verifyChainReceipt(evmReceipt, { pinnedContract: `0x${'11'.repeat(20)}` }).ok, true);
  assert.equal(verifyChainReceipt(evmReceipt, { pinnedContract: `0x${'22'.repeat(20)}` }).ok, false);

  const suiIntent = prepareChainIntent('sui', 'anchor', {
    network: 'sui:mainnet',
    packageId: `0x${'33'.repeat(32)}`,
    root,
    count: 3,
  });
  assert.equal(suiIntent.unsignedOnly, true);
  assert.equal(suiIntent.payload.command, 'MoveCall');

  const suiReceipt = {
    schema: 'envelope.anchor/1',
    anchored_root: root,
    count: 3,
    log: { type: 'chain', id: 'sui:mainnet' },
    entry: {
      package: `0x${'33'.repeat(32)}`,
      txDigest: '9xK1234567890',
      checkpoint: 55000,
      checkpointTimestampMs: 1766500000000,
    },
    anchored_at: '2026-12-23T00:00:00Z',
  };
  assert.equal(verifyChainReceipt(suiReceipt, { pinnedPackage: `0x${'33'.repeat(32)}` }).ok, true);

  const btcIntent = prepareChainIntent('bitcoin', 'anchor', { root });
  assert.equal(btcIntent.unsignedOnly, true);
  assert.equal(btcIntent.payload.scriptPubKeyHex.startsWith('6a24444f5652'), true);

  const solIntent = prepareChainIntent('solana', 'anchor', { root });
  assert.equal(solIntent.unsignedOnly, true);
  assert.equal(solIntent.payload.dataUtf8.includes(root), true);

  // Plug-and-play opt-in filter via env
  process.env.DOVER_RAILS_ENABLED_CHAIN = 'none';
  try {
    assert.deepEqual(listChainAdapters(), []);
  } finally {
    delete process.env.DOVER_RAILS_ENABLED_CHAIN;
  }
});

test('storage category verifies local-cas, walrus, ipfs, arweave, and filecoin offline', async () => {
  assert.deepEqual(listStorageAdapters().map((a) => a.id).sort(), ['arweave', 'filecoin', 'ipfs', 'local-cas', 'walrus']);
  const blob = Buffer.from('{"schema":"envelope.bundle/1"}', 'utf8');
  const digest = sha256Prefixed(blob);

  const wRec = walrus.buildReceipt({ contentSha256: digest, byteLength: blob.length, blobId: 'W'.repeat(43), certifiedEpoch: 1, endEpoch: 10 });
  assert.equal(verifyStorageBlob(blob, wRec, { currentEpoch: 5 }).ok, true);
  assert.equal(verifyStorageBlob(blob, wRec, { currentEpoch: 10 }).ok, false);

  const iRec = ipfs.buildReceipt({ contentSha256: digest, byteLength: blob.length });
  assert.equal(verifyStorageBlob(blob, iRec).ok, true);

  const aRec = arweave.buildReceipt({ contentSha256: digest, byteLength: blob.length, txId: 'A'.repeat(43), blockHeight: 500 });
  assert.equal(verifyStorageBlob(blob, aRec).ok, true);

  const filecoin = await import('../storage/filecoin/adapter.mjs');
  const fRec = filecoin.buildReceipt({ contentSha256: digest, byteLength: blob.length, pieceCid: `baga6ea4seaq${'a'.repeat(52)}`, dealId: 42, startEpoch: 10, endEpoch: 100 });
  assert.equal(verifyStorageBlob(blob, fRec, { currentEpoch: 50 }).ok, true);
  assert.equal(verifyStorageBlob(blob, fRec, { currentEpoch: 100 }).ok, false);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'envelope-cas-'));
  try {
    const lRec = localCas.writeLocalBlob(tmp, blob);
    assert.equal(verifyStorageBlob(blob, lRec).ok, true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('MCP server enforces read-only gate and executes Merkle/digest verification', async () => {
  const mcp = createEnvelopeMcpServer({ offline: true, readOnly: true });
  const init = await mcp.handleRequest({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(init.result.serverInfo.name, 'dover.envelope.rails');

  const list = await mcp.handleRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  const names = list.result.tools.map((t) => t.name);
  assert.equal(names.includes('digest_canonical'), true);
  assert.equal(names.includes('store_blob_local'), false);

  const blocked = await mcp.handleRequest({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'store_blob_local', arguments: { storeDir: '/tmp', contentBase64: '' } },
  });
  assert.equal(blocked.result.isError, true);

  const leaf = Buffer.alloc(32, 7);
  const root = crypto.createHash('sha256').update(Buffer.from([0x00])).update(leaf).digest('hex');
  const merkle = await mcp.handleRequest({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: {
      name: 'verify_merkle_proof',
      arguments: { leafHex: leaf.toString('hex'), rootHex: root, count: 1, index: 0, siblings: [] },
    },
  });
  assert.equal(merkle.result.structuredContent.ok, true);
});

test('stateless HTTP API serves health, manifest, openapi, and verification endpoints', async () => {
  const api = createEnvelopeApiServer();
  const srv = await api.listen({ host: '127.0.0.1', port: 0 });
  const { port } = srv.address();
  try {
    const health = await fetch(`http://127.0.0.1:${port}/health`).then((r) => r.json());
    assert.equal(health.ok, true);
    assert.equal(health.stateless, true);

    const caps = await fetch(`http://127.0.0.1:${port}/v1/capabilities`).then((r) => r.json());
    assert.equal(caps.ok, true);
    assert.equal(caps.categories.chain.length, 4);
    assert.equal(caps.categories.storage.length, 5);

    const digest = await fetch(`http://127.0.0.1:${port}/v1/digest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ns: 'envelope', version: 1, kind: 'record', value: { b: 2, a: 1 } }),
    }).then((r) => r.json());
    assert.equal(digest.ok, true);
    assert.equal(digest.digest.startsWith('sha256:'), true);
  } finally {
    srv.close();
  }
});
