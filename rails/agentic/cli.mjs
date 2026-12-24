#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Bare-binary JSON-in / JSON-out CLI for Envelope v1 opt-in rails.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson, envelopeDigest } from '../lib/canonical.mjs';
import { scanRailsTree } from '../lib/opsec-scan.mjs';
import { listChainAdapters, prepareChainIntent, verifyChainReceipt } from '../chain/registry.mjs';
import { listStorageAdapters, prepareStoragePutIntent, verifyStorageReceipt } from '../storage/registry.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RAILS_DIR = path.resolve(HERE, '..');

function emit(obj, code = 0) {
  process.stdout.write(`${canonicalJson(obj)}\n`);
  process.exit(code);
}

const args = process.argv.slice(2).filter((a) => a !== '--json' && a !== '--offline' && a !== '--air-gap');
const cmd = args[0] || 'capabilities';

try {
  if (cmd === 'capabilities') {
    emit({ ok: true, protocol: 'envelope', chain: listChainAdapters(), storage: listStorageAdapters() });
  } else if (cmd === 'manifest') {
    emit(JSON.parse(fs.readFileSync(path.join(RAILS_DIR, 'manifest.json'), 'utf8')));
  } else if (cmd === 'digest') {
    const payload = JSON.parse(fs.readFileSync(args[1], 'utf8'));
    emit({ ok: true, digest: envelopeDigest('envelope', 1, args[2] || 'record', payload) });
  } else if (cmd === 'prepare-anchor') {
    const req = JSON.parse(fs.readFileSync(args[1], 'utf8'));
    emit(prepareChainIntent(req.adapter, req.action || 'anchor', req.params || {}));
  } else if (cmd === 'verify-anchor') {
    const req = JSON.parse(fs.readFileSync(args[1], 'utf8'));
    const res = verifyChainReceipt(req.receipt, req.policy || {});
    emit(res, res.ok ? 0 : 1);
  } else if (cmd === 'prepare-storage') {
    const bytes = fs.readFileSync(args[2]);
    emit(prepareStoragePutIntent(args[1], bytes));
  } else if (cmd === 'verify-storage') {
    const rec = JSON.parse(fs.readFileSync(args[1], 'utf8'));
    const res = verifyStorageReceipt(rec);
    emit(res, res.ok ? 0 : 1);
  } else if (cmd === 'scan') {
    const res = scanRailsTree(RAILS_DIR);
    emit(res, res.ok ? 0 : 1);
  } else {
    emit({ ok: false, error: `Unknown command: ${cmd}` }, 2);
  }
} catch (err) {
  emit({ ok: false, error: err instanceof Error ? err.message : String(err) }, 2);
}
