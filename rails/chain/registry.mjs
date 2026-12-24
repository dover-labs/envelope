// SPDX-License-Identifier: Apache-2.0
// Plug-and-play category router for Envelope v1 opt-in chain adapters.
import { filterEnabledAdapters } from '../lib/plugin-loader.mjs';
import * as bitcoin from './bitcoin/adapter.mjs';
import * as evm from './evm/adapter.mjs';
import * as solana from './solana/adapter.mjs';
import * as sui from './sui/adapter.mjs';

const ALL_ADAPTERS = Object.freeze({ evm, sui, bitcoin, solana });
const activeAdapters = () => filterEnabledAdapters('chain', ALL_ADAPTERS);

export function listChainAdapters() {
  return Object.values(activeAdapters()).map((a) => a.describe());
}

export function getChainAdapter(id) {
  const adapter = activeAdapters()[String(id || '')];
  if (!adapter) throw new Error(`Unknown or disabled chain adapter: ${id}`);
  return adapter;
}

export function prepareChainIntent(adapterId, action, params = {}) {
  return getChainAdapter(adapterId).prepareIntent(action, params);
}

export function verifyChainReceipt(receipt, policy = {}) {
  const active = activeAdapters();
  if (receipt?.adapter && active[receipt.adapter]) {
    return active[receipt.adapter].verifyReceipt(receipt, policy);
  }
  const logId = String(receipt?.log?.id || '');
  if (logId.startsWith('eip155:') && active.evm) return active.evm.verifyReceipt(receipt, policy);
  if (logId.startsWith('sui:') && active.sui) return active.sui.verifyReceipt(receipt, policy);
  if (logId.startsWith('bip122:') && active.bitcoin) return active.bitcoin.verifyReceipt(receipt, policy);
  if (logId.startsWith('solana:') && active.solana) return active.solana.verifyReceipt(receipt, policy);
  return { ok: false, reason: `UNSUPPORTED_OR_DISABLED_CHAIN_LOG:${logId}` };
}
