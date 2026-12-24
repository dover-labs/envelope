# Chain Anchor and Enclave Registry Rail (`chain/`)

Status: Draft v1.0 · License: Apache-2.0

## Contract

Implements `spec/v1.md` §7.5 (Chain Anchor) and §9.3 (Enclave Registry) without coupling the Envelope core verifier to any blockchain runtime.

Every nested adapter under `rails/chain/<adapter>/adapter.mjs` exports:

- `describe()`: adapter metadata (`id`, `unsignedOnly: true`, `noSpendKeys: true`).
- `prepareIntent(action, params)`: builds a deterministic unsigned `dover.chain-intent/1` payload (`anchor` or `register_enclave`) for an external signer.
- `verifyReceipt(receipt, policy)`: confirms an `envelope.anchor/1` chain receipt against a pinned contract/package identifier, exact 32-byte `anchored_root`, integer `count >= 1`, and finalized consensus timestamp.

## Nested Adapters

- `evm/`: Solidity `^0.8.24` (`EnvelopeAnchor.sol`, `EnclaveRegistry.sol`), ABI JSON, deterministic unsigned calldata builder, and receipt verifier.
- `sui/`: Move 2024 package (`envelope_anchor::anchor`, `envelope_anchor::enclave`), unsigned PTB call intent builder, and event receipt verifier.
