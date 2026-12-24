# Envelope Opt-In Rails

Optional, zero-dependency infrastructure adapters for Envelope v1. Core Rust, C99, and Lean 4 verifiers do not depend on anything in this directory.

## Categories

- `agentic/`: Neutral `dover.rail/1` capability descriptor (`manifest.json`), MCP 2025-03-26 JSON-RPC server (`mcp-server.mjs`), and JSON CLI (`cli.mjs`). Defaults to `--offline` and `--read-only`.
- `api/`: Stateless loopback HTTP/JSON verification server (`http-server.mjs`) and OpenAPI 3.1.0 specification (`openapi.json`).
- `chain/`: Neutral anchor and enclave-registry adapters implementing `spec/v1.md` §7.5 and §9.3 (`INTERFACE.md`, `registry.mjs`). Specific runtimes are nested inside this directory.
- `storage/`: Content-addressed blob storage adapters binding artifacts to `sha256:` digests (`INTERFACE.md`, `registry.mjs`). Specific networks are nested inside this directory.
- `attestation/`: Hardware and TEE provenance profile router (`INTERFACE.md`, `registry.mjs`).
- `metering/`: Strictly opt-in operator HTTP 402 challenge/receipt adapters (`INTERFACE.md`, `registry.mjs`).

## Verification

```bash
node --test rails/tests/rails.test.mjs
```
