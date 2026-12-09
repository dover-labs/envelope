# Envelope Sui Binding

`envelope_anchor` implements chain anchors (`spec/v1.md` sec. 7.5) and the `aws-nitro/1` enclave registry (sec. 9.3, Nautilus pattern).

| Module | Functions |
| :--- | :--- |
| `anchor` | `anchor(root, count, clock, ctx)` emits `Anchored { root, count, timestamp_ms, sender }`. Any sender may call it. |
| `enclave` | Stores PCR0-2 measurement allowlists and maximum key age. `register` verifies a Nitro document via `sui::nitro_attestation::load_nitro_attestation` and creates an `Enclave` object. `verify` checks a subject signature, measurement, and age. `is_current` checks that a measurement stays listed within the maximum age. |

Tests use the Nautilus example attestation from the Sui framework and the enclave signature in `testvectors/v1/attestation/nitro-synthetic.json`.

Run unit tests with a high gas limit for on-chain Nitro verification:

```bash
sui move test --path move/envelope_anchor --gas-limit 100000000000
```

Sui CLI 1.68.1 passes 6 of 6 tests. No network deployment exists.
