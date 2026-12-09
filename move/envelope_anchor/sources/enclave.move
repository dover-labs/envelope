// Envelope v1 Sui binding: enclave registry for `aws-nitro/1` enclave-key
// attestations (spec sec. 9.3), following Sui's Nautilus pattern. The attestation is
// verified on chain once, at registration; each result is then checked against the
// registered Ed25519 key.
module envelope_anchor::enclave;

use sui::clock::Clock;
use sui::ed25519;
use sui::nitro_attestation::NitroAttestationDocument;

/// The PCRs are not an allowlisted measurement.
const EMeasurementNotAllowed: u64 = 0;
/// The document carries no 32-byte Ed25519 public key.
const EBadPublicKey: u64 = 1;
/// PCR0 is all zeros: a debug-mode enclave.
const EDebugEnclave: u64 = 2;
/// The capability belongs to another allowlist.
const EWrongCap: u64 = 3;
/// A PCR0, PCR1 or PCR2 value is not 48 bytes.
const EBadPcr: u64 = 4;

/// One measurement: PCR0, PCR1 and PCR2 of a published, reproducible build.
public struct Measurement has copy, drop, store {
    pcr0: vector<u8>,
    pcr1: vector<u8>,
    pcr2: vector<u8>,
}

/// Measurements a policy owner accepts, and how long an enclave key stays usable.
public struct Allowlist has key {
    id: UID,
    measurements: vector<Measurement>,
    max_age_ms: u64,
}

/// Authority to edit one allowlist.
public struct AllowlistCap has key, store {
    id: UID,
    allowlist: ID,
}

/// A registered enclave key.
public struct Enclave has key, store {
    id: UID,
    allowlist: ID,
    public_key: vector<u8>,
    measurement: Measurement,
    /// The attestation document's timestamp, in milliseconds.
    attested_ms: u64,
}

/// Create and share an allowlist; return its capability.
public fun new_allowlist(max_age_ms: u64, ctx: &mut TxContext): AllowlistCap {
    let list = Allowlist { id: object::new(ctx), measurements: vector[], max_age_ms };
    let cap = AllowlistCap { id: object::new(ctx), allowlist: object::id(&list) };
    transfer::share_object(list);
    cap
}

public fun measurement(pcr0: vector<u8>, pcr1: vector<u8>, pcr2: vector<u8>): Measurement {
    assert!(pcr0.length() == 48 && pcr1.length() == 48 && pcr2.length() == 48, EBadPcr);
    Measurement { pcr0, pcr1, pcr2 }
}

public fun add_measurement(cap: &AllowlistCap, list: &mut Allowlist, m: Measurement) {
    assert!(cap.allowlist == object::id(list), EWrongCap);
    if (!list.measurements.contains(&m)) list.measurements.push_back(m);
}

public fun remove_measurement(cap: &AllowlistCap, list: &mut Allowlist, m: Measurement) {
    assert!(cap.allowlist == object::id(list), EWrongCap);
    let (found, i) = list.measurements.index_of(&m);
    if (found) { list.measurements.remove(i); };
}

fun pcr(doc: &NitroAttestationDocument, index: u8): vector<u8> {
    let entries = doc.pcrs();
    let mut i = 0;
    while (i < entries.length()) {
        if (entries[i].index() == index) return *entries[i].value();
        i = i + 1;
    };
    vector[]
}

fun all_zero(v: &vector<u8>): bool {
    let mut i = 0;
    while (i < v.length()) {
        if (v[i] != 0) return false;
        i = i + 1;
    };
    true
}

/// Register an enclave from an attestation document that
/// `sui::nitro_attestation::load_nitro_attestation` verified earlier in the same
/// transaction.
public fun register(list: &Allowlist, doc: NitroAttestationDocument, ctx: &mut TxContext): Enclave {
    let m = measurement(pcr(&doc, 0), pcr(&doc, 1), pcr(&doc, 2));
    assert!(!all_zero(&m.pcr0), EDebugEnclave);
    assert!(list.measurements.contains(&m), EMeasurementNotAllowed);
    let pk = doc.public_key();
    assert!(pk.is_some() && pk.borrow().length() == 32, EBadPublicKey);
    Enclave {
        id: object::new(ctx),
        allowlist: object::id(list),
        public_key: *pk.borrow(),
        measurement: m,
        attested_ms: *doc.timestamp(),
    }
}

/// `"envelope/v1/enclave-sig" || 0x00 || ascii(subject id)` (spec sec. 4.3).
public fun enclave_message(subject: vector<u8>): vector<u8> {
    let mut msg = b"envelope/v1/enclave-sig";
    msg.push_back(0);
    msg.append(subject);
    msg
}

/// Check an enclave signature over a subject id with a raw key.
public fun check_signature(public_key: &vector<u8>, subject: vector<u8>, signature: &vector<u8>): bool {
    ed25519::ed25519_verify(signature, public_key, &enclave_message(subject))
}

/// True when the enclave is registered under this allowlist, its measurement is
/// listed, it is within `max_age_ms`, and it signed `subject`.
public fun verify(enclave: &Enclave, list: &Allowlist, subject: vector<u8>, signature: &vector<u8>, clock: &Clock): bool {
    is_current(enclave, list, clock)
        && check_signature(&enclave.public_key, subject, signature)
}

/// True when the enclave is registered under this allowlist, its measurement is
/// listed, and it is within `max_age_ms`.
public fun is_current(enclave: &Enclave, list: &Allowlist, clock: &Clock): bool {
    let now = clock.timestamp_ms();
    enclave.allowlist == object::id(list)
        && list.measurements.contains(&enclave.measurement)
        && (now <= enclave.attested_ms || now - enclave.attested_ms <= list.max_age_ms)
}

public fun public_key(e: &Enclave): &vector<u8> { &e.public_key }
public fun attested_ms(e: &Enclave): u64 { e.attested_ms }
