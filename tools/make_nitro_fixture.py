#!/usr/bin/env python3
"""Synthetic AWS-Nitro-shaped attestation documents under a TEST root, for Envelope
conformance vectors (spec sec. 9.4, which allows a test root only in conformance tests).

Deterministic: keys derive from fixed seeds, certificate serials and times are fixed.
ECDSA signatures are randomized by the library, so re-running produces different
bytes; the committed fixture is the reference.

Usage: python3 tools/make_nitro_fixture.py <subject-id> <out.json>
"""
import base64, datetime, hashlib, json, sys
import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

def p384(seed: bytes):
    n = int.from_bytes(hashlib.sha512(seed).digest(), "big") % (2**383) + 1
    return ec.derive_private_key(n, ec.SECP384R1())

def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Envelope conformance"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])

T0 = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)

def cert(subject_key, subject_cn, issuer_key, issuer_cn, serial, ca, pathlen, days):
    b = (x509.CertificateBuilder().subject_name(name(subject_cn)).issuer_name(name(issuer_cn))
         .public_key(subject_key.public_key()).serial_number(serial)
         .not_valid_before(T0).not_valid_after(T0 + datetime.timedelta(days=days)))
    if ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=pathlen), critical=True)
        b = b.add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
    else:
        b = b.add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
    return b.sign(issuer_key, hashes.SHA384()).public_bytes(serialization.Encoding.DER)

def der_sig_to_raw(sig, size=48):
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    r, s = decode_dss_signature(sig)
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")

def document(leaf_key, chain, user_data, public_key, pcr0, ts_ms):
    doc = {
        "module_id": "i-envelope-conformance-enc0000000000000",
        "digest": "SHA384",
        "timestamp": ts_ms,
        "pcrs": {0: pcr0, 1: hashlib.sha384(b"pcr1").digest(), 2: hashlib.sha384(b"pcr2").digest(), 3: bytes(48)},
        "certificate": chain[-1],
        "cabundle": chain[:-1],
        "public_key": public_key,
        "user_data": user_data,
        "nonce": None,
    }
    payload = cbor2.dumps(doc)
    protected = cbor2.dumps({1: -35})
    sig_structure = cbor2.dumps(["Signature1", protected, b"", payload])
    sig = der_sig_to_raw(leaf_key.sign(sig_structure, ec.ECDSA(hashes.SHA384())))
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, sig]))

def main():
    subject = sys.argv[1]
    root_k, int_k, leaf_k = p384(b"root"), p384(b"intermediate"), p384(b"leaf")
    root = cert(root_k, "test-root", root_k, "test-root", 1, True, None, 3650)
    inter = cert(int_k, "test-intermediate", root_k, "test-root", 2, True, 0, 365)
    leaf = cert(leaf_k, "test-leaf", int_k, "test-intermediate", 3, False, None, 30)
    chain = [root, inter, leaf]
    ts = int((T0 + datetime.timedelta(days=10)).timestamp() * 1000)
    pcr0 = hashlib.sha384(b"pcr0").digest()
    enc_sk = ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"enclave").digest())
    enc_pk = enc_sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    msg = b"envelope/v1/enclave-sig\x00" + subject.encode()
    out = {
        "about": "Synthetic aws-nitro/1 documents under a test root. Production verifiers MUST NOT accept this root.",
        "subject": subject,
        "test_root_der_b64": base64.b64encode(root).decode(),
        "document_time": (T0 + datetime.timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "measurement": "nitro:sha384:" + ":".join(h.hex() for h in [pcr0, hashlib.sha384(b"pcr1").digest(), hashlib.sha384(b"pcr2").digest()]),
        "enclave_public_key_hex": enc_pk.hex(),
        "report_data": base64.b64encode(document(leaf_k, chain, subject.encode(), None, pcr0, ts)).decode(),
        "enclave_key": base64.b64encode(document(leaf_k, chain, None, enc_pk, pcr0, ts)).decode(),
        "enclave_sig_b64": base64.b64encode(enc_sk.sign(msg)).decode(),
        "debug_enclave": base64.b64encode(document(leaf_k, chain, subject.encode(), None, bytes(48), ts)).decode(),
        "wrong_subject": base64.b64encode(document(leaf_k, chain, b"sha256:" + b"0" * 64, None, pcr0, ts)).decode(),
        "expired_leaf": base64.b64encode(document(leaf_k, chain, subject.encode(), None, pcr0, int((T0 + datetime.timedelta(days=40)).timestamp() * 1000))).decode(),
    }
    json.dump(out, open(sys.argv[2], "w"), indent=2)
    print("wrote", sys.argv[2])

if __name__ == "__main__":
    main()
