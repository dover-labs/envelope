#!/usr/bin/env python3
"""Independent Envelope v1 conformance checker.

Written from spec/v1.md and testvectors/v1/README.md only. Every
expected value in the vectors is recomputed and compared.

Usage:
  python3 conformance/check.py [--vectors DIR] [-v] [--vectors-decide]

  --vectors-decide apply the interpretations the vectors require where they
                    contradict the spec text (see verifier.OPTIONS); off by default,
                    so the default run is the literal spec reading.
"""

import argparse
import base64
import glob
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import strictjson  # noqa: E402
from strictjson import canonical, StrictJSONError  # noqa: E402
import primitives as pr  # noqa: E402
import ed25519_strict  # noqa: E402
import tlog  # noqa: E402
import nitro  # noqa: E402
import verifier  # noqa: E402


class Results:
    def __init__(self, verbose):
        self.items = []
        self.verbose = verbose

    def add(self, group, name, computed, expected, note=""):
        ok = computed == expected
        self.items.append((group, name, ok, computed, expected, note))
        if self.verbose or not ok:
            mark = "ok  " if ok else "FAIL"
            line = f"{mark} {group}: {name}"
            if not ok:
                line += f"\n       computed: {computed!r}\n       expected: {expected!r}"
                if note:
                    line += f"\n       note: {note}"
            print(line)
        return ok


def b64d(s):
    return base64.b64decode(s)



def check_keys(R, V):
    keys = strictjson.load(os.path.join(V, "keys.json"))
    for name, k in keys.items():
        seed = bytes.fromhex(k["seed_hex"])
        pub = ed25519_strict.public_from_seed(seed)
        R.add("keys", f"{name} public key from seed", pub.hex(), k["public_hex"])
        R.add("keys", f"{name} key id", pr.key_id(bytes.fromhex(k["public_hex"])), k["key_id"])
    R.add("keys", "enclave seed = SHA-256('enclave')",
          hashlib.sha256(b"enclave").hexdigest(), keys["enclave"]["seed_hex"])
    return keys


def check_encoding(R, V):
    enc = strictjson.load(os.path.join(V, "encoding.json"))
    for i, a in enumerate(enc["accept"]):
        try:
            v = strictjson.parse(a["input"].encode("utf-8"))
            got = canonical(v).decode("utf-8")
        except StrictJSONError as e:
            got = f"rejected: {e}"
        R.add("encoding", f"accept[{i}] canonical form", got, a["canonical"])
    for i, r in enumerate(enc["reject"]):
        raw = b64d(r["input_b64"])
        try:
            strictjson.parse(raw)
            got = "accepted"
        except StrictJSONError:
            got = "rejected"
        R.add("encoding", f"reject[{i}] ({r['why']})", got, "rejected")


def check_digest(R, V):
    for i, d in enumerate(strictjson.load(os.path.join(V, "digest.json"))):
        R.add("digest", f"[{i}] {d['ns']}/v{d['major']} {d['kind']}",
              pr.digest(d["ns"], d["major"], d["kind"], d["value"]), d["digest"])


def check_merkle(R, V):
    m = strictjson.load(os.path.join(V, "merkle.json"))
    pfx = m["prefix"].encode("ascii")
    R.add("merkle", "prefix is envelope/v1/", pfx, pr.ENVELOPE_PREFIX)
    T = pr.Merkle(pfx)
    leaves = m["leaves"]
    for n_s, root in m["plain_roots"].items():
        R.add("merkle", f"plain root of {n_s} leaves", T.root(leaves[:int(n_s)]), root)
    for n_s, root in m["counted_roots"].items():
        R.add("merkle", f"counted root of {n_s} leaves", T.counted_root(leaves[:int(n_s)]), root)
    for p in m["proofs"]:
        n, idx = p["n"], p["proof"]["index"]
        tag = f"proof index {idx} of {n}"
        R.add("merkle", f"{tag}: generated proof", T.proof(leaves[:n], idx), p["proof"])
        R.add("merkle", f"{tag}: leaf is leaves[{idx}]", leaves[idx], p["leaf"])
        R.add("merkle", f"{tag}: verifies against plain root",
              T.verify_plain(p["leaf"], p["proof"], m["plain_roots"][str(n)]), True)
        R.add("merkle", f"{tag}: verifies against counted root",
              T.verify_counted(p["leaf"], p["proof"], m["counted_roots"][str(n)], n), True)
    mal = m["malleable"]
    n = mal["n"]
    R.add("merkle", "malleable: alias proof against plain root",
          T.verify_plain(mal["leaf"], mal["alias_proof"], T.root(leaves[:n])), mal["valid_plain"])
    R.add("merkle", "malleable: alias proof against counted root",
          T.verify_counted(mal["leaf"], mal["alias_proof"], T.counted_root(leaves[:n]), n),
          mal["valid_counted"])


def check_signatures(R, V):
    for i, s in enumerate(strictjson.load(os.path.join(V, "signatures.json"))):
        pfx = pr.prefix(s["ns"], s["major"])
        msg = pr.message(pfx, s["sig_domain"], s["id"])
        R.add("signatures", f"[{i}] {s['about']}: message bytes", msg.hex(), s["message_hex"])
        ok, why = pr.verify_sig_value(bytes.fromhex(s["public_hex"]), msg, s["signature_b64"])
        R.add("signatures", f"[{i}] {s['about']}: validity", ok, s["valid"], why)


def check_tlog(R, V):
    t = strictjson.load(os.path.join(V, "tlog.json"))
    leaves = [x.encode("ascii") for x in t["leaves"]]
    hashes = [tlog.leaf_hash(x) for x in leaves]
    for i, p in enumerate(t["inclusion"]):
        n, idx = p["size"], p["index"]
        tag = f"inclusion index {idx} size {n}"
        R.add("tlog", f"{tag}: root", pr.b64encode(tlog.mth(hashes[:n])), p["root_b64"])
        R.add("tlog", f"{tag}: path", [pr.b64encode(h) for h in tlog.inclusion_path(hashes[:n], idx)],
              p["path_b64"])
        R.add("tlog", f"{tag}: verifies",
              tlog.verify_inclusion(tlog.leaf_hash(p["leaf_data"].encode("ascii")), idx, n,
                                    [b64d(h) for h in p["path_b64"]], b64d(p["root_b64"])), True)
    for p in t["consistency"]:
        m, n = p["old_size"], p["new_size"]
        tag = f"consistency {m} -> {n}"
        R.add("tlog", f"{tag}: path", [pr.b64encode(h) for h in tlog.consistency_path(hashes[:n], m)],
              p["path_b64"])
        R.add("tlog", f"{tag}: verifies",
              tlog.verify_consistency(m, n, b64d(p["old_root_b64"]), b64d(p["new_root_b64"]),
                                      [b64d(h) for h in p["path_b64"]]), True)
    cp = t["checkpoint"]
    R.add("tlog", "checkpoint: root of all leaves", pr.b64encode(tlog.mth(hashes)), cp["root_b64"])
    R.add("tlog", "checkpoint: size", len(leaves), cp["size"])
    for w in (1, 2, 3):
        res = tlog.verify_checkpoint(cp["note"], t["origin"], t["log_vkey"], t["witness_vkeys"], w)
        R.add("tlog", f"checkpoint: time bound w={w}", res.time_bound if res.ok else res.reason,
              cp[f"time_bound_w{w}"])
        if w == 1:
            R.add("tlog", "checkpoint: parsed size and root", (res.size, res.root and pr.b64encode(res.root)),
                  (cp["size"], cp["root_b64"]))
            order = []
            for wv in t["witness_vkeys"]:
                k = tlog.parse_vkey(wv, tlog.ALG_COSIG_V1)
                order.append(res.witness_times.get(k.public) if k else None)
            R.add("tlog", "checkpoint: witness times", order, cp["witness_times"])
    res = tlog.verify_checkpoint(cp["tampered_note"], t["origin"], t["log_vkey"], t["witness_vkeys"], 1)
    R.add("tlog", "tampered checkpoint validity", res.ok, cp["tampered_valid"], res.reason)
    R.add("tlog", "log key parses (C2SP Ed25519 vkey)", tlog.parse_vkey(t["log_vkey"], tlog.ALG_ED25519) is not None, True)


def check_nitro(R, V, keys):
    real = strictjson.load(os.path.join(V, "attestation", "nitro-aws-real.json"))
    R.add("nitro-real", "aws_root_sha256 equals spec sec. 9.4 fingerprint", real["aws_root_sha256"],
          nitro.AWS_ROOT_SHA256)
    for i, d in enumerate(real["documents"]):
        ev = b64d(d["evidence_b64"])
        tag = f"document {i}"
        try:
            doc = nitro.parse_cose(ev)
        except nitro.NitroError as e:
            R.add("nitro-real", f"{tag}: parses", str(e), "parses")
            continue
        R.add("nitro-real", f"{tag}: cabundle[0] SHA-256 is the AWS root",
              hashlib.sha256(doc.cabundle[0]).hexdigest(), real["aws_root_sha256"])
        R.add("nitro-real", f"{tag}: timestamp_ms", doc.timestamp_ms, d["timestamp_ms"])
        roots = nitro.accepted_roots(doc.cabundle)

        def chain_ok(at):
            try:
                leaf = nitro.verify_chain(doc, at, roots)
                nitro.verify_cose_signature(doc, leaf)
                return True, ""
            except nitro.NitroError as e:
                return False, str(e)
        ok, why = chain_ok(doc.timestamp_ms)
        R.add("nitro-real", f"{tag}: chain valid at document time", ok, d["chain_valid_at_document_time"], why)
        ok, why = chain_ok(doc.timestamp_ms + 86400 * 1000)
        R.add("nitro-real", f"{tag}: chain valid one day later", ok, d["chain_valid_one_day_later"], why)
        m, debug = nitro.measurement(doc)
        R.add("nitro-real", f"{tag}: measurement", m, d["measurement"])
        R.add("nitro-real", f"{tag}: debug enclave", debug, d["debug_enclave"])
        try:
            nitro.verify_document(ev)
            full = "accepted"
        except nitro.NitroError as e:
            full = "rejected: " + str(e)
        R.add("nitro-real", f"{tag}: full verification (debug documents are rejected)",
              full.startswith("accepted"), not d["debug_enclave"], full)

    syn = strictjson.load(os.path.join(V, "attestation", "nitro-synthetic.json"))
    root = b64d(syn["test_root_der_b64"])
    subj = syn["subject"]
    doc_time = pr.parse_timestamp(syn["document_time"]) * 1000

    def run(name, binding, esig_b64=None, test_root=root):
        ev = b64d(syn[name])
        try:
            doc, meas = nitro.verify_document(ev, test_root_der=test_root)
        except nitro.NitroError as e:
            return ("fail", str(e)), None
        if binding == "report-data":
            if doc.user_data != subj.encode("ascii"):
                return ("fail", "user_data does not name the subject"), doc
        else:
            ok, why = ed25519_strict.verify(doc.public_key, pr.message(pr.ENVELOPE_PREFIX, "enclave-sig", subj),
                                            b64d(esig_b64))
            if not ok:
                return ("fail", why), doc
        return ("ok", meas), doc

    (st, det), doc = run("report_data", "report-data")
    R.add("nitro-synthetic", "report_data: verifies under the test root with report-data binding", st, "ok", det)
    if doc:
        R.add("nitro-synthetic", "report_data: measurement", det, syn["measurement"])
        R.add("nitro-synthetic", "report_data: document_time", doc.timestamp_ms, doc_time)
    (st, det), doc = run("enclave_key", "enclave-key", syn["enclave_sig_b64"])
    R.add("nitro-synthetic", "enclave_key: verifies with enclave_sig_b64", st, "ok", det)
    if doc:
        R.add("nitro-synthetic", "enclave_key: public_key", doc.public_key.hex(), syn["enclave_public_key_hex"])
        R.add("nitro-synthetic", "enclave_key: public_key is the 'enclave' key",
              syn["enclave_public_key_hex"], keys["enclave"]["public_hex"])
        R.add("nitro-synthetic", "enclave_key: measurement", det, syn["measurement"])
    (st, det), _ = run("report_data", "report-data", test_root=None)
    R.add("nitro-synthetic", "report_data without the test root: refused (README)", st, "fail", det)
    for name, binding in (("debug_enclave", "report-data"), ("wrong_subject", "report-data"),
                          ("expired_leaf", "report-data")):
        (st, det), _ = run(name, binding)
        R.add("nitro-synthetic", f"{name}: rejected (implied by name)", st, "fail", det)
        if st == "fail":
            want = {"debug_enclave": "debug", "wrong_subject": "user_data", "expired_leaf": "not valid at"}[name]
            R.add("nitro-synthetic", f"{name}: rejected for the named reason", want in det, True, det)


def make_resolver(keys, names):
    r = verifier.KeyResolver()
    for n in names:
        r.add(bytes.fromhex(keys[n]["public_hex"]), "pinned")
    return r


def check_cases(R, V, keys):
    profile = verifier.DemoProfile()
    syn = strictjson.load(os.path.join(V, "attestation", "nitro-synthetic.json"))
    test_root = b64d(syn["test_root_der_b64"])
    files = sorted(glob.glob(os.path.join(V, "cases", "*.json")))
    for f in files:
        name = os.path.basename(f)[:-5]
        c = strictjson.load(f)
        num = int(name[:2])
        if num <= 22:
            res = make_resolver(keys, c["pinned_keys"])
            rep = verifier.verify(c["subject"], res, profile, policy=c["policy"], prev=c["prev"],
                                  sidecar=c["sidecar"],
                                  test_root_der=test_root if c["nitro_test_root"] else None)
            got = rep.expect_view()
            exp = c["expect"]
            for field in ("subject", "valid", "level", "policy", "unresolved_signers", "properties", "checks"):
                note = ""
                if field == "checks" and got[field] != exp[field]:
                    note = "; ".join(f"{n}={s} ({d})" for n, s, d in rep.checks if d)
                R.add(f"case {name}", field, got[field], exp[field], note)
        elif num == 23:
            res = make_resolver(keys, c["pinned_keys"])
            for label, els, exp in (("full chain", c["elements"], c["expect"]),
                                    ("truncated chain", c["truncated_elements"], c["truncated_expect"])):
                reports, checks, valid = verifier.verify_chain(els, res, profile, anchored_ids=c["anchored_ids"])
                R.add(f"case {name}", f"{label}: checks", [[n, s] for n, s, _ in checks], exp["checks"])
                R.add(f"case {name}", f"{label}: valid", valid, exp["valid"],
                      "; ".join(f"element {i} valid={r.valid}" for i, r in enumerate(reports)))
        elif num == 24:
            res = make_resolver(keys, c["pinned_keys"])
            rep = verifier.verify(c["subject"], res, profile, policy=c["policy"], sidecar=c["sidecar"])
            R.add(f"case {name}", "policy digest", verifier.policy_digest(c["policy"]), c["policy_digest"])
            try:
                att, rid = verifier.result_attestation(rep, profile, c["policy"], c["profile_subject"],
                                                       c["status"], window=None, profile_digest=None)
                R.add(f"case {name}", "result canonical bytes", canonical(att).decode(),
                      canonical(c["result"]).decode())
                R.add(f"case {name}", "result id", rid, c["result_id"])
                R.add(f"case {name}", "stated result_id is the digest of the stated result",
                      pr.digest(profile.ns, profile.major, "result", c["result"]), c["result_id"])
            except ValueError as e:
                R.add(f"case {name}", "result attestation", str(e), "derived")
        elif num == 25:
            rec = c["record"]
            bare = {k: v for k, v in rec.items() if k not in ("sig", "sig_set")}
            R.add(f"case {name}", "record id", pr.digest("demo", 1, "note", bare), c["record_id"])
            R.add(f"case {name}", "signed-form id", pr.digest("demo", 1, "note.signed", rec), c["signed_id"])
        else:
            R.add(f"case {name}", "known case number", num, "01..25")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vectors", default=os.path.join(HERE, "..", "testvectors", "v1"))
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--vectors-decide", action="store_true")
    a = ap.parse_args()
    if a.vectors_decide:
        for k in verifier.OPTIONS:
            verifier.OPTIONS[k] = True
    V = os.path.abspath(a.vectors)
    R = Results(a.verbose)
    keys = check_keys(R, V)
    check_encoding(R, V)
    check_digest(R, V)
    check_merkle(R, V)
    check_signatures(R, V)
    check_tlog(R, V)
    check_nitro(R, V, keys)
    check_cases(R, V, keys)

    groups = {}
    for g, _, ok, *_ in R.items:
        key = g.split(" ")[0] if g.startswith("case") else g
        t = groups.setdefault(key, [0, 0])
        t[0] += ok
        t[1] += 1
    print()
    for g, (p, n) in groups.items():
        print(f"  {g:16s} {p:4d}/{n:<4d}")
    passed = sum(1 for it in R.items if it[2])
    print(f"\n{passed}/{len(R.items)} vector items pass"
          + (" (with --vectors-decide)" if a.vectors_decide else ""))
    return 0 if passed == len(R.items) else 1


if __name__ == "__main__":
    sys.exit(main())
