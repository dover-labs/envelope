"""Envelope verification procedure (spec sec. 5-sec. 16) and the demo profile
(testvectors/v1/README.md). Written from the spec text alone."""

from strictjson import canonical, parse, StrictJSONError, is_valid_value
from primitives import (
    ENVELOPE_PREFIX, KEY_ID_RE, Merkle, b64decode_canonical, digest, format_timestamp,
    is_decimal_string, is_id, key_id, message, parse_timestamp, prefix, verify_sig_value,
)
import ed25519_strict
import nitro
import tlog

PROPERTIES = ["signed", "reproduced", "anchored", "attested", "inputs_attested", "cosigned"]
RESERVED_ATTESTATION_TYPES = {"amd-sev-snp/1", "intel-tdx/1", "nvidia-gpu/1"}
LIMITATIONS = [
    "A signature shows which key produced these bytes. It does not show that the content is true.",
    "An anchor shows that an identifier existed by the anchor's time bound. It does not show that "
    "the record is true or complete, and records produced after the last anchor can still be withheld.",
    "An attestation shows what measured software reported inside vendor hardware. It does not "
    "exclude physical attacks on that hardware or a compromised vendor.",
    "A co-signature shows that its signer also signed. It does not show that the signers are "
    "independent of each other.",
]

OPTIONS = {
    "reproduced_requires_valid": True,
}


def _int(x):
    return isinstance(x, int) and not isinstance(x, bool)



class KeyResolver:
    def __init__(self):
        self.keys = {}

    def add(self, public: bytes, cls="pinned"):
        self.keys[key_id(public)] = (public, cls)

    def resolve(self, kid):
        return self.keys.get(kid)



class DemoProfile:
    ns, major = "demo", 1
    record_schema, record_kind = "demo.note/1", "note"
    bundle_schema, bundle_kind, id_member = "demo.batch/1", "batch", "id"
    sig_member, sig_set_member = "sig", "sig_set"
    limitation = "Demo profile: for conformance testing only."
    body_members = {"schema", "created_at", "producer", "window", "records", "result",
                    "limitations", "prev"}
    maps_window = True
    maps_profile_ref = False
    inputs_attested = "not_applicable"

    @property
    def prefix(self):
        return prefix(self.ns, self.major)

    def kind_of_schema(self, schema):
        # sec. 5.1: schema id with the namespace and version removed.
        head = self.ns + "."
        tail = "/" + str(self.major)
        if isinstance(schema, str) and schema.startswith(head) and schema.endswith(tail):
            return schema[len(head):-len(tail)]
        return None

    # role accessors (sec. 5.3)
    def producer_key_id(self, body):
        p = body.get("producer")
        return p.get("key_id") if isinstance(p, dict) else None

    def window(self, body):
        return body.get("window")

    def records(self, body):
        return body.get("records")

    def result(self, body):
        return body.get("result")

    def prev(self, body):
        return body.get("prev")

    def note_ok(self, rec, allow_sigs):
        if not isinstance(rec, dict):
            return False, "record is not an object"
        members = set(rec)
        if allow_sigs:
            members -= {self.sig_member, self.sig_set_member}
        if members != {"schema", "text", "n"}:
            return False, f"note members are {sorted(set(rec))}"
        if rec["schema"] != self.record_schema:
            return False, "note schema"
        if not isinstance(rec["text"], str):
            return False, "text is not a string"
        if not (_int(rec["n"]) and rec["n"] >= 0):
            return False, "n is not an integer >= 0"
        return True, "ok"

    def body_ok(self, body):
        if not isinstance(body, dict):
            return False, "body is not an object"
        if set(body) != self.body_members:
            return False, f"body members are {sorted(body)}"
        if body["schema"] != self.bundle_schema:
            return False, "schema"
        if parse_timestamp(body["created_at"]) is None:
            return False, "created_at is not a timestamp"
        p = body["producer"]
        if not (isinstance(p, dict) and set(p) == {"key_id"} and isinstance(p["key_id"], str)
                and KEY_ID_RE.match(p["key_id"])):
            return False, "producer is not {key_id}"
        w = body["window"]
        if not (isinstance(w, dict) and set(w) == {"start", "end"}):
            return False, "window is not {start, end}"
        r = body["records"]
        if not (isinstance(r, dict) and set(r) == {"count", "root", "inline"}):
            return False, "records is not {count, root, inline}"
        if not (_int(r["count"]) and r["count"] >= 0):
            return False, "records.count"
        if not is_id(r["root"]):
            return False, "records.root is not an identifier"
        if not (r["inline"] is None or isinstance(r["inline"], list)):
            return False, "records.inline is neither null nor an array"
        res = body["result"]
        if not (isinstance(res, dict) and set(res) == {"sum"} and is_decimal_string(res["sum"])):
            return False, "result is not {sum: decimal string}"
        if body["limitations"] != [self.limitation]:
            return False, "limitations"
        if not (body["prev"] is None or is_id(body["prev"])):
            return False, "prev is neither null nor an identifier"
        return True, "ok"

    def inline_id(self, rec):
        return digest(self.ns, self.major, self.record_kind, rec)

    def engine(self, records):
        """Returns (result, None) or (None, refusal reason)."""
        total = 0
        for rec in records:
            ok, why = self.note_ok(rec, allow_sigs=False)
            if not ok:
                return None, f"engine refuses: {why}"
            total += rec["n"]
        return {"sum": str(total)}, None



class Report:
    def __init__(self):
        self.checks = []          # (name, status, detail)
        self.subject_id = None
        self.valid = False
        self.properties = {p: "false" for p in PROPERTIES}
        self.level = None
        self.policy = None
        self.unresolved_signers = []
        self.limitations = list(LIMITATIONS)
        self.verified_signers = []
        self.subject_signer_ids = []
        self.anchor_results = []  # dicts for confirmed anchors
        self.cosigners = set()    # distinct key ids whose cosignature counts
        self.container = None
        self.value = None

    def add(self, name, status, detail=""):
        self.checks.append((name, status, detail))

    def status(self, name):
        for n, s, _ in self.checks:
            if n == name:
                return s
        return None

    def expect_view(self):
        return {
            "subject": self.subject_id,
            "valid": self.valid,
            "level": self.level,
            "policy": self.policy,
            "unresolved_signers": list(self.unresolved_signers),
            "properties": dict(self.properties),
            "checks": [[n, s] for n, s, _ in self.checks],
        }


def _sig_obj_ok(s):
    return (isinstance(s, dict) and set(s) == {"alg", "key_id", "value"}
            and all(isinstance(s[k], str) for k in s))



def verify(subject, resolver, profile, policy=None, params=None, prev=None, sidecar=None,
           test_root_der=None):
    rep = Report()

    # 1 input.strict
    try:
        if isinstance(subject, (bytes, bytearray)):
            value = parse(bytes(subject))
        else:
            value = parse(canonical(subject))
        rep.add("input.strict", "pass")
    except StrictJSONError as e:
        rep.add("input.strict", "fail", str(e))
        return _finish(rep, profile, policy)
    rep.value = value

    # 2 container.shape
    container, why = None, ""
    if not isinstance(value, dict):
        why = "subject is not an object"
    elif "schema" in value and "body" not in value:
        container = "record"
        sm, ssm = profile.sig_member, profile.sig_set_member
        if sm in value and ssm in value:
            container, why = None, "both sig and sig_set"
        elif sm in value and not _sig_obj_ok(value[sm]):
            container, why = None, "sig is not a signature object"
        elif ssm in value:
            ss = value[ssm]
            if not (isinstance(ss, list) and ss and all(_sig_obj_ok(s) for s in ss)):
                container, why = None, "sig_set is not a non-empty array of signature objects"
            elif len({s["key_id"] for s in ss}) != len(ss):
                container, why = None, "duplicate key ids in sig_set"
    elif set(value) == {profile.id_member, "body", "signature"}:
        if isinstance(value["body"], dict) and _sig_obj_ok(value["signature"]) \
                and isinstance(value[profile.id_member], str):
            container = "bundle"
        else:
            why = "bundle members have the wrong types"
    else:
        why = "members match no container shape"
    if container is None:
        rep.add("container.shape", "fail", why)
        return _finish(rep, profile, policy)
    rep.add("container.shape", "pass", container)
    rep.container = container

    # 3 schema
    if container == "record":
        ok = value["schema"] == profile.record_schema
    else:
        ok = value["body"].get("schema") == profile.bundle_schema
    if not ok:
        rep.add("schema", "fail", "schema id not defined by the profile")
        return _finish(rep, profile, policy)
    rep.add("schema", "pass")

    # 4 id
    if container == "record":
        bare = {k: v for k, v in value.items() if k not in (profile.sig_member, profile.sig_set_member)}
        kind = profile.kind_of_schema(value["schema"])
        try:
            sid = digest(profile.ns, profile.major, kind, bare)
            rep.subject_id = sid
            rep.add("id", "pass", sid)
        except ValueError as e:
            rep.add("id", "fail", str(e))
    else:
        body = value["body"]
        stated = value[profile.id_member]
        try:
            sid = digest(profile.ns, profile.major, profile.bundle_kind, body)
        except ValueError as e:
            sid = None
            rep.add("id", "fail", str(e))
        if sid is not None:
            rep.subject_id = sid
            rep.add("id", "pass" if sid == stated else "fail",
                    "recomputed id equals stated id" if sid == stated else f"recomputed {sid}")
    sid = rep.subject_id

    # 5 key.pinned / 6 signature
    if container == "record":
        sigs = []
        if profile.sig_member in value:
            sigs = [value[profile.sig_member]]
        elif profile.sig_set_member in value:
            sigs = value[profile.sig_set_member]
        domain = "sig"
        rep.subject_signer_ids = [s["key_id"] for s in sigs]
        resolved = [(s, resolver.resolve(s["key_id"])) for s in sigs]
        rep.unresolved_signers = [s["key_id"] for s, r in resolved if r is None]
        resolved = [(s, r) for s, r in resolved if r is not None]
        if not sigs:
            rep.add("key.pinned", "skipped", "unsigned record")
        elif not resolved:
            rep.add("key.pinned", "skipped", "no signing key resolves")
        else:
            rep.add("key.pinned", "pass", f"{len(resolved)} resolved")
        pinned_status = rep.status("key.pinned")
    else:
        body = value["body"]
        s = value["signature"]
        domain = "bundle-signature"
        pk = profile.producer_key_id(body)
        rep.subject_signer_ids = [s["key_id"]] + ([pk] if isinstance(pk, str) and pk != s["key_id"] else [])
        r = resolver.resolve(s["key_id"])
        if r is None:
            rep.unresolved_signers = [s["key_id"]]
        if pk != s["key_id"]:
            rep.add("key.pinned", "fail", "producer key id differs from the signature key id")
            resolved = []
        elif r is None:
            rep.add("key.pinned", "fail", "producer key does not resolve")
            resolved = []
        else:
            rep.add("key.pinned", "pass")
            resolved = [(s, r)]
        pinned_status = rep.status("key.pinned")

    if pinned_status != "pass" or sid is None:
        rep.add("signature", "skipped", "check key.pinned did not pass")
    else:
        bad = []
        msg = message(profile.prefix, domain, sid)
        for s, (pub, cls) in resolved:
            if s["alg"] != "ed25519":
                bad.append(f"{s['key_id']}: alg is not ed25519")
                continue
            ok, why = verify_sig_value(pub, msg, s["value"])
            if ok:
                rep.verified_signers.append((s["key_id"], cls))
            else:
                bad.append(f"{s['key_id']}: {why}")
        rep.add("signature", "fail" if bad else "pass", "; ".join(bad))

    # 7 profile.body
    if container == "record":
        ok, why = profile.note_ok(value, allow_sigs=True)
    else:
        ok, why = profile.body_ok(value["body"])
    rep.add("profile.body", "pass" if ok else "fail", why)

    # 8 profile.metadata
    if container == "record":
        rep.add("profile.metadata", "pass", "no window mapped for records")
    else:
        w = profile.window(value["body"])
        st = parse_timestamp(w.get("start")) if isinstance(w, dict) else None
        en = parse_timestamp(w.get("end")) if isinstance(w, dict) else None
        if st is None or en is None:
            rep.add("profile.metadata", "fail", "window is not two timestamps")
        elif not st < en:
            rep.add("profile.metadata", "fail", "window start is not before end")
        else:
            rep.add("profile.metadata", "pass")

    # 9-14
    if container == "record":
        for name in ("records.root", "records.wellformed", "profile.digest", "result.reproduce",
                     "chain.link", "chain.order"):
            rep.add(name, "skipped", "record")
    else:
        _bundle_checks(rep, value, profile, params, prev)

    rep.valid = not any(s == "fail" for _, s, _ in rep.checks)

    # 15-18 evidence
    if sidecar is not None:
        _evidence(rep, sidecar, resolver, policy, test_root_der)

    return _finish(rep, profile, policy)


def _bundle_checks(rep, value, profile, params, prev):
    body = value["body"]
    recs = profile.records(body)
    inline = recs.get("inline") if isinstance(recs, dict) else None
    window = profile.window(body)

    # 9 records.root
    ids = None
    if inline is None:
        rep.add("records.root", "skipped", "digests-only")
    else:
        try:
            ids = [profile.inline_id(r) for r in inline]
            root = Merkle(profile.prefix).root(ids)
            ok = recs.get("count") == len(inline) and root == recs.get("root")
            rep.add("records.root", "pass" if ok else "fail",
                    "" if ok else f"count {len(inline)} root {root}")
        except (ValueError, StrictJSONError) as e:
            rep.add("records.root", "fail", str(e))

    # 10 records.wellformed
    if inline is None:
        rep.add("records.wellformed", "skipped", "digests-only")
    else:
        problems = []
        for k, r in enumerate(inline):
            ok, why = profile.note_ok(r, allow_sigs=False)
            if not ok:
                problems.append(f"record {k}: {why}")
        if ids is not None and any(not ids[k] < ids[k + 1] for k in range(len(ids) - 1)):
            problems.append("records are not strictly increasing by id")
        # Demo notes carry no time, so "each lies in the window" is vacuous.
        rep.add("records.wellformed", "fail" if problems else "pass", "; ".join(problems))

    # 11 profile.digest (the demo profile maps no profile_ref, README)
    if not profile.maps_profile_ref or params is None:
        rep.add("profile.digest", "skipped", "no profile_ref mapped or no parameter document")
    else:
        raise NotImplementedError("profile_ref digests are not used by the demo profile")

    # 12 result.reproduce
    if inline is None:
        rep.add("result.reproduce", "skipped", "records not inline")
    else:
        out, refusal = profile.engine(inline)
        if refusal:
            rep.add("result.reproduce", "fail", refusal)
        else:
            ok = canonical(out) == canonical(profile.result(body))
            rep.add("result.reproduce", "pass" if ok else "fail",
                    "" if ok else f"engine gives {canonical(out).decode()}")

    # 13 chain.link, 14 chain.order
    if prev is None:
        rep.add("chain.link", "skipped", "no previous element supplied")
        rep.add("chain.order", "skipped", "no previous element supplied")
        return
    prev_id = None
    if isinstance(prev, dict) and isinstance(prev.get("body"), dict):
        try:
            prev_id = digest(profile.ns, profile.major, profile.bundle_kind, prev["body"])
        except (ValueError, StrictJSONError):
            prev_id = None
    link = profile.prev(body)
    rep.add("chain.link", "pass" if (prev_id is not None and link == prev_id) else "fail",
            f"prev {link} vs previous element {prev_id}")
    if not profile.maps_window:
        rep.add("chain.order", "skipped", "profile maps no window")
        return
    pw = profile.window(prev["body"]) if prev_id is not None else None
    st = parse_timestamp(window.get("start")) if isinstance(window, dict) else None
    pe = parse_timestamp(pw.get("end")) if isinstance(pw, dict) else None
    if st is None or pe is None:
        rep.add("chain.order", "fail", "windows are not timestamps")
    else:
        rep.add("chain.order", "pass" if st >= pe else "fail",
                "window.start at or after previous window.end" if st >= pe else "windows overlap")



def _policy_logs(policy):
    if not isinstance(policy, dict) or not isinstance(policy.get("logs"), list):
        return []
    return [l for l in policy["logs"] if isinstance(l, dict)]


def _evidence(rep, sidecar, resolver, policy, test_root_der):
    sid = rep.subject_id
    ok = (isinstance(sidecar, dict)
          and set(sidecar) == {"schema", "subject", "anchors", "attestations", "cosignatures"}
          and sidecar["schema"] == "envelope.sidecar/1"
          and isinstance(sidecar["anchors"], list)
          and isinstance(sidecar["attestations"], list)
          and isinstance(sidecar["cosignatures"], list)
          and is_valid_value(sidecar))
    if not ok:
        rep.add("sidecar", "fail", "sidecar does not parse")
        return
    if sid is None or sidecar["subject"] != sid:
        rep.add("sidecar", "fail", "sidecar names another subject")
        return
    rep.add("sidecar", "pass")

    for i, el in enumerate(sidecar["anchors"]):
        status, detail, info = verify_anchor(el, sid, policy)
        rep.add(f"anchor.{i}", status, detail)
        if status == "pass":
            rep.anchor_results.append(info)
    for i, el in enumerate(sidecar["attestations"]):
        status, detail = verify_attestation(el, sid, policy, rep, test_root_der)
        rep.add(f"attestation.{i}", status, detail)
    for i, el in enumerate(sidecar["cosignatures"]):
        status, detail = verify_cosignature(el, sid, policy, resolver, rep)
        rep.add(f"cosignature.{i}", status, detail)
        if status == "pass":
            rep.cosigners.add(el["key_id"])


def verify_anchor(el, subject_id, policy):
    """Spec sec. 7.3, 7.4, 8.4. Returns (status, detail, info)."""
    if not (isinstance(el, dict) and set(el) == {"receipt", "proof"}):
        return "fail", "anchor element is not {receipt, proof}", None
    r, proof = el["receipt"], el["proof"]
    if not (isinstance(r, dict)
            and set(r) == {"schema", "anchored_root", "count", "log", "entry", "anchored_at"}
            and r["schema"] == "envelope.anchor/1"
            and is_id(r["anchored_root"])
            and _int(r["count"]) and r["count"] >= 1
            and isinstance(r["log"], dict) and set(r["log"]) == {"type", "id"}
            and isinstance(r["log"]["type"], str) and isinstance(r["log"]["id"], str)
            and isinstance(r["entry"], dict)
            and parse_timestamp(r["anchored_at"]) is not None):
        return "fail", "receipt is not well-formed", None
    ltype, lid = r["log"]["type"], r["log"]["id"]
    if ltype not in ("envelope-log", "chain"):
        return "unsupported", f"log type {ltype} not implemented", None
    entry = r["entry"]
    if ltype == "envelope-log":
        if not (set(entry) == {"leaf_index", "checkpoint", "inclusion"}
                and _int(entry["leaf_index"]) and entry["leaf_index"] >= 0
                and isinstance(entry["checkpoint"], str)
                and isinstance(entry["inclusion"], list)):
            return "fail", "envelope-log entry is not well-formed", None
        incl = [b64decode_canonical(h) for h in entry["inclusion"]]
        if any(h is None or len(h) != 32 for h in incl):
            return "fail", "inclusion hash is not canonical base64 of 32 bytes", None
    else:
        if not (set(entry) == {"package", "tx_digest", "event_seq", "checkpoint"}):
            return "fail", "chain entry is not well-formed", None
    m = Merkle(ENVELOPE_PREFIX)
    if not Merkle.proof_shape_ok(proof):
        return "fail", "proof is not well-formed", None
    if not m.verify_counted(subject_id, proof, r["anchored_root"], r["count"]):
        return "fail", "proof does not show the subject at its position in the counted root", None

    pl = [l for l in _policy_logs(policy) if l.get("type") == ltype and l.get("id") == lid]
    if not pl:
        return "unconfirmed", "log not accepted by the policy", None
    pl = pl[0]
    if ltype == "chain":
        if pl.get("package") is None:
            return "unconfirmed", "no package pinned", None
        return "unconfirmed", "no chain client", None

    w = pl.get("witness_threshold")
    if not pl.get("log_key") or not pl.get("witnesses") or not _int(w) or w < 1:
        return "unconfirmed", "no log key or witness pinned", None
    cp = tlog.verify_checkpoint(entry["checkpoint"], lid, pl["log_key"], pl["witnesses"], w)
    if not cp.ok:
        return "fail", cp.reason, None
    li = entry["leaf_index"]
    if not li < cp.size:
        return "fail", "leaf_index is not below the tree size", None
    if not tlog.verify_inclusion(tlog.leaf_hash(r["anchored_root"].encode("ascii")), li, cp.size,
                                 incl, cp.root):
        return "fail", "RFC 6962 inclusion proof does not verify", None
    info = {
        "log": {"type": ltype, "id": lid},
        "anchored_root": r["anchored_root"],
        "time_bound": cp.time_bound,
        "receipt_id": digest("envelope", 1, "anchor", r),
        "position": proof["index"],
        "count": r["count"],
    }
    return "pass", f"time bound {format_timestamp(cp.time_bound)}", info


def verify_attestation(el, subject_id, policy, rep, test_root_der):
    """Spec sec. 9. Returns (status, detail)."""
    if not (isinstance(el, dict)
            and set(el) == {"schema", "type", "subject", "binding", "evidence", "enclave_sig"}
            and el["schema"] == "envelope.attestation/1"
            and isinstance(el["type"], str)):
        return "fail", "attestation is not well-formed"
    if el["subject"] != subject_id:
        return "fail", "attestation names another subject"
    if el["type"] in RESERVED_ATTESTATION_TYPES or el["type"] != "aws-nitro/1":
        return "unsupported", f"attestation type {el['type']} not implemented"
    binding = el["binding"]
    evidence = b64decode_canonical(el["evidence"])
    if evidence is None:
        return "fail", "evidence is not canonical base64"
    if binding == "report-data":
        if el["enclave_sig"] is not None:
            return "fail", "enclave_sig must be null for report-data"
        esig = None
    elif binding == "enclave-key":
        esig = b64decode_canonical(el["enclave_sig"])
        if esig is None or len(esig) != 64:
            return "fail", "enclave_sig is not canonical base64 of 64 bytes"
    else:
        return "fail", "unknown binding"
    try:
        doc, meas = nitro.verify_document(evidence, test_root_der=test_root_der)
    except nitro.NitroError as e:
        return "fail", str(e)
    if binding == "report-data":
        if doc.user_data != subject_id.encode("ascii"):
            return "fail", "user_data does not name the subject"
    else:
        pk = doc.public_key
        if not isinstance(pk, bytes) or len(pk) != 32:
            return "fail", "public_key is not a 32-byte Ed25519 key"
        ok, why = ed25519_strict.verify(pk, message(ENVELOPE_PREFIX, "enclave-sig", subject_id), esig)
        if not ok:
            return "fail", f"enclave_sig does not verify: {why}"

    entries = []
    if isinstance(policy, dict) and isinstance(policy.get("attestations"), list):
        entries = [a for a in policy["attestations"]
                   if isinstance(a, dict) and a.get("type") == el["type"]]
    if not entries or not any(meas in (a.get("measurements") or []) for a in entries):
        return "unconfirmed", "measurement not allowlisted"
    entry = [a for a in entries if meas in (a.get("measurements") or [])][0]
    if binding == "enclave-key":
        ekid = key_id(doc.public_key)
        if ekid not in [k for k, _ in rep.verified_signers]:
            return "unconfirmed", "enclave key did not sign the subject"
        max_age = entry.get("max_age_seconds")
        if not _int(max_age):
            return "unconfirmed", "no max_age_seconds"
        limit_ms = doc.timestamp_ms + max_age * 1000
        if not any(a["time_bound"] * 1000 <= limit_ms for a in rep.anchor_results):
            return "unconfirmed", "no confirmed anchor within max_age_seconds of the document"
    return "pass", meas


def verify_cosignature(el, subject_id, policy, resolver, rep):
    """Spec sec. 10. Returns (status, detail)."""
    if not (isinstance(el, dict) and set(el) == {"schema", "subject", "key_id", "value"}
            and el["schema"] == "envelope.cosignature/1"
            and isinstance(el["key_id"], str) and KEY_ID_RE.match(el["key_id"])
            and isinstance(el["value"], str)):
        return "fail", "cosignature is not well-formed"
    if el["subject"] != subject_id:
        return "fail", "cosignature names another subject"
    keys = []
    if isinstance(policy, dict) and isinstance(policy.get("cosigners"), dict):
        keys = policy["cosigners"].get("keys") or []
    # Spec sec. 13 check 18: subject signers fail before unpinned keys report unconfirmed.
    if el["key_id"] in rep.subject_signer_ids:
        return "fail", "cosigner also signed the subject"
    if el["key_id"] not in keys:
        return "unconfirmed", "key is not a pinned cosigner"
    r = resolver.resolve(el["key_id"])
    if r is None:
        return "unconfirmed", "cosigner key does not resolve"
    ok, why = verify_sig_value(r[0], message(ENVELOPE_PREFIX, "cosignature", subject_id), el["value"])
    if not ok:
        return "fail", why
    return "pass", ""



def _finish(rep, profile, policy):
    rep.valid = not any(s == "fail" for n, s, _ in rep.checks
                        if not n.startswith(("sidecar", "anchor.", "attestation.", "cosignature.", "policy")))
    pol = policy if isinstance(policy, dict) else None
    classes = pol.get("signer_classes") if pol else None
    props = {p: "false" for p in PROPERTIES}
    if rep.valid and any(classes is None or cls in classes for _, cls in rep.verified_signers):
        props["signed"] = "true"
    if rep.status("result.reproduce") == "pass" and (rep.valid or not OPTIONS["reproduced_requires_valid"]):
        props["reproduced"] = "true"
    t = pol.get("log_threshold", 1) if pol else 1
    logs = {(a["log"]["type"], a["log"]["id"]) for a in rep.anchor_results}
    if pol is not None and _int(t) and t >= 1 and len(logs) >= t:
        props["anchored"] = "true"
    if any(n.startswith("attestation.") and s == "pass" for n, s, _ in rep.checks):
        props["attested"] = "true"
    props["inputs_attested"] = profile.inputs_attested
    if pol is not None and isinstance(pol.get("cosigners"), dict):
        k = pol["cosigners"].get("threshold")
        if _int(k) and k >= 1 and len(rep.cosigners) >= k:
            props["cosigned"] = "true"
    # Spec sec. 12.1: properties hold only for a valid subject.
    if not rep.valid:
        for p_ in PROPERTIES:
            if p_ != "inputs_attested" or props[p_] != "not_applicable":
                props[p_] = "false"
    rep.properties = props

    level = None
    if rep.valid and props["signed"] == "true":
        level = 0
        for lv, p in ((1, "anchored"), (2, "attested"), (3, "inputs_attested"), (4, "cosigned")):
            if props[p] == "true":
                level = lv
            else:
                break
    rep.level = level

    if policy is not None:
        ok = rep.valid and isinstance(pol, dict)
        if ok:
            ml = pol.get("min_level")
            if ml is not None and (level is None or level < ml):
                ok = False
            for p in pol.get("require") or []:
                if props.get(p) != "true":
                    ok = False
        rep.policy = ok
        rep.add("policy", "pass" if ok else "fail")
    return rep



def verify_chain(elements, resolver, profile, anchored_ids=None, sidecars=None, policy=None,
                 test_root_der=None):
    """Returns (element reports, chain checks [(name, status, detail)], valid)."""
    reports = []
    for i, el in enumerate(elements):
        prev = elements[i - 1] if i else None
        sc = sidecars[i] if sidecars else None
        reports.append(verify(el, resolver, profile, policy=policy, prev=prev, sidecar=sc,
                              test_root_der=test_root_der))
    checks = []

    def body_of(el):
        return el.get("body") if isinstance(el, dict) and isinstance(el.get("body"), dict) else {}

    # chain.start
    if not elements:
        checks.append(("chain.start", "fail", "empty chain"))
    else:
        first_prev = profile.prev(body_of(elements[0]))
        checks.append(("chain.start", "pass" if first_prev is None else "fail",
                       f"first element prev = {first_prev}"))

    # chain.anchors: confirmed anchors of chain elements must not run backwards.
    anchored = [(i, a) for i, r in enumerate(reports) for a in r.anchor_results]
    if not anchored:
        checks.append(("chain.anchors", "skipped", "no confirmed anchors"))
    else:
        bad = []
        for x in range(len(anchored)):
            for y in range(len(anchored)):
                (i, a), (j, b) = anchored[x], anchored[y]
                if i >= j:
                    continue
                if a["anchored_root"] == b["anchored_root"] and a["count"] == b["count"]:
                    if not a["position"] < b["position"]:
                        bad.append(f"elements {i},{j}: same batch, positions out of order")
                elif not a["time_bound"] <= b["time_bound"]:
                    bad.append(f"elements {i},{j}: time bounds run backwards")
        checks.append(("chain.anchors", "fail" if bad else "pass", "; ".join(bad)))

    # checkpoint.present / checkpoint.order against an independent anchored-id list
    ids = [r.subject_id for r in reports]
    if anchored_ids is None:
        checks.append(("checkpoint.present", "skipped", "no independent anchored-id list"))
        checks.append(("checkpoint.order", "skipped", "no independent anchored-id list"))
    else:
        missing = [a for a in anchored_ids if a not in ids]
        checks.append(("checkpoint.present", "fail" if missing else "pass",
                       f"missing {missing}" if missing else ""))
        pos = [ids.index(a) for a in anchored_ids if a in ids]
        in_order = all(pos[k] < pos[k + 1] for k in range(len(pos) - 1))
        checks.append(("checkpoint.order", "pass" if in_order else "fail", ""))

    valid = all(r.valid for r in reports) and not any(s == "fail" for _, s, _ in checks)
    return reports, checks, valid



def policy_digest(policy):
    return digest("envelope", 1, "policy", policy)


def policy_requires_anchoring(policy):
    ml = policy.get("min_level")
    return "anchored" in (policy.get("require") or []) or (_int(ml) and ml >= 1)


def result_attestation(rep, profile, policy, profile_subject, status, window=None,
                       profile_digest=None):
    """Returns (attestation, id) or raises ValueError when none exists."""
    if not rep.valid or rep.policy is not True:
        raise ValueError("a result attestation exists only for a valid subject that satisfies the policy")
    anchor = None
    if policy_requires_anchoring(policy):
        if not rep.anchor_results:
            raise ValueError("policy requires anchoring but no anchor is confirmed")
        best = min(rep.anchor_results, key=lambda a: (a["time_bound"], a["receipt_id"]))
        anchor = {"log": dict(best["log"]), "anchored_root": best["anchored_root"],
                  "time_bound": format_timestamp(best["time_bound"])}
    att = {
        "schema": f"{profile.ns}.result/1",
        "subject_id": rep.subject_id,
        "profile_digest": profile_digest,
        "window": window,
        "subject": profile_subject,
        "status": status,
        "policy_digest": policy_digest(policy),
        "trust_level": policy.get("min_level"),
        "properties": sorted(policy.get("require") or []),
        "anchor": anchor,
    }
    return att, digest(profile.ns, profile.major, "result", att)
