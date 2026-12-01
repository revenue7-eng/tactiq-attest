#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 POWERP Box IT Solutions Pvt Ltd (ANKR)
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in
# compliance with the License. You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under the License is
# distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.
"""
verify-custinel-envelopes.py: an independent check of TactiQ's public attest-envelope sample
(revenue7-eng/tactiq-attest, docs/envelope-sample, 21 envelopes of 18 Nov 2026 from TACTIQ-BENCH-001).

Written by ANKR from the sample's README and the bytes, without running or reading TactiQ's own tool
(tools/envelope-verify). The README invites this: "any implementation of the same check should reach
the same verdicts."

Usage:  python3 -I verify-custinel-envelopes.py <sample-dir> [--slot B] [--highest-accepted N]
        <sample-dir> holds SHA256SUMS, TACTIQ-BENCH-001.ak.pub, TACTIQ-BENCH-001.pcr-ref.json,
        envelopes/ and tampered/.
Exit:   0 every check passed · 1 a check failed · 2 refused to start, nothing verified · 3 the checker broke.

Per envelope it checks: a TPMS_ATTEST of type QUOTE; the ECDSA P-256 signature over it under the AK;
the quote's extraData equals sha256 of the .msg; the .msg's device id, counter (equal to the file name),
PCR selection and PCR digest equal what the quote says; the evidence hash is sha256 of an empty bundle
(the README: no envelope carries a .tag); the quoted digest equals sha256 of PCR 0..9 of the reference
for the slot; counters strictly rise. Every envelope under tampered/ must be REFUSED; one that passes is a
failure of this run.

What it does NOT establish (stated, never scored as a pass):
- that the AK is this board's: the key comes from the sample itself, not from a signed registration
  record, so this shows only that the envelopes and the key go together (the README says the same);
- that the reference is right: it is taken as published; recomputing it needs the dev fitImage and
  u-boot.itb, which are not in the sample;
- freshness, unless --highest-accepted is given: a replay is genuine in every other respect.
"""
import hashlib
import json
import os
import sys

DEVICE = b"TACTIQ-BENCH-001"
EMPTY_SHA256 = hashlib.sha256(b"").digest()
TPM_GENERATED = 0xFF544347
ST_ATTEST_QUOTE = 0x8018
TPM_ALG_SHA256 = 0x000B

passed = failed = 0


def ok(m):
    global passed
    passed += 1
    print(f"  ok    {m}")


def bad(m):
    global failed
    failed += 1
    print(f"  FAIL  {m}")


def note(m):
    print(f"  --    {m}")


def refuse(m):
    print(f"refused to start: {m}", file=sys.stderr)
    sys.exit(2)


def parse_attest(b):
    o = 0
    magic = int.from_bytes(b[o:o + 4], "big"); o += 4
    typ = int.from_bytes(b[o:o + 2], "big"); o += 2
    n = int.from_bytes(b[o:o + 2], "big"); o += 2 + n               # qualifiedSigner
    n = int.from_bytes(b[o:o + 2], "big"); o += 2
    extra = b[o:o + n]; o += n                                       # extraData
    o += 17 + 8                                                      # clockInfo, firmwareVersion
    cnt = int.from_bytes(b[o:o + 4], "big"); o += 4
    sel = []
    for _ in range(cnt):
        alg = int.from_bytes(b[o:o + 2], "big"); o += 2
        sz = b[o]; o += 1
        sel.append((alg, b[o:o + sz])); o += sz
    n = int.from_bytes(b[o:o + 2], "big"); o += 2
    digest = b[o:o + n]; o += n
    if o != len(b):
        raise ValueError(f"TPMS_ATTEST has {len(b) - o} trailing byte(s)")
    return {"magic": magic, "type": typ, "extra": extra, "sel": sel, "digest": digest}


def parse_msg(b):
    # 93 bytes: device id (16), counter (8, big-endian), PCR selection (alg 2 + 3 bytes), PCR digest (32),
    # evidence hash (32). Layout read from the README and the bytes; any other length is refused.
    if len(b) != 93:
        raise ValueError(f".msg is {len(b)} bytes, expected 93")
    return {"device": b[0:16], "counter": int.from_bytes(b[16:24], "big"),
            "alg": int.from_bytes(b[24:26], "big"), "sel": b[26:29],
            "digest": b[29:61], "evidence": b[61:93]}


def ak_key(path):
    from cryptography.hazmat.primitives.asymmetric import ec
    raw = open(path, "rb").read()
    size = int.from_bytes(raw[0:2], "big")
    area = raw[2:]
    if size != len(area):
        raise ValueError(f"TPM2B_PUBLIC size {size} but {len(area)} bytes follow")
    typ = int.from_bytes(area[0:2], "big")
    if typ != 0x0023:
        raise ValueError(f"AK is not an ECC key (type {typ:#06x})")
    o = 2 + 2 + 4
    o += 2 + int.from_bytes(area[o:o + 2], "big")                   # authPolicy
    o += 2 + 2 + 2                                                   # symmetric, scheme, schemeHash
    curve = int.from_bytes(area[o:o + 2], "big"); o += 2
    if curve != 0x0003:
        raise ValueError(f"AK curve {curve:#06x} is not NIST P-256")
    o += 2                                                           # kdf
    xl = int.from_bytes(area[o:o + 2], "big"); o += 2
    x = area[o:o + xl]; o += xl
    yl = int.from_bytes(area[o:o + 2], "big"); o += 2
    y = area[o:o + yl]
    name = "000b" + hashlib.sha256(area).hexdigest()
    return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"),
                                         ec.SECP256R1()).public_key(), name


def ref_digest(path, slot):
    v = json.load(open(path))
    if v.get("bank") != "sha256":
        raise ValueError("reference bank is not sha256")
    pcr = v["pcr"]
    blob = b""
    for i in range(10):
        x = pcr[str(i)]
        h = x[slot] if isinstance(x, dict) else x
        blob += bytes.fromhex(h)
    return hashlib.sha256(blob).digest()


def check_one(base, key, want_digest):
    """Returns (problems, counter). Problems empty = the envelope holds."""
    probs = []
    paths = {ext: base + ext for ext in (".attest", ".sig", ".msg")}
    for ext, p in paths.items():
        if not os.path.exists(p):
            probs.append(f"{ext} is absent")
    if probs:
        return probs, None
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.exceptions import InvalidSignature
    att = open(paths[".attest"], "rb").read()
    msg_b = open(paths[".msg"], "rb").read()
    try:
        a = parse_attest(att)
    except Exception as e:
        return [f"attest does not parse: {e}"], None
    try:
        m = parse_msg(msg_b)
    except Exception as e:
        return [f"msg does not parse: {e}"], None
    if a["magic"] != TPM_GENERATED or a["type"] != ST_ATTEST_QUOTE:
        probs.append("not a TPM quote structure")
    try:
        key.verify(open(paths[".sig"], "rb").read(), att, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        probs.append("quote signature does not verify under the AK")
    except Exception as e:
        probs.append(f"signature unreadable: {e}")
    if a["extra"] != hashlib.sha256(msg_b).digest():
        probs.append("quote extraData is not sha256 of this .msg")
    if m["device"] != DEVICE:
        probs.append(f"device id {m['device']!r} is not {DEVICE!r}")
    name = os.path.basename(base)
    if str(m["counter"]) != name:
        probs.append(f"signed counter {m['counter']} differs from the file name {name}")
    if len(a["sel"]) != 1 or a["sel"][0] != (m["alg"], m["sel"]) or m["alg"] != TPM_ALG_SHA256:
        probs.append("PCR selection in .msg differs from the quote's, or is not one sha256 bank")
    elif m["sel"] != bytes.fromhex("ff0300"):
        probs.append(f"PCR selection {m['sel'].hex()} is not PCR 0 to 9")
    if m["digest"] != a["digest"]:
        probs.append(".msg PCR digest differs from the quoted digest")
    if m["evidence"] != EMPTY_SHA256:
        probs.append("evidence hash is not the hash of an empty bundle")
    if a["digest"] != want_digest:
        probs.append("quoted PCR 0..9 do not match the reference for this slot")
    return probs, m["counter"]


def main():
    args = sys.argv[1:]
    if not args:
        refuse("no sample directory given")
    d = args[0]
    slot = args[args.index("--slot") + 1] if "--slot" in args else "B"
    hi = int(args[args.index("--highest-accepted") + 1]) if "--highest-accepted" in args else None
    need = ["SHA256SUMS", "TACTIQ-BENCH-001.ak.pub", "TACTIQ-BENCH-001.pcr-ref.json", "envelopes"]
    missing = [n for n in need if not os.path.exists(os.path.join(d, n))]
    if missing:
        refuse(f"absent from {d}: {', '.join(missing)}")

    print(f"checking the envelope sample in {d} (slot {slot})\n")
    print("  the sums")
    listed = {}
    for line in open(os.path.join(d, "SHA256SUMS")):
        line = line.strip()
        if line:
            h, p = line.split(None, 1)
            listed[p.lstrip("*")] = h
    present = set()
    for root, _, files in os.walk(d):
        for f in files:
            rel = os.path.relpath(os.path.join(root, f), d)
            if rel != "SHA256SUMS" and rel != "README.md":
                present.add(rel)
    unlisted = sorted(present - set(listed))
    if unlisted:
        bad(f"{len(unlisted)} file(s) present but not in SHA256SUMS: {', '.join(unlisted[:5])}")
    else:
        ok("every file present is listed in SHA256SUMS")
    absent = sorted(p for p in listed if not os.path.exists(os.path.join(d, p)))
    if absent:
        bad(f"{len(absent)} listed file(s) absent: {', '.join(absent[:5])}")
    wrong = [p for p, h in listed.items() if os.path.exists(os.path.join(d, p))
             and hashlib.sha256(open(os.path.join(d, p), "rb").read()).hexdigest() != h.lower()]
    if wrong:
        bad(f"{len(wrong)} file(s) do not hash to their listed value: {', '.join(wrong[:5])}")
    else:
        ok(f"{len(listed) - len(absent)} listed file(s) hash to their value")
    note("SHA256SUMS is unsigned: it catches a damaged copy, not a deliberate swap")

    print("\n  the key and the reference")
    key, name = ak_key(os.path.join(d, "TACTIQ-BENCH-001.ak.pub"))
    ok(f"AK is an ECC P-256 TPM2B_PUBLIC; name {name[:8]}…{name[-12:]}")
    note("the AK comes from the sample itself, not from a signed registration record: "
         "this shows the envelopes and the key go together, not that the key is the board's")
    want = ref_digest(os.path.join(d, "TACTIQ-BENCH-001.pcr-ref.json"), slot)
    ok(f"reference digest of PCR 0..9 for slot {slot}: {want.hex()[:16]}…")
    note("the reference is taken as published; recomputing it needs the dev fitImage and u-boot.itb, "
         "which the sample does not carry")

    print("\n  the envelopes")
    env = os.path.join(d, "envelopes")
    ids = sorted({f.rsplit(".", 1)[0] for f in os.listdir(env)})
    if not ids:
        bad("no envelope in envelopes/")
    counters = []
    for q in ids:
        probs, c = check_one(os.path.join(env, q), key, want)
        if probs:
            bad(f"{q}: REFUSED: {'; '.join(probs)}")
        else:
            ok(f"{q}: ACCEPT (TPM quote, AK signature, bound to its .msg, slot {slot} reference)")
            counters.append(c)
            if hi is not None and c <= hi:
                bad(f"{q}: counter {c} is not above the highest accepted {hi}: Stale")
    if counters == sorted(set(counters)) and counters:
        ok(f"{len(counters)} accepted envelope(s), counters strictly rising "
           f"{counters[0]} to {counters[-1]}")
    elif counters:
        bad("counters repeat or fall")
    if hi is None:
        note("freshness not checked: no --highest-accepted given, and a replay is genuine in every other respect")

    print("\n  the tampered envelope(s): each must be refused")
    tam = os.path.join(d, "tampered")
    tids = sorted({f.rsplit(".", 1)[0] for f in os.listdir(tam)}) if os.path.isdir(tam) else []
    if not tids:
        bad("no tampered envelope to try: the refusal side was not exercised")
    for q in tids:
        probs, _ = check_one(os.path.join(tam, q), key, want)
        if probs:
            ok(f"tampered/{q}: refused ({'; '.join(probs)})")
        else:
            bad(f"tampered/{q}: ACCEPTED, but it was published as altered")

    print(f"\n  {passed} check(s) passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        print(f"\n  THE CHECKER COULD NOT COMPLETE: {type(e).__name__}: {e}", file=sys.stderr)
        print("  This is NOT a pass and NOT a failed check. Treat the evidence as unverified.", file=sys.stderr)
        sys.exit(3)
