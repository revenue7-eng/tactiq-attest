#!/usr/bin/env python3
"""Both envelope verifiers on the evidence of TactiQ OS v2.1.0-rc16.

usage: compare.py FIRST SECOND EVIDENCE PCR_REF

FIRST     tactiq-envelope-verify (tools/envelope-verify, Rust)
SECOND    tqverify (this directory, Go)
EVIDENCE  l3-evidence-rc16 of the release, unpacked
PCR_REF   pcr-reference-rock5a.json of the release

Needs python3 with `cryptography`. The partial selections are signed with a
key made here: a release key never signed them, and what is tested is whether
a verifier notices. Exit 0 only if every envelope of the release is accepted by
both and everything altered is refused by both."""
import collections, hashlib, json, os, pathlib, struct, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

if len(sys.argv) != 5:
    sys.exit(__doc__)
FIRST, SECOND, E, REF = (pathlib.Path(x).resolve() for x in sys.argv[1:])
DEVICE, SLOT, LOG = "TACTIQ-BENCH-001", "B", "10,11,12"
# tactiq-os measurements/release-stop-prereg-20261224.md: Bitcoin block 981433
BLOCK = "000000000000000000014d87142235bdb36de81be65fe0f7600f41d8ba4ab8dc"
NONCE = {i: hashlib.sha256(f"{BLOCK} rc16 boot {i}".encode()).digest() for i in range(1, 7)}
EXT = ("msg", "attest", "sig", "bundle")
bad = 0


def reset(attest):
    at = 6
    for _ in range(2):
        at += 2 + struct.unpack_from(">H", attest, at)[0]
    return struct.unpack_from(">QII", attest, at)[1]


def verdict(cmd):
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    v = [l for l in (r.stdout + r.stderr).splitlines() if l.startswith("VERDICT")]
    word = v[-1].split(None, 1)[1] if v else "no verdict"
    return "ACCEPT" if r.returncode == 0 and word == "ACCEPT" else word if r.returncode == 1 else f"exit {r.returncode}"


def both(stem, nonce=None, ima=None, ak=E / "ak.pub", slot=SLOT, log=LOG):
    a = [FIRST, "check", stem, "--ak", ak, "--device", DEVICE, "--pcr-ref", REF, "--slot", slot]
    b = [SECOND, "-stem", stem, "-ak", ak, "-device", DEVICE, "-ref", REF, "-slot", slot]
    if nonce:
        a += ["--nonce", nonce.hex()]
        b += ["-nonce", nonce.hex()]
    if ima:
        a += ["--ima-log", ima] + (["--log-pcrs", log] if log else [])
        b += ["-ima", ima] + (["-log-pcrs", log] if log else [])
    return verdict(a), verdict(b)


def case(name, got, accept=False):
    global bad
    ok = all((g == "ACCEPT") == accept and not g.startswith(("exit", "no ")) for g in got)
    bad += not ok
    print(f"{'ok  ' if ok else 'FAIL'}  {name:46} {got[0]:26} {got[1]}")


print(f"{'':4}  {'':46} {'first':26} second")
print("== every envelope of the release, its boot's challenge and list")
boots = collections.defaultdict(collections.Counter)
stems = {}
for m in sorted(E.glob("*.msg")):
    stem = m.with_suffix("")
    d = m.with_suffix(".bundle").read_bytes()
    boot = next(i for i, n in NONCE.items() if n in d)
    ima = E / f"ima-r{reset(m.with_suffix('.attest').read_bytes()):010d}.bin"
    boots[boot][both(stem, NONCE[boot], ima)] += 1
    stems.setdefault(boot, (stem, ima))
for i in sorted(boots):
    for got, n in boots[i].items():
        case(f"boot {i}: {n} envelopes", got, accept=True)

stem, ima = stems[1]
n = NONCE[1]
print("== one envelope, wrong question")
case("another boot's challenge", both(stem, NONCE[2], ima))
case("its challenge not named", both(stem, None, ima))
case("the other slot", both(stem, n, ima, slot="A"))
case("another boot's list", both(stem, n, stems[2][1]))
case("no list", both(stem, n))

with tempfile.TemporaryDirectory() as t:
    t = pathlib.Path(t)
    raw = {e: stem.with_suffix("." + e).read_bytes() for e in EXT}

    def put(name, files):
        (t / name).mkdir()
        for e, b in files.items():
            (t / name / f"x.{e}").write_bytes(b)
        return t / name / "x"

    print("== every single-bit change")

    def flip(j):
        e, i, b = j
        g = bytearray(raw[e])
        g[i] ^= 1 << b
        return both(put(f"{e}-{i}-{b}", {**raw, e: bytes(g)}), n, ima)

    jobs = [(e, i, b) for e in EXT for i in range(len(raw[e])) for b in range(8)]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        res = list(pool.map(flip, jobs))
    took = [sum(r[k] == "ACCEPT" for r in res) for k in (0, 1)]
    bad += any(took)
    print(f"{'FAIL' if any(took) else 'ok  '}  {len(res)} changed envelopes: accepted by the first {took[0]}, by the second {took[1]}")

    print("== the measurement list")
    whole = ima.read_bytes()
    ents, at = [], 0
    while at < len(whole):
        s = at
        at += 28 + struct.unpack_from("<I", whole, at + 24)[0]
        at += 4 + struct.unpack_from("<I", whole, at)[0]
        ents.append(whole[s:at])

    def lst(name, b):
        (t / name).write_bytes(b)
        return t / name

    case("cut to its first 10 entries", both(stem, n, lst("l1", b"".join(ents[:10]))))
    case("one entry removed", both(stem, n, lst("l2", b"".join(ents[:4] + ents[5:]))))
    case("two entries swapped", both(stem, n, lst("l3", b"".join(ents[:4] + [ents[5], ents[4]] + ents[6:]))))

    print("== correctly signed quotes that leave PCRs out (test key)")
    key = ec.generate_private_key(ec.SECP256R1())
    pub = key.public_key().public_numbers()
    ak = t / "ak.pub"
    ak.write_bytes((E / "ak.pub").read_bytes()[:-68] + b"\0\x20" + pub.x.to_bytes(32, "big") + b"\0\x20" + pub.y.to_bytes(32, "big"))
    msg, sel = raw["msg"], raw["msg"][26:29]
    val = {int(i): bytes.fromhex(v if isinstance(v, str) else v[SLOT]) for i, v in json.loads(REF.read_text())["pcr"].items()}
    val |= {i: bytes(32) for i in (10, 11, 12)}
    digest = lambda ix: hashlib.sha256(b"".join(val[i] for i in ix)).digest()
    every = [i for i in range(24) if sel[i // 8] >> (i % 8) & 1]
    for x in ents:
        if digest(every) == msg[29:61]:
            break
        p, k = struct.unpack_from("<I", x)[0], struct.unpack_from("<I", x, 24)[0]
        val[p] = hashlib.sha256(val[p] + hashlib.sha256(x[32 + k:]).digest()).digest()
    assert digest(every) == msg[29:61], "the list does not lead to the quoted digest"

    def quote(name, ix):
        s = bytes(sum(1 << (i % 8) for i in ix if i // 8 == b) for b in range(3))
        m = msg[:26] + s + digest(ix) + msg[61:]
        old = (hashlib.sha256(msg).digest(), sel + b"\0\x20" + msg[29:61])
        assert all(raw["attest"].count(o) == 1 for o in old)
        a = raw["attest"].replace(old[0], hashlib.sha256(m).digest()).replace(old[1], s + b"\0\x20" + digest(ix))
        return put(name, {**raw, "msg": m, "attest": a, "sig": key.sign(a, ec.ECDSA(hashes.SHA256()))})

    case("control: every PCR quoted", both(quote("q", every), n, ima, ak), accept=True)
    without = lambda p: lst(f"no{p}", b"".join(x for x in ents if struct.unpack_from("<I", x)[0] != p))
    for name, out, l in (("PCR 10-12 left out", {10, 11, 12}, ima), ("PCR 10 left out", {10}, ima),
                         ("PCR 10 left out, struck from the list", {10}, without(10)), ("PCR 11 left out", {11}, ima),
                         ("PCR 12 left out", {12}, ima), ("PCR 12 left out, struck from the list", {12}, without(12)),
                         ("PCR 1 left out", {1}, ima), ("only PCR 0", set(range(1, 24)), ima),
                         ("only PCR 10-12", set(range(10)), ima), ("no PCR", set(range(24)), ima)):
        case(name, both(quote(name.replace(" ", "_"), [i for i in every if i not in out]), n, l, ak))

print("ALL HOLD" if not bad else f"{bad} FAILED")
sys.exit(1 if bad else 0)
