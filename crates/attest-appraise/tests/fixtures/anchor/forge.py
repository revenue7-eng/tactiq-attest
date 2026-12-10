#!/usr/bin/env python3
"""Anchor receipts the way a process with access to the AK could make them.

The quote and the certify are genuine TPM signatures under the AK at
TACTIQ_AK_HANDLE (default 0x81010100); what is wrong is how they were put
together. `control` is built the same way honestly and must pass, so each
refusal of the others is the check's doing, not this script's.

usage:
  forge.py certify LEDGER NONCE_HEX OUT_PREFIX [KEY] [INDEX]
      certify INDEX (default the anchor index) with KEY (default the AK)
      for this ledger and nonce; writes OUT_PREFIX.attest and .sig
  forge.py receipt LEDGER NONCE_HEX CERT_PREFIX OUT [DOMAIN] [COUNT]
      quote now and assemble a TQAR around the given certify; DOMAIN
      "stop" quotes in the stop receipt's domain instead of the anchor's;
      COUNT puts another anchor count in the message
"""
import hashlib, os, struct, subprocess, sys, tempfile

AK = os.environ.get("TACTIQ_AK_HANDLE", "0x81010100")
ANCHOR = "0x1500018"
SPEC = "sha256:0,1,8"
DEVICE = b"TACTIQ-SWTPM-01"


def sh(*a):
    return subprocess.run(a, check=True, capture_output=True).stdout


def state(ledger):
    return bytes([1, 0, 0, 0]) + struct.pack(">Q", len(ledger)) + hashlib.sha256(ledger).digest()


def certify_qd(st, nonce):
    return hashlib.sha256(b"tactiq-anchor/certify/v1\0" + st + nonce).digest()


def section(tag, body):
    return struct.pack(">HI", tag, len(body)) + body


def anchors(ledger):
    return sum(1 for l in ledger.split(b"\n") if l.startswith(b"anchor "))


def cmd_certify(ledger_path, nonce_hex, out, key=AK, index=ANCHOR):
    ledger, nonce = open(ledger_path, "rb").read(), bytes.fromhex(nonce_hex)
    qd = certify_qd(state(ledger), nonce)
    size = "32" if index == ANCHOR else "8"
    sh("tpm2_nvcertify", "-C", key, "-c", index, "-g", "sha256", "-s", "ecdsa", "-f", "plain",
       "-q", qd.hex(), "--size", size, "--offset", "0",
       "--attestation", out + ".attest", "-o", out + ".sig", index)


def cmd_receipt(ledger_path, nonce_hex, cert, out, domain="anchor", count=None):
    ledger, nonce = open(ledger_path, "rb").read(), bytes.fromhex(nonce_hex)
    ca, cs = open(cert + ".attest", "rb").read(), open(cert + ".sig", "rb").read()
    cert_body = struct.pack(">H", len(ca)) + ca + struct.pack(">H", len(cs)) + cs
    bundle = section(7, state(ledger)) + section(6, cert_body) + section(5, nonce)
    with tempfile.TemporaryDirectory() as tmp:
        p = os.path.join(tmp, "p.bin")
        sh("tpm2_pcrread", SPEC, "-o", p)
        pcrs = open(p, "rb").read()
        msg = (DEVICE.ljust(16, b"\0") + struct.pack(">Q", anchors(ledger) if count is None else int(count)) + bytes([0, 0x0B, 0x03, 0x01, 0x00])
               + hashlib.sha256(pcrs).digest() + hashlib.sha256(bundle).digest())
        assert len(msg) == 93
        dom = b"tactiq-stop/quote/v1\0" if domain == "stop" else b"tactiq-anchor/quote/v1\0"
        qd = hashlib.sha256(dom + msg).digest()
        qa, qs = os.path.join(tmp, "q.attest"), os.path.join(tmp, "q.sig")
        sh("tpm2_quote", "-c", AK, "-l", SPEC, "-q", qd.hex(), "-m", qa, "-s", qs, "-g", "sha256", "-f", "plain")
        parts = [msg, open(qa, "rb").read(), open(qs, "rb").read(), bundle]
    open(out, "wb").write(b"TQAR\x01" + b"".join(struct.pack(">I", len(x)) + x for x in parts))


if __name__ == "__main__":
    {"certify": cmd_certify, "receipt": cmd_receipt}[sys.argv[1]](*sys.argv[2:])
