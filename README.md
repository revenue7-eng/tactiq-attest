# tactiq-attest

The device side of TactiQ attestation: the canonical envelope format, and the
agent that produces it from a TPM.

```
device_id(16) || counter_be(8) || pcr_selection(5) || pcr_hash(32) || evidence_hash(32)  = 93 bytes
```

The TPM quotes the selected PCRs with a restricted ECDSA P-256 attestation key
(AK), and the quote's qualifying data is SHA-256 of this message. The verifier
checks the AK signature over the quote, then that the quote commits to the
message and that the TPM's own PCR digest equals `pcr_hash`. Each cycle writes
`<stem>.msg`, `<stem>.attest` (the quote) and `<stem>.sig` (over `.attest`).
The verifier trusts the AK by its public area; binding that AK to the TPM's
endorsement key is a separate step and not part of this format.

Freshness comes from a TPM NV monotonic counter, not from a server nonce, a
clock, or a network round trip, which is what lets a device attest after
months offline.

The message is a fixed 93 bytes and stays 93 bytes however much evidence
the device collected, because what rides in it is a digest of the evidence
bundle rather than the bundle. The parser enforces that length exactly, not as
a minimum.

## What is here

| Crate | What it does |
|---|---|
| `attest-envelope` | The wire format: the signed message, and the tag/len container for the evidence bundle it commits to. Parse, build, encode the PCR selection. No state, no I/O, no trust decision. |
| `attest-stop` | Formats of the stop service: the stop record (tag `0x0004`), the verifier nonce (`0x0005`), the NV certify section (`0x0006`) with a parser for the TPM's `TPM_ST_ATTEST_NV` structure, and the receipt container. Parse, build and check, exact lengths, no state. |
| `attest-appraise` | The check of one envelope (DDR-003, decision 7): the signature through the TPM quote under the device's AK, the binding of quote, message and bundle, and the measured state against a reference. Stateless: no clock, no filesystem, no network; builds for `wasm32-unknown-unknown`. It does not say whether an envelope is the device's latest. Also the check of a stop receipt. |
| `attest-tpm` | Every TPM call the device binaries make, in one crate. Shells out to `tpm2-tools` today. |
| `prover` | `tactiq-agent`: provisions an identity, then produces one signed envelope per cycle. |
| `stop` | `tactiq-stop`: the agent stop service. Answers agentgateway's `extAuthz` before every tool call; the stop state is the parity of a TPM NV counter, and every refusal carries a receipt with the AK quote over the boot PCRs and the TPM's own `NV_Certify` of that counter, checked on the device before it is handed out. A stop is lifted only by the operator's release, a record naming the device and the next epoch, signed with the operator's key (ECDSA P-256, `openssl dgst -sha256 -sign`), whose public half is on the device's dm-verity root; stopping needs nothing. Without a shell the operator channel is physical: `watch-input` trips on every press of the board's stop input (a gpio-keys key, KEY_STOP; a missing or failing input is a stop), and `recover-from DIR` installs a release from the operator's USB flash drive only if it verifies for the next running epoch, then lifts the stop. Both write a status receipt bound to the boot's verifier nonce. Not yet closed: the AK is shared with the agent. See the service's own documentation. |
| `tools/stop-verify` | `tactiq-stop-verify`: the check of a stop receipt away from the device, offline. `nonce` draws a challenge; `check` verifies a receipt from `tactiq-stop status <nonce>` (or a 403 body) under the device's registered AK, against the PCR reference of the accepted build: both TPM signatures, the binding of quote, record, certify and nonce, the stop counter's name computed from its definition. It says whether the agent is stopped and on whose word: an odd counter is the TPM's, an even one is the stop service's finding on the operator's release. The check is `attest_appraise::verify_stop_receipt`, stateless; the tool reads files and prints. Its own workspace, like the registrar. |
| `tools/envelope-verify` | `tactiq-envelope-verify`: the check of one envelope away from the device, offline. `check STEM` verifies `STEM.msg`, `.attest`, `.sig` and the evidence bundle `.bundle` (missing means empty) under the device's registered AK, against the PCR reference of the accepted build. It prints ACCEPT or the reason for refusal. Freshness comes one of two ways. With `--nonce HEX` the envelope must carry exactly the challenge you gave `tactiq-agent attest --nonce HEX` (or that `tactiq-agent run` read once at start from the file named by `TACTIQ_NONCE_FILE`, hex and an optional LF; no file means no nonce, a malformed one stops the unit), bound through `evidence_hash` into the quoted message, so the TPM signed after you chose it. With `--highest-accepted N` it refuses an envelope not above N as Stale; the tool keeps no counter, so whoever checks keeps that number. With `--ima-log FILE` (the device's binary IMA list, copied after the envelope was made) the PCRs the envelope quotes beyond the reference's (10, or 10 to 12 where the policy measures data reads into 11 and 12) take their values from the list: the tool finds the prefix of the list whose replay, with the reference's PCRs, gives the quoted digest, and names the last entry the quote covers. The envelope must quote PCR 10 and every PCR the list extends, or it is refused; `--log-pcrs 10,11,12` names the PCRs the IMA policy of the accepted build extends, so that a PCR left out of the quote is refused even when its entries were struck from the list. The check is `attest_appraise`, stateless; the tool reads files and prints. Its own workspace, like the registrar. |
| `tools/envelope-verify-go` | `tqverify`: the same check written a second time, in Go, from the published description only. `compare.py` beside it runs both on the evidence of a TactiQ OS release. |
| `tools/independent/ankr` | `verify-custinel-envelopes.py`: a second, independent implementation of the envelope check, written by Capt Anil Sharma (ANKR) from the README of `docs/envelope-sample` and the sample's bytes, without reading `tools/envelope-verify`. One Python file, Apache-2.0 under its own header. On the published sample it reaches the same verdicts and lists every reason for a refusal. His own runs use his published copy; origin, hash and limits in the README there. |

## The evidence bundle

`evidence_hash` is SHA-256 over a bundle of sections, each framed as
`tag(u16, big-endian) || len(u32, big-endian) || body`. Assigned tags are
`0x0001` TPM quote, `0x0002` GPU attestation, `0x0003` CPU TEE, `0x0004` agent
stop state, `0x0005` verifier nonce and `0x0006` TPM NV certify (bodies
defined in `attest-stop`), with
`0xFF00`-`0xFFFE` reserved for private use.

Four properties of that container are load-bearing rather than stylistic:

`0x0000` and `0xFFFF` are permanently forbidden. A zero-filled buffer would
otherwise parse as a legitimate-looking empty section, and erased NOR flash
reads back all ones, which is the same failure from the other direction. Both
must refuse rather than pass silently.

A tag a verifier does not know parses as a section and is carried through. The
space is extensible by construction, so adding a new evidence kind does not
break an older verifier.

Duplicate tags are legal on the wire. Two TPMs on one board is a real
configuration, not an error to reject in the codec.

A section's claimed `len` is validated against the bytes actually remaining
before anything is read, and is never used as an allocation size.

The digest is taken over the bundle bytes exactly as they were transported. No
canonicalisation, so section order is part of what is signed.

## What is not here

The state a verifier keeps over time. The anti-replay high-water mark, the
durable write, the registry of devices and the provenance of reference values
are a separate, closed component that runs in the Custinel verifier
([custinel.com](https://custinel.com)). The check of one envelope is here, in
`attest-appraise` and `tools/envelope-verify` (DDR-003, decision 7), so anyone
can verify an envelope without trusting us; whether it is the device's latest
envelope is the closed part's question. Which tags a verifier requires, and
how a tag maps to an evidence kind, are its decisions, not the codec's.

That split is deliberate. The envelope has to exist on both sides, and the
agent ships on every device, so the format is recoverable from a binary or from
the wire no matter what this repository says. Keeping it closed would buy
nothing and cost the ability to audit what runs on your own hardware. The
state the verifier keeps never leaves its device, so it stays where it is.

## Design notes worth reading before changing anything

**The signing key is not sealed to a PCR policy.** A device whose state has
changed must still be able to sign. If it could not, the verifier would see
silence, indistinguishable from a device that is powered off, instead of a
signed attestation of a state it does not recognise. The verifier draws a hard
line between "attested something we have not enrolled" and "signature did not
verify", and quarantines on one while alarming on the other. A sealed signing
key collapses that distinction. See `attest-tpm/src/lib.rs`.

**Identity and key live and die together.** The device id sits next to the
public key in `/data/tactiq/keys`, not in the image: the same image is flashed
to every unit, so an identity carried there would be identical fleet-wide. The
verifier maps device id to public key, so if one were regenerated without the
other, a routine provisioning desync would arrive at the verifier looking
exactly like a forgery. The agent therefore refuses to run on a partial state
rather than repairing it. See `prover/src/state.rs`.

**The counter value is taken before the measurement.** A crash in between
burns a counter value, which is harmless, because the verifier requires
strictly greater, not consecutive. The reverse order would let two envelopes
describe different states under one counter value. The TPM counter itself
advances once per agent start, as an epoch, not once per envelope (DDR-006).

**The envelope is built by `attest-envelope`, never by hand.** Prover and
verifier share one codec because it is one crate. Earlier design documents in
this project described the envelope as `device_id + counter + pcr_hash +
timestamp` signed with Ed25519; neither half was true of the code. A shared
codec makes that class of drift impossible rather than merely unlikely.

## TPM access

`attest-tpm` shells out to `tpm2-tools`. This is a deliberate first
step, not the end state: the command sequence matches the harness that
validated the protocol, and it behaves identically against swtpm and a discrete
chip, so the agent could be finished before hardware arrived.

Consequence to be aware of: while this is in use, an image shipping the agent
needs `tpm2-tools`, not just the `libtss2` runtime. Every TPM call lives in that
one crate so that swapping to `tss-esapi`, which removes the dependency, touches
nothing else.

## Building

```sh
cargo build --release
cargo test
```

The agent needs a TPM. For development, swtpm works:

```sh
swtpm socket --tpm2 --tpmstate dir=/tmp/tpm \
  --ctrl type=tcp,port=2321 --server type=tcp,port=2320 \
  --flags not-need-init,startup-clear --daemon
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2320"

tactiq-agent provision device-A
tactiq-agent attest
```

End-to-end harnesses that judge the agent's output against a verifier live with
the verifier, since they need both sides.

### Closing the owner hierarchy

A fresh TPM has empty owner and lockout authorizations, so any process allowed
to use it can evict the AK, delete or redefine the counters and set the TPM
clock forward. That forges nothing, but it can destroy the device's registered
identity. `close-owner` is the last provisioning step, run by whoever holds the
secrets, after `provision` and `tactiq-stop define`:

```sh
tpm2_getrandom -o /tmp/owner.auth 32
tpm2_getrandom -o /tmp/lockout.auth 32
TACTIQ_NEW_OWNER_AUTH_FILE=/tmp/owner.auth TACTIQ_NEW_LOCKOUT_AUTH_FILE=/tmp/lockout.auth \
  tactiq-agent close-owner
# copy both files off the device, then remove them from it
```

It persists a storage root key at `0x81000001` first, so keys made at run time
need no owner secret, then sets both authorizations and checks that the owner
hierarchy refuses an empty one. To rotate the values (a new operator), give the
ones in force in `TACTIQ_OWNER_AUTH_FILE` and `TACTIQ_LOCKOUT_AUTH_FILE`. The
endorsement hierarchy stays empty: the EK and the AK are created under it.
Losing the owner value means a `TPM2_Clear`, which on TactiQ OS needs a loader
that leaves the platform hierarchy enabled, and a new AK registration.

`tests/close-owner/run.sh` runs the whole sequence on a fresh swtpm: what a
process without the secret can no longer do, what keeps working (attest, trip,
a key under the SRK certified by the AK), and rotation. With `--no-close` the
same checks must fail.

## Status

Alpha. Exercised against a discrete TPM (Infineon SLB9670 over SPI) as well as
swtpm. Two properties remain unproven and require a deliberate test: that the
NV counter cannot be rolled back across a power cycle, and that the private key
is genuinely non-exportable. Running on a discrete chip makes them testable,
which a software TPM keeping its state in a file cannot; neither has been
measured.

## License

Apache-2.0.
