# tqverify: a second implementation of the envelope check

A check of one `attest-envelope` v2 envelope (TPM quote), written in Go from
the published description only: the `README.md` of this repository,
`docs/ddr/DDR-004-quote-envelope-v2.md`, `docs/envelope-sample/README.md`, the
TPM 2.0 Library specification (`TPMS_ATTEST`, `TPM2B_PUBLIC`) and the format of
the Linux IMA binary measurement list. `tools/envelope-verify`, `crates/attest-*`
and `tools/independent` were not read for it. It uses the Go standard library
and nothing else.

It comes from the team that wrote the first implementation. It shows that the
description is enough to write a verifier, and it catches mistakes the first
one makes alone; it is not a check by an outsider.

```
go build -o tqverify .
./tqverify -stem S -ak ak.pub -device ID -ref pcr-ref.json -slot B \
    -nonce HEX -ima ima-list.bin -log-pcrs 10,11,12
```

Exit 0 and `VERDICT ACCEPT`, or exit 1 and `VERDICT REJECT <reason>`; exit 2
when an input is missing. The AK is taken as given: its registration against
the EK is the job of `tools/registrar`. Stop receipts are not covered.

## On the evidence of TactiQ OS v2.1.0-rc16

`compare.py` runs both implementations on `l3-evidence-rc16.tar.gz` of the
release:

```
python3 compare.py ../envelope-verify/target/release/tactiq-envelope-verify \
    ./tqverify l3-evidence-rc16 pcr-reference-rock5a.json
```

| what is offered | first | second |
| --- | --- | --- |
| the 100 envelopes of six boots, each with its boot's challenge and measurement list | 100 accepted | 100 accepted |
| wrong challenge, slot or list (5 cases) | 5 refused | 5 refused |
| every single-bit change of one envelope (2776) | 2776 refused | 2776 refused |
| measurement list cut, reordered or missing an entry (3) | 3 refused | 3 refused |
| correctly signed quote that leaves PCRs out (10) | 10 refused | 10 refused |

One reason has two names: an envelope that carries a challenge, checked
without naming it, is `NonceMismatch` in the first and `FreshnessNotChecked` in
the second.

The last row was not so at first. A quote names the PCRs it covers, and both
implementations took that choice from the device. Given a correctly signed quote
without PCR 10, the first printed that the entries of PCR 10 were not checked,
and accepted; the second accepted any subset, an empty one included. The
envelopes of the release quote PCR 0 to 12, so none of its results change. Now
both refuse a quote that leaves out a PCR of the reference, PCR 10, a PCR the
list extends, or one named with `--log-pcrs` / `-log-pcrs`. The last is there
because the list comes from the device too.

That change was made to both at once, with both sources open. The code before
it, written from the description alone, is the first commit of this directory.
