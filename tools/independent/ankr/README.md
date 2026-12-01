# Independent checker: verify-custinel-envelopes.py

Written by Capt Anil Sharma (ANKR) from the README of `docs/envelope-sample`
and the sample's bytes, without reading or running `tools/envelope-verify`.
It is a second implementation of the check that README describes. On the
published sample it reaches the same verdicts as `tools/envelope-verify`,
and it lists every reason for a refusal rather than the first.

The file is kept here with the author's agreement, under its own header:
Apache-2.0, Copyright 2026 POWERP Box IT Solutions Pvt Ltd (ANKR).

| | |
|---|---|
| Origin | https://ankr.in/verify-custinel-envelopes.py |
| Listed on | https://ankr.in/tactiq-verification.html |
| As received | 12,848 bytes, SHA-256 `d2636db15e92eedeeeeab4158b4c4bbdbdcad8edc0d5ebcfe2aed85960efc24c` |

The author's own runs against our releases use his published copy, not this
one, so that they stay independent of this repository. If this file is ever
changed here, it is no longer his check; the hash above says which one he
wrote.

## Run

Needs Python 3 and the `cryptography` package.

    python3 -I tools/independent/ankr/verify-custinel-envelopes.py docs/envelope-sample
    python3 -I tools/independent/ankr/verify-custinel-envelopes.py docs/envelope-sample --highest-accepted 137690611748

Exit codes: 0 every check passed, 1 a check failed, 2 refused to start and
nothing was verified, 3 the checker broke (not a pass and not a failed check).

On `docs/envelope-sample` as of bb46a2a: 27 checks passed, 0 failed. 21 of 21
envelopes ACCEPT for slot B, counters rising 137690611729 to 137690611749.
`tampered/137690611729` is refused for three reasons: the signature, the
`.msg` PCR digest no longer equal to the quoted one, and the quoted PCRs off
the reference. With `--highest-accepted 137690611748`, twenty come back Stale
and the run exits 1.

## What it does not establish

As the script itself states:

- that the AK is the board's: the key comes from the sample, not from a
  signed registration record;
- that the reference is right: it is taken as published, and recomputing it
  needs the dev fitImage and u-boot.itb, which the sample does not carry;
- freshness, unless `--highest-accepted` is given.

## Fetching the sample

The author reports that fetching the sample through GitHub's contents API
returned five `.sig` files with the wrong bytes, while the git blob API
returned bytes matching `SHA256SUMS`. A `git clone` of this repository gives
the right bytes. If the sums fail on a first try, check how the files were
downloaded before anything else.
