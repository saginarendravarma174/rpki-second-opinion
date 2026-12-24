# second-opinion

An independent checker for the experiments on moving the RPKI (the system that
lets networks check who may announce which internet addresses) from RSA to
quantum-safe signatures.

The IETF draft `draft-ietf-sidrops-pqc-rpki-00` lists two gaps before anything
it measured can be trusted:

1. Every checker in its lab verifies signatures with the same engine (OpenSSL
   plus one composite provider). No independent engine has confirmed the files.
2. Its test tree is small. It asks for a multi-authority tree shaped like the
   public RPKI and re-signed for each signature choice.

This repository works on both, and adds a tool that hunts for cases where
checkers give different answers.

## What is here

| Part | What it does |
| --- | --- |
| `so check` | Walks a whole tree from its trust anchors and lists the approved routes (VRPs) and ASPAs. Signatures are verified with Bouncy Castle only. The certificate, CRL, manifest, ROA and ASPA parsing is written from the RFCs, not taken from any other checker. |
| `so forge` | Generates a practice tree with test keys, signed with Bouncy Castle, plus the answer sheet (the routes a correct checker must output). `--shape public` follows the size and spread of the public RPKI: 5 trust anchors, about 51,800 member authorities, 383,205 ROAs, 2,552 ASPAs. Any part of the tree can use a different signature suite. |
| `so damage` | Generates small trees that each carry one precise fault (40 for the composite suite), with the answer sheet for each. Unlike a flipped byte, most faults are consistent and correctly signed, so they reach the rule being tested. |
| `so diff` | Compares the route lists from any number of checkers and reports every difference. |
| `tools/compare.sh` | Runs second-opinion and the draft lab's patched rpki-client and Routinator on one tree and diffs them. |

Suites: `rsa` (RFC 7935), `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` (FIPS 204), and
`composite-mldsa65-p256` (id-MLDSA65-ECDSA-P256-SHA512, the draft's main
candidate).

## Results so far

See [FINDINGS.md](FINDINGS.md). In short: Bouncy Castle and the OpenSSL-based
lab stack agree in both directions on every correct file, the three checkers
give identical route lists on the full-size trees, and the damage cases found
four places where the lab's two patched checkers disagree with each other or
accept something the draft forbids.

## Build and run

Needs Java 21 and Maven.

    mvn package
    ./so forge  --out /tmp/tree --shape public --scale 0.01 --suite composite-mldsa65-p256
    ./so check  --tal /tmp/tree/tals/ta0.tal --cache /tmp/tree/cache --vrps /tmp/vrps.csv
    ./so diff   expected=/tmp/tree/expected-vrps.csv mine=/tmp/vrps.csv
    ./so damage --out /tmp/cases --suite composite-mldsa65-p256

A tree that starts the switch below an RSA root:

    ./so forge --out /tmp/mixed --shape public --scale 0.01 --suite rsa \
               --subtree-suite 0=composite-mldsa65-p256

Policy switches on `check`: `--suites` limits which suites are trusted (for
example `--suites rsa` shows what a checker that was never upgraded sees), and
`--mixing none|ca|any` sets whether a parent and child may use different
suites. The default `ca` allows a switch between authorities but refuses an
object whose one-time key uses a different suite than the authority that
issued it.

To compare with the lab's checkers, build
[pqc-rpki-lab](https://github.com/marokiki/pqc-rpki-lab) with its own bootstrap
targets, then:

    LAB=/path/to/pqc-rpki-lab tools/compare.sh /tmp/tree /tmp/work

## Honest limits

- The public shape is synthetic. It copies the counts and the long tail of
  ROAs per authority from the lab's public-cache profile, not the real
  delegation topology or the real address space. Addresses and AS numbers are
  made up.
- The checker reads files from disk. It does not fetch over rsync or RRDP.
- Checks follow RFC 6487, 6488, 9286, 9582 and the ASPA profile closely enough
  to give the same answers as rpki-client and Routinator on everything tried
  here, but this is a test instrument, not a production relying party. Do not
  feed its output to routers.
- ML-DSA-44 and ML-DSA-87 are checked against the lab's published files and
  against this generator only, because the lab's checkers do not accept them.
- All keys are test keys generated on the spot. Nothing here touches the real
  RPKI.
- It does not start from RIPE NCC's rpki-commons, although that also uses
  Bouncy Castle, because RSA is fixed throughout that library. Writing the
  profile checks separately also keeps the second opinion independent.
