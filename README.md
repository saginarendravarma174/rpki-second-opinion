<h1 align="center">second-opinion</h1>

<p align="center">
  <b>An independent checker for the internet's move to quantum-safe route checks.</b><br>
  It verifies RPKI test files with a second, unrelated signature engine, builds full-size practice trees,<br>
  and finds the files on which checkers give different answers.
</p>

<p align="center">
  <a href="https://github.com/saginarendravarma174/rpki-second-opinion/actions/workflows/ci.yml"><img src="https://github.com/saginarendravarma174/rpki-second-opinion/actions/workflows/ci.yml/badge.svg" alt="Build check"></a>
</p>

<p align="center">
  <img src="docs/img/overview.svg" width="100%" alt="The same signed test files are given to three checkers: second-opinion, which verifies signatures with Bouncy Castle, and the lab's patched rpki-client and Routinator, which both use OpenSSL with a composite provider. Their route lists are compared line by line. They were identical on the full-size trees of 541,536 routes and differed on 6 of 103 single-fault cases.">
</p>

> **Version 0.1.0. A test instrument, not a production checker.** It uses test keys only and never touches the real RPKI. Do not feed its output to routers. What has been run is under [Results](#results), and what it cannot tell you is under [Honest limits](#honest-limits).

## Contents

- [The problem](#the-problem)
- [What this adds](#what-this-adds)
- [Results](#results)
- [Try it](#try-it)
- [The five commands](#the-five-commands)
- [Signature suites](#signature-suites)
- [Comparing with other checkers](#comparing-with-other-checkers)
- [Honest limits](#honest-limits)
- [Tested](#tested)
- [Related work](#related-work)
- [Design](docs/DESIGN.md)
- [Findings](FINDINGS.md)

## The problem

Networks decide which route announcements to believe by checking signed records in the RPKI. Every one of those records is signed with RSA today, and RSA is one of the signatures a large quantum computer would break. The IETF has started work on replacing it:
[draft-ietf-sidrops-pqc-rpki](https://datatracker.ietf.org/doc/draft-ietf-sidrops-pqc-rpki/) (first working group version, 16 December 2026), with a public lab at [marokiki/pqc-rpki-lab](https://github.com/marokiki/pqc-rpki-lab).

The draft is open about what its own measurements cannot show yet. It lists these as the top gaps:

- **No independent check of the cryptography.** Both checkers in the lab verify signatures with the same engine: OpenSSL plus one composite provider. If that engine and the files share a mistake, every test still passes.
- **No full-size tree.** The lab's repositories are small. The draft asks for a tree with many authorities, shaped like the public RPKI, re-signed for each signature choice.

A switch like this fails in a particular way. Nothing crashes. Two checkers read the same file differently, one network accepts a route that another rejects, and nobody is told. So the useful test is not "does my checker pass" but "do all checkers give the same answer on the same files".

## What this adds

<p align="center">
  <img src="docs/img/pipeline.svg" width="100%" alt="so forge builds a tree with test keys and an answer sheet, or so damage builds 103 small trees with one fault each. so check walks the tree with Bouncy Castle and lists the routes. compare.sh runs the lab checkers on the same files. so diff reports every line that is not in every list.">
</p>

| Part | What it does |
|---|---|
| **A second checker** | `so check` walks a whole tree from its trust anchors and lists the approved routes (VRPs) and ASPAs. Every signature is verified with [Bouncy Castle](https://www.bouncycastle.org/), which shares no code with OpenSSL. The certificate, CRL, manifest, ROA and ASPA rules are written from the RFCs, not taken from another checker. |
| **A full-size practice tree** | `so forge` generates a tree with the size and spread of the public RPKI (5 trust anchors, about 56,000 authorities, 536,729 files), signed with any suite or a mix, together with the answer sheet: the exact routes a correct checker must output. |
| **A disagreement finder** | `so damage` generates 103 small trees that each carry one precise fault. Most are consistent and correctly signed, so they reach the one rule under test instead of dying on a broken signature. `so diff` compares any number of checkers' outputs. |

## Results

Run on 24 December 2026 against the lab at commit `b69d3dc`. The full write-up, with the reason for each difference, is in [FINDINGS.md](FINDINGS.md).

**The independent engine agrees with the lab, in both directions.** Bouncy Castle verifies every file the lab published, for RSA, ML-DSA-44, ML-DSA-65, ML-DSA-87 and the composite suite. Trees signed here with Bouncy Castle are accepted by both of the lab's checkers.

**On full-size trees, every upgraded checker gives the same list.**

| Tree (536,729 files each) | Size | second-opinion | rpki-client (patched) | Routinator (patched) | rpki-client (unmodified) |
|---|---|---|---|---|---|
| All RSA | 0.80 GB | 541,536 | 541,536 | 541,536 | 541,536 |
| All composite ML-DSA-65 + P-256 | 4.65 GB | 541,536 | 541,536 | 541,536 | 0 |
| Mixed: one trust anchor's subtree switched | 2.54 GB | 541,536 | 541,536 | 541,536 | 295,383 |

The lists are identical line for line, and so are the ASPA lists where the checker prints them. The quantum-safe tree is 5.8 times the size of the RSA one.

<p align="center">
  <img src="docs/img/mixed-tree.svg" width="100%" alt="Five RSA trust anchors. Everything under trust anchor 0 is re-signed with the composite suite. Upgraded checkers all output the same 541,536 routes. A checker that was never upgraded outputs 295,383 routes and silently misses the other 246,153.">
</p>

**The damage cases found four disagreements.** 97 of 103 cases agree. The other six fall into four groups:

<p align="center">
  <img src="docs/img/findings.svg" width="100%" alt="SHA-256 digest with a new suite: second-opinion and patched rpki-client reject, patched Routinator accepts. SHA-512 digest on an RSA object: the same. Composite signature labelled as ML-DSA-65: second-opinion and patched Routinator reject, patched rpki-client accepts. RSA one-time key under a new-suite authority, which the draft leaves open: second-opinion rejects by default, both patched checkers accept.">
</p>

All four concern the lab's experimental patches. None concerns a released version of rpki-client or Routinator. The exact test files for each are in [examples/findings](examples/findings).

## Try it

You need Java 21 and Maven. Nothing here needs a network after the first build.

```bash
git clone https://github.com/saginarendravarma174/rpki-second-opinion.git
cd rpki-second-opinion
mvn package          # builds and runs the 107 tests

# a small tree in the shape of the public RPKI, signed with the composite suite
./so forge --out /tmp/tree --shape public --scale 0.01 --suite composite-mldsa65-p256

# check it and compare with the answer sheet
./so check --tal /tmp/tree/tals/ta0.tal --tal /tmp/tree/tals/ta1.tal --tal /tmp/tree/tals/ta2.tal \
           --tal /tmp/tree/tals/ta3.tal --tal /tmp/tree/tals/ta4.tal \
           --cache /tmp/tree/cache --vrps /tmp/vrps.csv
./so diff expected=/tmp/tree/expected-vrps.csv mine=/tmp/vrps.csv
```

`diff` prints the count from each list and every difference, and exits with status 3 if any list differs:

```json
{
  "vrps": { "expected": 5773, "mine": 5773 },
  "agree": true,
  "differences": []
}
```

To see one of the findings for yourself, check a stored test tree at the time it was made:

```bash
T=examples/findings/composite/roa-digest-sha256
./so check --tal $T/tals/ta0.tal --cache $T/cache --at 2026-12-24T06:30:00Z
```

The report names the rejected file and the rule: `cms.digest-algorithm`.

## The five commands

| Command | What it does |
|---|---|
| `so check` | Validates everything under one or more trust anchors and writes the route list, the ASPA list and a JSON report with every rejected file and why. |
| `so forge` | Generates a tree and its answer sheet. `--shape tiny` is 3 authorities and 8 routes. `--shape public --scale 1.0` is the full-size tree. |
| `so damage` | Generates the single-fault trees for one suite, each with its own answer sheet and a `case.json` that says what is wrong. |
| `so diff` | Compares route lists (or ASPA lists with `--aspas`) given as `name=file`. The first is the reference. |
| `so inspect` | Checks one file against its issuer's certificate and prints what it found. |

Three switches on `check` model the choices a network has during the changeover:

| Switch | Meaning |
|---|---|
| `--suites rsa` | Trust only these suites. `--suites rsa` shows what a checker that was never upgraded sees. `--suites composite-mldsa65-p256` shows the day RSA is no longer trusted. |
| `--mixing none\|ca\|any` | Whether parent and child may use different suites. `none` forbids any switch inside a tree. `ca` (default) allows a switch between authorities but not between an authority and the one-time key it issues. `any` allows both. |
| `--at TIME` | Check as of this moment, so a stored tree can be re-checked after its files expire. |

`forge` can switch any part of the tree: `--ta-suite 2=ml-dsa-65` re-signs trust anchor 2 and everything below it, and `--subtree-suite 0=composite-mldsa65-p256` keeps trust anchor 0 as it is and switches everything under it.

## Signature suites

| Name | What it is | Checked against |
|---|---|---|
| `rsa` | RSA 2048 with SHA-256, today's profile (RFC 7935) | lab files, both lab checkers, unmodified rpki-client |
| `ml-dsa-65` | Pure ML-DSA-65 (FIPS 204) | lab files, both lab checkers |
| `composite-mldsa65-p256` | ML-DSA-65 and ECDSA P-256 together (id-MLDSA65-ECDSA-P256-SHA512), the draft's main candidate | lab files, both lab checkers |
| `ml-dsa-44`, `ml-dsa-87` | The smaller and larger ML-DSA sizes | lab files and this generator only; the lab's checkers do not accept them |

## Comparing with other checkers

`tools/compare.sh` runs second-opinion and the lab's two patched checkers on one tree and diffs the results. Build [pqc-rpki-lab](https://github.com/marokiki/pqc-rpki-lab) with its own bootstrap targets first, then:

```bash
LAB=/path/to/pqc-rpki-lab tools/compare.sh /tmp/tree /tmp/work
```

It writes each checker's route list, time and memory into the work folder, with `diff.json` for routes and `diff-aspas.json` for ASPAs. Any checker that can write a CSV starting with `ASN,IP Prefix,Max Length` can be added with one more `name=file` argument to `so diff`.

Notes from building the lab on a fresh Ubuntu machine are in [docs/DESIGN.md](docs/DESIGN.md#running-the-labs-checkers).

## Honest limits

- **The full-size tree is synthetic.** It copies the counts and the long tail of ROAs per authority from the lab's public-cache profile. It does not copy the real delegation structure or real address space. Addresses and AS numbers are made up.
- **It reads files from disk.** It does not fetch over rsync or RRDP, so it says nothing about transfer size on the wire or fetch behaviour.
- **Agreement is evidence, not proof.** The checkers agree on everything tried here. Rules that no test case exercises are not covered. The 103 cases are listed in [results/damage-cases.csv](results/damage-cases.csv) so the gaps can be seen.
- **Routinator's ASPA output was not compared.** The lab's build leaves that feature off. ASPA lists were compared between second-opinion, rpki-client and the answer sheet.
- **Timings are from one 4-core cloud machine** and are there for scale, not for ranking checkers.
- **The design it tests is still being argued.** Whether to allow mixed trees at all is an open question at the IETF. This tool measures what each choice does. It does not take a side.

## Tested

- `mvn test`: 107 tests, no network. Every suite makes a tree and checks it back to the same routes. Every damage case for three suites comes out exactly as its answer sheet says, and each damaged tree produces a finding while each clean one produces none.
- Against the lab's published files: all five suites verify, the four validation repositories give the lab's own answers, and all 15 of the lab's negative repositories are rejected.
- Against the lab's checkers: 103 damage cases and three full-size trees, results in [results/](results).

## Related work

This project does not claim the idea is new. As of December 2026:

- [marokiki/pqc-rpki-lab](https://github.com/marokiki/pqc-rpki-lab) is the draft authors' lab: the patches, the fixtures and the measurements this project checks.
- [RIPE-NCC/rpki-commons](https://github.com/RIPE-NCC/rpki-commons) is a Java RPKI library that also uses Bouncy Castle. RSA is fixed throughout it, which is why this checker is written separately. That also keeps the second opinion independent.
- [LACNIC/barry](https://github.com/LACNIC/barry) and [LACNIC/rapport](https://github.com/LACNIC/rapport) generate and run RPKI test repositories for RSA.
- [C2SP/x509-limbo](https://github.com/C2SP/x509-limbo) does for web certificates what the damage cases do here: one precise fault per case, with the expected verdict.
- [draft-li-sidrops-pqrpki](https://datatracker.ietf.org/doc/draft-li-sidrops-pqrpki/) proposes a different way to make the switch.

## Security

This is a test tool that handles only keys it generates itself. See [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). A new damage case with its answer sheet is the most useful contribution.

## Disclaimer

- **Experimental.** Nobody outside the project has reviewed the code.
- **Not a relying party.** Do not use its output to make routing decisions.
- **No warranty.** It is provided "as is" under the [MIT licence](LICENSE).
- **A personal project.** It is not affiliated with or endorsed by the IETF, the draft's authors, or the makers of rpki-client, Routinator, OpenSSL or Bouncy Castle. Their names belong to their owners.

## License

[MIT](LICENSE).
