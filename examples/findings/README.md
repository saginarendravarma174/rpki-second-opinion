# The test trees behind the four findings

Each folder is a complete tiny tree: one trust anchor, one member authority with three ROAs and an ASPA, and one sub-authority with two ROAs. A clean tree gives 8 routes. In each damaged tree, one ROA (`r1.roa`, worth 2 routes) carries one fault and is otherwise consistent and correctly signed, so a checker that applies the rule outputs 6 routes and one that does not outputs 8.

| Folder | The fault | second-opinion | rpki-client (patched) | Routinator (patched) |
|---|---|---|---|---|
| `composite/clean` | nothing | 8 | 8 | 8 |
| `composite/roa-digest-sha256` | the ROA uses SHA-256 as its digest where the draft requires SHA-512 | 6 | 6 | **8** |
| `rsa/roa-digest-sha512-with-rsa` | an RSA-signed ROA uses SHA-512 where RFC 7935 requires SHA-256 | 6 | 6 | **8** |
| `composite/roa-signature-mislabelled` | a composite signature whose label says plain ML-DSA-65 | 6 | **8** | 6 |
| `composite/roa-certificate-rsa-under-new-suite` | the ROA is signed with an RSA one-time key under a composite authority | 6 (8 with `--mixing any`) | **8** | **8** |

Each folder holds:

- `cache/` the files, laid out by rsync address under `rpki.test.invalid`
- `tals/ta0.tal` the trust anchor locator
- `expected-vrps.csv`, `expected-aspas.csv` what a checker that applies the rule must output
- `case.json` what is wrong, which file carries it, and `check_at`

The files are valid for 7 days from `check_at` (24 December 2026). After that, check them as of that time:

```bash
T=examples/findings/composite/roa-digest-sha256
./so check --tal $T/tals/ta0.tal --cache $T/cache --at 2026-12-24T06:30:00Z --vrps /tmp/vrps.csv
./so diff expected=$T/expected-vrps.csv second-opinion=/tmp/vrps.csv
```

or make fresh ones with new keys:

```bash
./so damage --out /tmp/cases --suite composite-mldsa65-p256 --case roa-digest-sha256
```

To run the lab's checkers on a tree, see `tools/compare.sh`. All keys here are throwaway test keys.
