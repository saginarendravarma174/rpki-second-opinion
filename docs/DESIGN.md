# second-opinion: design

This page explains why second-opinion is built the way it is: what question it answers, how each part works, what it checks, and what it leaves out. The [README](../README.md) is the short version and [FINDINGS.md](../FINDINGS.md) is what it found.

## What it is for

The RPKI is moving from RSA to quantum-safe signatures. During that move there are more ways for two checkers to read the same file differently than there have ever been:

| What can differ | Example | What answers it here |
|---|---|---|
| The signature engine itself | Two libraries encode or verify a composite signature differently | A second engine (Bouncy Castle) run on the same files |
| Which algorithm labels a checker accepts where | SHA-256 digest with a new-suite signature | Damage cases that change one label and keep the file consistent |
| What a checker does at a switch between suites | RSA parent, quantum-safe child | Mixed trees, and policy switches on the checker |
| What an old checker does with new files | Silently drops part of the tree | `--suites rsa`, compared with an unmodified checker |
| Behaviour at real scale | Memory and time on half a million files | A full-size tree in the public RPKI's shape |

Two decisions follow from that table.

**Compare outputs, not internals.** Every checker ends by printing a list of approved routes. If two lists are equal line for line, the checkers agree on that tree, whatever happens inside them. So the instrument is: one tree, several checkers, a diff. This works for any checker that prints a list, including ones not written yet.

**Make faults that survive to the rule being tested.** Flipping a byte in a file breaks its signature, and every checker rejects it for that reason. That tests one rule a thousand times. To test the rule "the digest must be SHA-512", the file has to use SHA-256 correctly: right digest value, valid signature over it, manifest updated. Then the only thing that can reject it is the rule itself. This needs a generator that holds the keys.

## The pieces

```mermaid
flowchart LR
  subgraph make [Make test files]
    F[so forge<br/>whole trees]
    D[so damage<br/>one fault per tree]
  end
  subgraph files [On disk]
    T[cache/ and tals/]
    A[expected-vrps.csv<br/>expected-aspas.csv]
  end
  subgraph run [Check them]
    S[so check<br/>Bouncy Castle]
    R[rpki-client<br/>OpenSSL]
    N[Routinator<br/>OpenSSL]
  end
  X[so diff]
  F --> T
  D --> T
  F --> A
  D --> A
  T --> S
  T --> R
  T --> N
  S --> X
  R --> X
  N --> X
  A --> X
```

| File | Lines | What it holds |
|---|---|---|
| `Suite.java` | 70 | The five signature suites: key and signature identifiers, the digest each requires, how to decode a key and verify. The only place an algorithm name appears. |
| `Der.java` | 74 | Strict DER reading. A value is accepted only if encoding it again gives the same bytes. |
| `Cert.java` | 262 | The resource certificate profile (RFC 6487): every field and extension, and the signature check. |
| `Resources.java` | 293 | IP address and AS number resources (RFC 3779): parsing, "is this inside that", inheritance. |
| `SignedObject.java` | 141 | The signed object container (RFC 6488, RFC 9589), parsed by hand so that every field is checked. |
| `Payloads.java` | 139 | ROA (RFC 9582), manifest (RFC 9286) and ASPA contents. |
| `Crl.java`, `Tal.java`, `Store.java` | 163 | Revocation lists, trust anchor locators, and the mapping from an rsync address to a file on disk. |
| `Validator.java` | 276 | The walk from trust anchors down, and the policy switches. |
| `Make.java`, `Forge.java`, `Damage.java` | 835 | The generator: certificates, CRLs and signed objects built field by field, tree shapes, and the fault list. |
| `Diff.java`, `Inspect.java`, `Main.java`, `Json.java`, `Crypto.java`, `Oids.java` | 373 | Comparison, single-file checks, the command line. |

There are two dependencies: the JDK and Bouncy Castle. The checker asks for every algorithm from the Bouncy Castle provider by name, so the JDK's own cryptography is never used for a signature or a digest.

## The life of a check

```mermaid
sequenceDiagram
  participant M as so check
  participant S as Store (disk)
  participant V as Validator
  participant B as Bouncy Castle
  M->>S: read the trust anchor certificate named in the locator
  M->>V: key must equal the locator's key; self-signature must verify
  V->>B: verify
  loop each authority, top down, in parallel
    V->>S: read manifest, CRL
    V->>B: verify CRL and manifest under the authority's key
    V->>V: every listed file present, hash equal, nothing unlisted
    alt any of that fails
      V-->>M: whole publication point rejected (RFC 9286)
    else
      V->>B: verify each ROA, ASPA and child certificate
      V->>V: resources inside the parent's; policy on suites
      V-->>M: routes, ASPAs, child authorities to visit
    end
  end
  M->>M: write lists and the report
```

Three choices in that walk matter for comparing checkers:

- **A publication point passes or fails as a whole.** If the manifest or CRL is missing, stale, or does not match the files, nothing from that authority is used, as RFC 9286 requires. A single bad ROA, on the other hand, removes only its own routes. The damage cases' answer sheets encode this: `minus-roa`, `minus-sub`, `none`.
- **Each authority key is reached through one issuer.** The first valid certificate for a key wins and a second path to the same key is ignored. This stops loops and makes the count of authorities well defined.
- **Every rejection has a code.** The report lists each rejected file with a code such as `cms.digest-algorithm` or `cert.signature-algorithm` (more than 150 codes in all). When two checkers disagree, the code says which rule this checker applied.

## The rules that are new

The existing RFCs fix one algorithm everywhere. Once there are several, a checker has to decide how they may combine. These are the rules second-opinion applies, and each is a place where checkers can differ:

| Rule | Source | Code when broken |
|---|---|---|
| A certificate's signature algorithm must be the suite of the key that signed it | draft, section 9.1 | `cert.signature-algorithm` |
| New-suite algorithm identifiers carry no parameters; RSA ones carry NULL | LAMPS drafts, RFC 7935 | `cert.signature-params`, `cms.signature-params` |
| A signed object's signature label must be the suite of its one-time key | draft, section 9.2 | `cms.signature-algorithm` |
| The digest is SHA-512 with a new suite and SHA-256 with RSA, in both places it is named | draft, section 9.2; RFC 7935 | `cms.digest-algorithm` |
| The suite must be one this checker is told to trust | policy, `--suites` | `policy.suite-not-allowed` |
| Parent and child suites may differ only as far as `--mixing` allows | policy | `policy.mixed-suite` |

The last two are policy, not profile. The draft does not settle them, so the checker makes them switches and reports how many links in the tree cross from one suite to another (`mixed_links` in the report).

### The mixing switch

| Setting | Authority issues an authority of another suite | Authority issues a one-time key of another suite |
|---|---|---|
| `none` | refused | refused |
| `ca` (default) | allowed | refused |
| `any` | allowed | allowed |

`ca` is the default because the second column is where a quiet downgrade hides. An object signed by an RSA one-time key under a quantum-safe authority looks like part of the upgraded tree and is exactly as forgeable as RSA. The lab's checkers accept it today ([finding d](../FINDINGS.md)).

## The generator

`so forge` builds a tree in three steps: draw the shape, make a key for every authority, then write each authority's certificate, objects, CRL and manifest in parallel.

**The public shape** follows the lab's profile of the public RPKI cache: 5 trust anchors, about 51,800 member authorities, some with a sub-authority, 383,205 ROAs and 2,552 ASPAs, with most authorities holding one ROA and a few holding thousands. `--scale` shrinks every count evenly, and `--seed` fixes the shape. Address space is carved from made-up blocks so that every child's resources sit inside its parent's.

**The answer sheet** is written from the generator's own plan, not by running the checker. `expected-vrps.csv` and `expected-aspas.csv` are what a correct checker must print. A file that is deliberately damaged is left off the sheet, along with everything that depends on it.

**Keys are random.** Two runs with the same seed give the same shape and the same routes but different keys and signatures. Trees are therefore regenerated, not stored, apart from the handful of small ones in [examples/](../examples).

**RSA one-time keys can be pooled** with `--rsa-ee-pool N`. Making a fresh RSA key for each of 380,000 ROAs takes hours, so the full-size RSA tree draws its one-time keys from a pool. Authority keys are never shared. Quantum-safe keys are quick to make and are never pooled.

### Damage cases

Each case is a tiny tree (one trust anchor, one member authority with three ROAs and an ASPA, one sub-authority with two ROAs: 8 routes) with one fault. The groups:

| Group | Examples |
|---|---|
| Signature bytes | first or last byte flipped; the ECDSA half of a composite signature removed; the two halves swapped; the ECDSA half in its second valid form |
| Algorithm labels on certificates | NULL parameters where none are allowed; the other suite's label; RSA's label on a new-suite signature |
| Algorithm labels on signed objects | wrong digest for the suite; digest parameters; the other suite's signature label |
| Keys | truncated key; parameters on the key's algorithm; wrong key identifier |
| Mixed suites | a one-time RSA key under a new-suite authority |
| The existing profile | expired certificate, revoked certificate, stale CRL or manifest, hash mismatch, file missing from or not on the manifest, resources outside the parent's, missing signing time, altered content |

The last group is there to show that the three checkers agree on today's rules before reading anything into a disagreement on the new ones.

## What it trusts

- **Bouncy Castle** for every signature and digest. A bug shared by Bouncy Castle and OpenSSL would go unseen. They share no code, so that is unlikely but not impossible.
- **Its own reading of the RFCs.** Where second-opinion and both lab checkers agree, that is three readings. Where it stands alone against both, its reading may be the wrong one, and FINDINGS.md says so case by case.
- **The clock you give it.** `--at` sets the time used for every validity check.

It trusts nothing in the files it reads. A file that fails to parse, however badly, becomes a finding in the report and the walk continues.

## Running the lab's checkers

`tools/compare.sh` expects a checkout of pqc-rpki-lab built with its own bootstrap targets. On a fresh Ubuntu 24.04 machine, these were the things that were not obvious:

- Install `libtls-dev` and `rsync` first. The lab's rpki-client build needs the first, and Routinator fetches through the second.
- Run as an ordinary user. rpki-client refuses to run as root unless a `_rpki-client` user exists.
- The script serves the tree to Routinator through a local rsync daemon on port 18873 and rewrites `rsync://rpki.test.invalid/` to it, because Routinator has no "read this folder" mode. rpki-client reads the folder directly with `-n`.
- Set `ROUTINATOR_PROFILE=release` if you built Routinator in release mode. On the full-size trees a debug build is too slow to be useful.
- `WITH_UNMODIFIED=1` also runs the lab's unpatched rpki-client build, which stands in for a checker that was never upgraded.

## Choices and their costs

| Choice | Why | Cost |
|---|---|---|
| Written from the RFCs, not from rpki-commons | RSA is fixed throughout that library, and a separate reading is a better second opinion | More code to get right; mitigated by agreeing with two other checkers on 97 of 103 cases and three full-size trees |
| Java and Bouncy Castle | The most complete implementation of the new suites outside OpenSSL | Slower than the C and Rust checkers on RSA, and it needs more memory |
| Files from disk only | Keeps the tool small and every run repeatable | Says nothing about fetching |
| Synthetic tree | The real one cannot be re-signed without its owners' keys | The shape is an approximation; numbers are for scale |
| Random keys | Simpler, and no key material in the repository | Full-size trees are regenerated, not downloaded |
| Policy as switches | The draft has not settled it | The default (`ca`) is this project's judgment, and one finding rests on it |
