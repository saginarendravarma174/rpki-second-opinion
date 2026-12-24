# Findings

Date of the runs: 24 December 2026 (UTC).
Draft: `draft-ietf-sidrops-pqc-rpki-00` (16 December 2026).
Lab: `marokiki/pqc-rpki-lab` at commit `b69d3dc` (16 December 2026), built with
its own bootstrap targets: OpenSSL 3.6.2 plus its composite provider, its
patched rpki-client (`-x`) and its patched Routinator / rpki-rs
(`PQC_RPKI_EXPERIMENTAL=1`).
Second engine: Bouncy Castle 1.87 on Java 21.

Everything below is about the lab's experimental patches and this
repository's test files. None of it concerns the released rpki-client or
Routinator, and none of it touches the production RPKI.

## 1. The independent engine agrees with the lab (the draft's first gap)

- Bouncy Castle verifies every published file in the lab's `testdata/` for
  RSA, ML-DSA-44, ML-DSA-65, ML-DSA-87 and composite ML-DSA-65 + ECDSA P-256:
  the authority certificate, the CRL, the one-time certificates, and the
  manifest and ROA signatures.
- `so check` produces the same two routes as the lab's validation matrix for
  its RSA, ML-DSA-65, composite and mixed-tree repositories.
- `so check` rejects all 15 of the lab's negative repositories.
- In the other direction, trees generated and signed here with Bouncy Castle
  are accepted by both of the lab's checkers, for composite, ML-DSA-65, RSA
  and four parent/child mixes.

So the encodings in the draft's Appendix are now confirmed by two unrelated
signature engines, in both directions.

## 2. Disagreements found by the damage cases

103 cases were run through second-opinion, the patched rpki-client and the
patched Routinator (and the unmodified rpki-client for RSA). The full table is
in `results/damage-cases.csv`. 97 agree. The six that do not fall into four
groups. Each damaged object is internally consistent and correctly signed, so
only the one rule under test can reject it.

<p align="center">
  <img src="docs/img/findings.svg" width="100%" alt="SHA-256 digest with a new suite: second-opinion and patched rpki-client reject, patched Routinator accepts. SHA-512 digest on an RSA object: the same. Composite signature labelled as ML-DSA-65: second-opinion and patched Routinator reject, patched rpki-client accepts. RSA one-time key under a new-suite authority, which the draft leaves open: second-opinion rejects by default, both patched checkers accept.">
</p>

### a. Patched Routinator accepts SHA-256 as the CMS digest with the new suites

Case `roa-digest-sha256`, composite and ML-DSA-65. The draft (section 9.2)
says both digest identifiers are id-sha512 and the message-digest attribute
holds the SHA-512 digest. A ROA whose digest fields say SHA-256 and whose
message-digest really is the SHA-256 of the content is rejected by the patched
rpki-client and accepted by the patched Routinator.

The lab's own `cms-sha256-intrusion` case does not catch this, because it only
swaps the identifier and leaves the SHA-512 value in place. Routinator then
rejects it for a digest mismatch, which hides the missing rule.

### b. Patched Routinator accepts SHA-512 as the CMS digest on RSA objects

Case `roa-digest-sha512-with-rsa`. RFC 7935 requires SHA-256. The patched
rpki-client, the unmodified rpki-client and second-opinion reject the object.
Routinator with the experimental switch on accepts it. With the switch off it
rejects it ("failed to decode"), so the switch loosens the rule for the
existing suite as well as the new ones.

a and b have one cause: with the switch on, the digest algorithm is read as
"SHA-256 or SHA-512" and never tied to the signature suite.

### c. Patched rpki-client accepts a composite signature labelled as plain ML-DSA-65

Case `roa-signature-mislabelled`, composite tree. The one-time certificate
holds a composite key and the signature is a valid composite signature, but
SignerInfo.signatureAlgorithm says id-ml-dsa-65. The patched Routinator and
second-opinion reject it. The patched rpki-client accepts it: its CMS check
tests the label against the list of allowed algorithms but not against the
type of the key that actually verifies. The mirror case (ML-DSA-65 key
labelled composite) is rejected by all three.

This is the "algorithm confusion" the draft's security considerations warn
about. No forgery follows from it here, since the signature must still verify
under the real key, but two checkers read the same object differently.

### d. Both patched checkers accept an RSA one-time key under a quantum-safe authority

Case `roa-certificate-rsa-under-new-suite`, composite and ML-DSA-65. A ROA is
signed with an RSA one-time key whose certificate is issued by a quantum-safe
authority. Both lab checkers accept it. second-opinion refuses it by default
(`--mixing ca`) and accepts it with `--mixing any`.

The draft lists this as an open question ("How should the algorithms used for
EE certificates and CMS signatures be related"), so this is a policy gap
rather than a bug. It matters because an object like this is only as strong
as RSA even though its authority has already switched.

### Also noted

The exact test trees for a to d are in `examples/findings/`.

- `roa-signature-ecdsa-second-form`: the ECDSA half of a composite signature
  in its "high-S" form is accepted by all three. Signatures are therefore
  malleable in that half. That is normal for ECDSA and harmless here, but a
  profile could forbid it.

## 3. Full-size trees (the draft's second gap)

Three trees with the same shape and the same expected answer (5 trust
anchors, 55,940 authorities in total, 366,357 ROA files, 2,552 ASPAs, 536,729
files, 541,536 routes), generated with `so forge --shape public --scale 1.0
--seed 1`:

| Tree | Size | Expected | second-opinion | rpki-client (patched) | Routinator (patched) | rpki-client (unmodified) |
| --- | --- | --- | --- | --- | --- | --- |
| All RSA | 0.80 GB | 541,536 | 541,536 | 541,536 | 541,536 | 541,536 |
| All composite ML-DSA-65 + P-256 | 4.65 GB | 541,536 | 541,536 | 541,536 | 541,536 | 0 |
| Mixed: RSA, with everything under trust anchor 0 switched to composite | 2.54 GB | 541,536 | 541,536 | 541,536 | 541,536 | 295,383 |

The route lists are identical line for line, not just in count. The ASPA
lists from second-opinion and rpki-client are identical too (2,552 on each
tree; the unmodified rpki-client gives 2,552, 0 and 1,491). Routinator's ASPA
output was not compared, because the lab's build leaves that feature off.

What this shows:

- The three checkers, on two unrelated signature engines, agree on a tree
  with the size and spread of the public RPKI under every configuration.
- The all-composite tree is 5.8 times the size of the all-RSA tree.
- A checker that was never upgraded sees nothing at all in the all-composite
  tree. On the mixed tree it silently loses the 246,153 routes under the
  switched part and keeps the rest, with no error. Running second-opinion
  with `--suites rsa` gives exactly the same 295,383 routes as the unmodified
  rpki-client, so the two engines also agree on what an old checker sees.

Time and peak memory on a 4-core cloud machine, files read from local disk,
nothing else running:

| Tree | second-opinion | rpki-client (patched) | Routinator (patched) |
| --- | --- | --- | --- |
| All RSA | 182 s, 0.9 GB | 58 s, 0.7 GB | 48 s, 0.3 GB |
| All composite | 212 s, 3.0 GB | 287 s, 1.7 GB | 300 s, 0.6 GB |
| Mixed | 196 s, 2.3 GB | 210 s, 1.1 GB | 291 s, 0.4 GB |

Read these for scale, not as a ranking. second-opinion's memory is Java heap,
the others are resident memory. second-opinion ran first on each tree, so it
also paid for reading the files from a cold disk, which is most of its RSA
time (the same run with the files already in memory took 108 s). Routinator's
time includes copying the tree through a local rsync daemon. The clear signal
is the change from RSA to composite: roughly 5 to 6 times slower for the two
OpenSSL-based checkers, and two to three times their memory. Raw numbers are
in `results/full-size/`.

Limits of this part: the tree's shape is synthetic (see the README), and the
full-size trees themselves are not stored in this repository because they can
be regenerated with the command above. Keys are random, so a regenerated tree
has the same routes but different signatures.
